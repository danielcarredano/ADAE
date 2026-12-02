// Package verifier is an independently implemented Go verifier for the ADAE
// adae-delegation/1 signed-chain profile. It intentionally does not import the
// Python reference implementation or its verifier.
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

const (
	profileVersion     = "adae-delegation/1"
	maxSafeInteger     = int64(9007199254740991)
	defaultMaxDepth    = 16
	maxConfiguredDepth = 64
	maxJSONNesting     = 64
	maxRequestBytes    = 8 << 20
	maxJWTSVIDBytes    = 16 << 10
)

var (
	currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
	integerPattern  = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

var payloadFields = []string{
	"version", "id", "root_id", "parent_digest", "hop", "issuer",
	"issuer_key_id", "delegatee", "audience", "actions", "resources",
	"not_before", "expires_at", "max_hops", "max_calls", "max_spend_minor",
	"currency", "delegatee_signing_key",
}

type Payload struct {
	Version             string
	ID                  string
	RootID              string
	ParentDigest        *string
	Hop                 int64
	Issuer              string
	IssuerKeyID         string
	Delegatee           string
	Audience            []string
	Actions             []string
	Resources           []string
	NotBefore           int64
	ExpiresAt           int64
	MaxHops             int64
	MaxCalls            int64
	MaxSpendMinor       int64
	Currency            string
	DelegateeSigningKey PublicJWK
}

type PublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type Envelope struct {
	Payload   Payload `json:"payload"`
	Signature string  `json:"signature"`
}

// VerifyRequest verifies a standalone request document. The input contains
// only trust and request context; expected verdicts are never accepted.
// Revocation, transport identity binding, replay consumption and live policy
// are separate mandatory relying-party checks and are not performed here.
func VerifyRequest(raw []byte) ([]string, error) {
	if len(raw) > maxRequestBytes {
		return nil, fmt.Errorf("request_too_large: request exceeds %d-byte limit", maxRequestBytes)
	}
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		return nil, fmt.Errorf("request_json_invalid: %w", err)
	}
	members, err := objectMembers(raw)
	if err != nil {
		return nil, fmt.Errorf("request_malformed: %w", err)
	}
	if err := requireExactFields(members, []string{"chain", "expected_root_issuer", "audience", "action", "resource", "trusted_root_keys", "now"}); err != nil {
		return nil, fmt.Errorf("request_malformed: %w", err)
	}
	now, err := readInteger(members["now"], "now")
	if err != nil {
		return nil, err
	}
	delete(members, "now")
	inputRaw, err := json.Marshal(members)
	if err != nil {
		return nil, fmt.Errorf("request_malformed: %w", err)
	}
	return verifyInput(inputRaw, now, defaultMaxDepth)
}

func verifyInput(inputRaw []byte, now int64, maxDepth int) ([]string, error) {
	if err := validateJSONNoDuplicateMembers(inputRaw); err != nil {
		return nil, fmt.Errorf("input_json_invalid: %w", err)
	}
	if maxDepth < 1 || maxDepth > maxConfiguredDepth {
		return nil, fmt.Errorf("max_chain_length_invalid: must be between 1 and %d", maxConfiguredDepth)
	}
	members, err := objectMembers(inputRaw)
	if err != nil {
		return nil, fmt.Errorf("input_malformed: %w", err)
	}
	if err := requireExactFields(members, []string{"chain", "expected_root_issuer", "audience", "action", "resource", "trusted_root_keys"}); err != nil {
		return nil, fmt.Errorf("input_malformed: %w", err)
	}

	expectedRoot, err := readString(members["expected_root_issuer"], "expected_root_issuer")
	if err != nil {
		return nil, err
	}
	expectedAudience, err := readString(members["audience"], "audience")
	if err != nil {
		return nil, err
	}
	requiredAction, err := readString(members["action"], "action")
	if err != nil {
		return nil, err
	}
	requiredResource, err := readString(members["resource"], "resource")
	if err != nil {
		return nil, err
	}

	var chain []json.RawMessage
	if err := json.Unmarshal(members["chain"], &chain); err != nil || len(chain) == 0 {
		return nil, errors.New("chain_malformed: chain must be a non-empty array")
	}
	if len(chain) > maxDepth {
		return nil, errors.New("chain_too_long: chain exceeds configured depth")
	}
	rootKeys, err := objectMembers(members["trusted_root_keys"])
	if err != nil || len(rootKeys) == 0 {
		return nil, errors.New("root_key_untrusted: trusted_root_keys must be a non-empty object")
	}

	var parent Payload
	var parentDigest string
	var parentChildKey PublicJWK
	var rootID string
	seenPrincipals := make(map[string]struct{}, len(chain)+1)
	seenIDs := make(map[string]struct{}, len(chain))
	verifiedIDs := make([]string, 0, len(chain))

	for index, envelopeRaw := range chain {
		envelopeMembers, err := objectMembers(envelopeRaw)
		if err != nil {
			return nil, fmt.Errorf("envelope_malformed: hop %d: %w", index, err)
		}
		if err := requireExactFields(envelopeMembers, []string{"payload", "signature"}); err != nil {
			return nil, fmt.Errorf("envelope_malformed: hop %d: %w", index, err)
		}
		payloadRaw := envelopeMembers["payload"]
		payloadMembers, err := objectMembers(payloadRaw)
		if err != nil {
			return nil, fmt.Errorf("payload_malformed: hop %d: %w", index, err)
		}
		if err := requireExactFields(payloadMembers, payloadFields); err != nil {
			return nil, fmt.Errorf("payload_malformed: hop %d: %w", index, err)
		}

		payload, err := decodePayload(payloadMembers)
		if err != nil {
			return nil, fmt.Errorf("payload_invalid: hop %d: %w", index, err)
		}
		if payload.Version != profileVersion {
			return nil, errors.New("unsupported_version: expected adae-delegation/1")
		}
		if payload.ID == "" || payload.RootID == "" || payload.Issuer == "" || payload.IssuerKeyID == "" || payload.Delegatee == "" {
			return nil, errors.New("field_invalid: identity fields must be non-empty")
		}
		if !currencyPattern.MatchString(payload.Currency) {
			return nil, errors.New("field_invalid: currency must be three uppercase ASCII letters")
		}
		if payload.Hop != int64(index) {
			return nil, errors.New("hop_mismatch: hop must equal the zero-based chain index")
		}

		var signingKey PublicJWK
		if index == 0 {
			if payload.ParentDigest != nil {
				return nil, errors.New("parent_binding_mismatch: root parent_digest must be null")
			}
			if payload.Issuer != expectedRoot {
				return nil, errors.New("root_issuer_mismatch: root issuer differs from out-of-band trust")
			}
			rootRaw, ok := rootKeys[payload.IssuerKeyID]
			if !ok {
				return nil, errors.New("root_key_untrusted: issuer key ID is not in the trusted root map")
			}
			signingKey, err = decodeJWK(rootRaw)
			if err != nil {
				return nil, fmt.Errorf("root_key_untrusted: %w", err)
			}
			if signingKey.Kid != payload.IssuerKeyID {
				return nil, errors.New("root_key_untrusted: trusted JWK kid mismatch")
			}
			rootID = payload.RootID
			seenPrincipals[payload.Issuer] = struct{}{}
		} else {
			if payload.RootID != rootID || payload.ParentDigest == nil || *payload.ParentDigest != parentDigest {
				return nil, errors.New("parent_binding_mismatch: child does not commit to the exact preceding signed parent")
			}
			if payload.Issuer != parent.Delegatee {
				return nil, errors.New("issuer_not_parent_delegatee: child issuer is not preceding delegatee")
			}
			if payload.IssuerKeyID != parentChildKey.Kid {
				return nil, errors.New("signer_not_delegated_key: child key ID differs from parent-delegated key")
			}
			signingKey = parentChildKey
		}

		publicKey, err := publicKeyBytes(signingKey)
		if err != nil {
			return nil, fmt.Errorf("key_invalid: %w", err)
		}
		signature, err := readString(envelopeMembers["signature"], "signature")
		if err != nil {
			return nil, err
		}
		sigBytes, err := decodeCanonicalBase64URL(signature, ed25519.SignatureSize)
		if err != nil {
			return nil, fmt.Errorf("signature_invalid: %w", err)
		}
		canonicalPayload, err := jcs.Transform(payloadRaw)
		if err != nil {
			return nil, fmt.Errorf("signature_invalid: JCS payload canonicalization failed: %w", err)
		}
		if !ed25519.Verify(publicKey, canonicalPayload, sigBytes) {
			return nil, errors.New("signature_invalid: Ed25519 verification failed")
		}

		if _, exists := seenIDs[payload.ID]; exists {
			return nil, errors.New("duplicate_id: delegation id repeats in chain")
		}
		seenIDs[payload.ID] = struct{}{}
		if _, exists := seenPrincipals[payload.Delegatee]; exists || payload.Delegatee == payload.Issuer {
			return nil, errors.New("principal_cycle: issuer/delegatee principal cycle")
		}
		seenPrincipals[payload.Delegatee] = struct{}{}
		if err := validatePayloadValues(payload); err != nil {
			return nil, err
		}
		if now < payload.NotBefore || now >= payload.ExpiresAt || payload.NotBefore >= payload.ExpiresAt {
			return nil, errors.New("outside_validity: delegation is outside its validity window")
		}
		if int64(index) > payload.MaxHops || !contains(payload.Audience, expectedAudience) || !contains(payload.Actions, requiredAction) || !contains(payload.Resources, requiredResource) {
			return nil, errors.New("not_authorized: hop, audience, action or resource is not authorized")
		}
		if _, err := publicKeyBytes(payload.DelegateeSigningKey); err != nil {
			return nil, fmt.Errorf("key_invalid: delegatee signing key: %w", err)
		}

		if index > 0 {
			if !isSubset(payload.Audience, parent.Audience) {
				return nil, errors.New("attenuation_violation: child audience widens parent")
			}
			if !isSubset(payload.Actions, parent.Actions) {
				return nil, errors.New("attenuation_violation: child actions widen parent")
			}
			if !isSubset(payload.Resources, parent.Resources) {
				return nil, errors.New("attenuation_violation: child resources widen parent")
			}
			if payload.NotBefore < parent.NotBefore || payload.ExpiresAt > parent.ExpiresAt {
				return nil, errors.New("attenuation_violation: child validity exceeds parent")
			}
			if payload.MaxHops > parent.MaxHops || payload.MaxCalls > parent.MaxCalls || payload.MaxSpendMinor > parent.MaxSpendMinor {
				return nil, errors.New("attenuation_violation: child increases a parent ceiling")
			}
			if payload.Currency != parent.Currency {
				return nil, errors.New("attenuation_violation: child changes parent currency")
			}
		}

		canonicalEnvelope, err := jcs.Transform(envelopeRaw)
		if err != nil {
			return nil, fmt.Errorf("parent_binding_mismatch: envelope JCS canonicalization failed: %w", err)
		}
		digest := sha256.Sum256(canonicalEnvelope)
		parentDigest = hex.EncodeToString(digest[:])
		parent = payload
		parentChildKey = payload.DelegateeSigningKey
		verifiedIDs = append(verifiedIDs, payload.ID)
	}
	return verifiedIDs, nil
}

func decodePayload(m map[string]json.RawMessage) (Payload, error) {
	var p Payload
	stringFields := map[string]*string{
		"version": &p.Version, "id": &p.ID, "root_id": &p.RootID,
		"issuer": &p.Issuer, "issuer_key_id": &p.IssuerKeyID,
		"delegatee": &p.Delegatee, "currency": &p.Currency,
	}
	for name, dst := range stringFields {
		value, err := readString(m[name], name)
		if err != nil {
			return p, err
		}
		*dst = value
	}
	integerFields := map[string]*int64{
		"hop": &p.Hop, "not_before": &p.NotBefore, "expires_at": &p.ExpiresAt,
		"max_hops": &p.MaxHops, "max_calls": &p.MaxCalls, "max_spend_minor": &p.MaxSpendMinor,
	}
	for name, dst := range integerFields {
		value, err := readInteger(m[name], name)
		if err != nil {
			return p, err
		}
		*dst = value
	}
	var err error
	if p.Audience, err = readStringArray(m["audience"], "audience"); err != nil {
		return p, err
	}
	if p.Actions, err = readStringArray(m["actions"], "actions"); err != nil {
		return p, err
	}
	if p.Resources, err = readStringArray(m["resources"], "resources"); err != nil {
		return p, err
	}
	if !bytes.Equal(bytes.TrimSpace(m["parent_digest"]), []byte("null")) {
		value, e := readString(m["parent_digest"], "parent_digest")
		if e != nil {
			return p, e
		}
		p.ParentDigest = &value
	}
	p.DelegateeSigningKey, err = decodeJWK(m["delegatee_signing_key"])
	if err != nil {
		return p, fmt.Errorf("delegatee_signing_key: %w", err)
	}
	return p, nil
}

func readStringArray(raw []byte, name string) ([]string, error) {
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil || len(values) == 0 {
		return nil, fmt.Errorf("field_invalid: %s must be a non-empty string array", name)
	}
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, item := range values {
		value, err := readString(item, name)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[value]; exists {
			return nil, fmt.Errorf("field_invalid: %s contains duplicate values", name)
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result, nil
}

func validatePayloadValues(p Payload) error {
	for name, values := range map[string][]string{"audience": p.Audience, "actions": p.Actions, "resources": p.Resources} {
		if len(values) == 0 {
			return fmt.Errorf("field_invalid: %s must be a non-empty array", name)
		}
		seen := make(map[string]struct{}, len(values))
		for _, value := range values {
			if value == "" {
				return fmt.Errorf("field_invalid: %s contains an empty string", name)
			}
			if _, ok := seen[value]; ok {
				return fmt.Errorf("field_invalid: %s contains duplicate values", name)
			}
			seen[value] = struct{}{}
		}
	}
	for name, value := range map[string]int64{
		"hop": p.Hop, "not_before": p.NotBefore, "expires_at": p.ExpiresAt,
		"max_hops": p.MaxHops, "max_calls": p.MaxCalls, "max_spend_minor": p.MaxSpendMinor,
	} {
		if value < 0 || value > maxSafeInteger {
			return fmt.Errorf("field_invalid: %s must be an exact non-negative I-JSON integer", name)
		}
	}
	return nil
}

func decodeJWK(raw json.RawMessage) (PublicJWK, error) {
	members, err := objectMembers(raw)
	if err != nil {
		return PublicJWK{}, err
	}
	if err := requireExactFields(members, []string{"kty", "crv", "kid", "x"}); err != nil {
		return PublicJWK{}, err
	}
	var key PublicJWK
	for name, dst := range map[string]*string{"kty": &key.Kty, "crv": &key.Crv, "kid": &key.Kid, "x": &key.X} {
		value, e := readString(members[name], name)
		if e != nil {
			return PublicJWK{}, e
		}
		*dst = value
	}
	if key.Kty != "OKP" || key.Crv != "Ed25519" || key.Kid == "" {
		return PublicJWK{}, errors.New("public key must be an Ed25519 OKP JWK with non-empty kid")
	}
	return key, nil
}

func publicKeyBytes(key PublicJWK) (ed25519.PublicKey, error) {
	if key.Kty != "OKP" || key.Crv != "Ed25519" || key.Kid == "" {
		return nil, errors.New("invalid Ed25519 public JWK")
	}
	decoded, err := decodeCanonicalBase64URL(key.X, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("invalid JWK x: %w", err)
	}
	return ed25519.PublicKey(decoded), nil
}

func decodeCanonicalBase64URL(value string, expectedLength int) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") {
		return nil, errors.New("base64url must be non-empty and unpadded")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	if len(decoded) != expectedLength || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("non-canonical base64url encoding or wrong decoded length")
	}
	return decoded, nil
}

func objectMembers(raw []byte) (map[string]json.RawMessage, error) {
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	if members == nil {
		return nil, errors.New("expected JSON object")
	}
	return members, nil
}

func requireExactFields(members map[string]json.RawMessage, expected []string) error {
	if len(members) != len(expected) {
		return fmt.Errorf("expected exactly fields %v; got %d", expected, len(members))
	}
	for _, name := range expected {
		if _, ok := members[name]; !ok {
			return fmt.Errorf("missing required field %q", name)
		}
	}
	return nil
}

func readString(raw []byte, name string) (string, error) {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || value == "" {
		return "", fmt.Errorf("field_invalid: %s must be a non-empty string", name)
	}
	return value, nil
}

func readInteger(raw []byte, name string) (int64, error) {
	var number json.Number
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&number); err != nil {
		return 0, fmt.Errorf("field_invalid: %s must be an integer", name)
	}
	text := number.String()
	if !integerPattern.MatchString(text) {
		return 0, fmt.Errorf("field_invalid: %s must be a non-negative integer without decimal or exponent notation", name)
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || value > maxSafeInteger {
		return 0, fmt.Errorf("field_invalid: %s is outside the I-JSON safe integer range", name)
	}
	return value, nil
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func isSubset(child, parent []string) bool {
	parentSet := make(map[string]struct{}, len(parent))
	for _, value := range parent {
		parentSet[value] = struct{}{}
	}
	for _, value := range child {
		if _, ok := parentSet[value]; !ok {
			return false
		}
	}
	return true
}

// validateJSONNoDuplicateMembers walks decoder tokens before any map decode.
// encoding/json otherwise silently keeps the final occurrence of a duplicate
// object name, which is unsafe for signed input.
func validateJSONNoDuplicateMembers(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("JSON input is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanValue(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}

func scanValue(decoder *json.Decoder, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	depth++
	if depth > maxJSONNesting {
		return fmt.Errorf("JSON nesting exceeds %d levels", maxJSONNesting)
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object member name is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON member %q", key)
			}
			seen[key] = struct{}{}
			if err := scanValue(decoder, depth); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for decoder.More() {
			if err := scanValue(decoder, depth); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

// Canonicalize exposes the pinned JCS implementation for interoperability
// probes and independent test harnesses. Only object/array roots are used by
// the ADAE delegation profile.
func Canonicalize(raw []byte) ([]byte, error) {
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		return nil, err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}
