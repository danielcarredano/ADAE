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
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	revocationRequestProfile  = "adae-revocation-request/1"
	revocationRequestType     = "adae-revocation-request+jws"
	maxRevocationRequestBytes = 16 << 10
)

var (
	revocationRequestSubjectTypes = map[string]struct{}{
		"delegation": {}, "agent_key": {}, "issuer_key": {}, "executor_key": {},
		"organization_key": {}, "workload_identity_issuer_key": {}, "trust_anchor_key": {},
		"certificate": {}, "principal": {}, "issuer": {}, "workload": {}, "executor": {},
	}
	revocationTenantOnlySubjectTypes = map[string]struct{}{
		"workload": {}, "executor": {}, "executor_key": {}, "certificate": {},
		"organization_key": {}, "workload_identity_issuer_key": {}, "trust_anchor_key": {}, "issuer": {},
	}
	revocationRequestSubjectDigestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	revocationRequestReasonPattern        = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// RevocationRequestContext contains only relying-party trust and scope context.
// Authority keys must come from trusted registry state.
type RevocationRequestContext struct {
	CompactJWS              string
	TenantID                string
	TenantAuthorityKeys     map[string]json.RawMessage
	TenantAuthoritySubjects map[string]string
	ScopeChain              []json.RawMessage
	TrustedRootKeys         map[string]json.RawMessage
	Now                     time.Time
}

// VerifiedRevocationRequest is an independently verified authorization request.
// EventDigest hashes the exact compact JWS, not the durable ledger row.
type VerifiedRevocationRequest struct {
	EventDigest          string `json:"event_digest"`
	TenantID             string `json:"tenant_id"`
	JTI                  string `json:"jti"`
	Revoker              string `json:"revoker"`
	Authority            string `json:"authority"`
	RevokerKeyID         string `json:"revoker_key_id"`
	RevokerKeyThumbprint string `json:"revoker_key_thumbprint"`
	SubjectType          string `json:"subject_type"`
	SubjectDigest        string `json:"subject_digest"`
	ReasonCode           string `json:"reason_code"`
	EffectiveAt          int64  `json:"effective_at"`
	ScopeChainDigest     string `json:"scope_chain_digest,omitempty"`
	ScopeHop             *int   `json:"scope_hop,omitempty"`
	verificationSeal     [32]byte
}

// IsVerified reports whether this result still matches the verifier's private
// in-process seal. JSON-decoded or caller-constructed values are not verified.
func (request VerifiedRevocationRequest) IsVerified() bool {
	return request.verificationSeal != ([32]byte{}) && request.verificationSeal == sealVerifiedRevocationRequest(request)
}

// VerifyRevocationRequestJSON accepts the expectation-free CLI/conformance input
// document and verifies it using only the supplied relying-party trust context.
func VerifyRevocationRequestJSON(raw []byte) (VerifiedRevocationRequest, error) {
	var zero VerifiedRevocationRequest
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		return zero, err
	}
	members, err := objectMembers(raw)
	if err != nil {
		return zero, err
	}
	if err := requireExactFields(members, []string{"compact_jws", "tenant_id", "tenant_authority_keys", "tenant_authority_subjects", "scope_chain", "trusted_root_keys", "now"}); err != nil {
		return zero, err
	}
	compact, err := readString(members["compact_jws"], "compact_jws")
	if err != nil {
		return zero, err
	}
	tenantID, err := readString(members["tenant_id"], "tenant_id")
	if err != nil {
		return zero, err
	}
	nowText, err := readString(members["now"], "now")
	if err != nil {
		return zero, err
	}
	now, err := time.Parse(time.RFC3339Nano, nowText)
	if err != nil {
		return zero, err
	}
	var tenantKeys map[string]json.RawMessage
	if err := json.Unmarshal(members["tenant_authority_keys"], &tenantKeys); err != nil {
		return zero, err
	}
	var authoritySubjects map[string]string
	if err := json.Unmarshal(members["tenant_authority_subjects"], &authoritySubjects); err != nil {
		return zero, err
	}
	var chain []json.RawMessage
	if err := json.Unmarshal(members["scope_chain"], &chain); err != nil {
		return zero, err
	}
	var rootKeys map[string]json.RawMessage
	if err := json.Unmarshal(members["trusted_root_keys"], &rootKeys); err != nil {
		return zero, err
	}
	return VerifyRevocationRequest(RevocationRequestContext{CompactJWS: compact, TenantID: tenantID, TenantAuthorityKeys: tenantKeys, TenantAuthoritySubjects: authoritySubjects, ScopeChain: chain, TrustedRootKeys: rootKeys, Now: now})
}

// VerifyRevocationRequest verifies signature, authority and delegated-subtree
// constraints. It does not append the event, consume its JTI or access a database.
func VerifyRevocationRequest(context RevocationRequestContext) (VerifiedRevocationRequest, error) {
	var verified VerifiedRevocationRequest
	if context.CompactJWS == "" || len(context.CompactJWS) > maxRevocationRequestBytes {
		return verified, errors.New("revocation request is missing or too large")
	}
	if context.TenantID == "" || context.Now.IsZero() {
		return verified, errors.New("tenant ID and verifier time are required")
	}
	parts := strings.Split(context.CompactJWS, ".")
	if len(parts) != 3 {
		return verified, errors.New("revocation request must be compact JWS")
	}
	headerRaw, err := decodeCanonicalBase64URLAny(parts[0])
	if err != nil {
		return verified, fmt.Errorf("revocation request header encoding: %w", err)
	}
	payloadRaw, err := decodeCanonicalBase64URLAny(parts[1])
	if err != nil {
		return verified, fmt.Errorf("revocation request payload encoding: %w", err)
	}
	signature, err := decodeCanonicalBase64URLAny(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return verified, errors.New("revocation request signature must be exactly 64 bytes")
	}
	headerCanonical, err := Canonicalize(headerRaw)
	if err != nil || !bytes.Equal(headerCanonical, headerRaw) {
		return verified, errors.New("revocation request header must use RFC 8785 JCS")
	}
	payloadCanonical, err := Canonicalize(payloadRaw)
	if err != nil || !bytes.Equal(payloadCanonical, payloadRaw) {
		return verified, errors.New("revocation request payload must use RFC 8785 JCS")
	}
	header, err := objectMembers(headerRaw)
	if err != nil {
		return verified, fmt.Errorf("revocation request header: %w", err)
	}
	if err := requireExactFields(header, []string{"alg", "kid", "typ"}); err != nil {
		return verified, err
	}
	alg, err := readString(header["alg"], "alg")
	if err != nil || alg != "EdDSA" {
		return verified, errors.New("revocation request algorithm must be EdDSA")
	}
	kid, err := readString(header["kid"], "kid")
	if err != nil || kid == "" {
		return verified, errors.New("revocation request key ID is required")
	}
	typ, err := readString(header["typ"], "typ")
	if err != nil || typ != revocationRequestType {
		return verified, errors.New("revocation request type mismatch")
	}
	payload, err := objectMembers(payloadRaw)
	if err != nil {
		return verified, fmt.Errorf("revocation request payload: %w", err)
	}
	if err := requireExactFields(payload, []string{"profile", "tenant_id", "jti", "iss", "authority", "subject_type", "subject_digest", "reason_code", "effective_at", "scope_chain_digest", "iat", "exp"}); err != nil {
		return verified, err
	}
	readClaim := func(name string) (string, error) { return readString(payload[name], name) }
	profile, err := readClaim("profile")
	if err != nil || profile != revocationRequestProfile {
		return verified, errors.New("revocation request profile mismatch")
	}
	tenantID, err := readClaim("tenant_id")
	if err != nil || tenantID != context.TenantID {
		return verified, errors.New("revocation request tenant mismatch")
	}
	jti, err := readClaim("jti")
	if err != nil || jti == "" || len(jti) > 128 {
		return verified, errors.New("revocation request JTI must be 1..128 characters")
	}
	revoker, err := readClaim("iss")
	if err != nil || revoker == "" {
		return verified, errors.New("revocation request issuer is required")
	}
	authority, err := readClaim("authority")
	if err != nil || (authority != "tenant" && authority != "delegation") {
		return verified, errors.New("revocation authority must be tenant or delegation")
	}
	subjectType, err := readClaim("subject_type")
	if err != nil {
		return verified, err
	}
	if _, ok := revocationRequestSubjectTypes[subjectType]; !ok {
		return verified, errors.New("unsupported revocation subject type")
	}
	subjectDigest, err := readClaim("subject_digest")
	if err != nil || !revocationRequestSubjectDigestPattern.MatchString(subjectDigest) {
		return verified, errors.New("subject digest must be lowercase SHA-256 hex")
	}
	reasonCode, err := readClaim("reason_code")
	if err != nil || !revocationRequestReasonPattern.MatchString(reasonCode) {
		return verified, errors.New("revocation reason code is invalid")
	}
	effectiveAt, err := readInteger(payload["effective_at"], "effective_at")
	if err != nil {
		return verified, err
	}
	issuedAt, err := readInteger(payload["iat"], "iat")
	if err != nil {
		return verified, err
	}
	expiresAt, err := readInteger(payload["exp"], "exp")
	if err != nil {
		return verified, err
	}
	now := context.Now.Unix()
	if issuedAt > now+30 || expiresAt <= now || expiresAt <= issuedAt || expiresAt-issuedAt > 600 {
		return verified, errors.New("revocation request is expired or has an invalid lifetime")
	}
	if effectiveAt > now+30 {
		return verified, errors.New("future-effective revocations are not accepted")
	}
	var scopeChainDigest string
	if string(payload["scope_chain_digest"]) != "null" {
		scopeChainDigest, err = readClaim("scope_chain_digest")
		if err != nil || !revocationRequestSubjectDigestPattern.MatchString(scopeChainDigest) {
			return verified, errors.New("scope chain digest must be lowercase SHA-256 hex or null")
		}
	}

	var trustedJWK json.RawMessage
	var scopeHop *int
	if authority == "tenant" {
		trustedJWK = context.TenantAuthorityKeys[kid]
		if len(trustedJWK) == 0 {
			return verified, errors.New("signer is not a registered tenant revocation authority")
		}
		if registeredSubject := context.TenantAuthoritySubjects[kid]; registeredSubject == "" || registeredSubject != revoker {
			return verified, errors.New("tenant revoker issuer does not match the registered authority subject")
		}
		if scopeChainDigest != "" || len(context.ScopeChain) != 0 {
			return verified, errors.New("tenant authority requests carry no scope chain")
		}
	} else {
		if _, restricted := revocationTenantOnlySubjectTypes[subjectType]; restricted {
			return verified, errors.New("only the tenant revocation authority may revoke this subject type")
		}
		if len(context.ScopeChain) == 0 || len(context.TrustedRootKeys) == 0 {
			return verified, errors.New("delegation authority requires a verified scope chain")
		}
		computedDigest, envelopes, payloads, chainErr := verifyRevocationScopeChain(context.ScopeChain, context.TrustedRootKeys, context.Now)
		if chainErr != nil {
			return verified, fmt.Errorf("scope chain does not verify: %w", chainErr)
		}
		if computedDigest != scopeChainDigest {
			return verified, errors.New("scope chain does not match the signed request")
		}
		hops := make([]int, 0, 1)
		for index, item := range payloads {
			if item.Issuer == revoker {
				hops = append(hops, index)
			}
		}
		if len(hops) != 1 {
			return verified, errors.New("revoker is not a unique issuer in the scope chain")
		}
		hop := hops[0]
		scopeHop = &hop
		if hop == 0 {
			trustedJWK = context.TrustedRootKeys[payloads[0].IssuerKeyID]
		} else {
			trustedJWK, _ = json.Marshal(payloads[hop-1].DelegateeSigningKey)
		}
		if len(trustedJWK) == 0 {
			return verified, errors.New("revoker signing key is not trusted")
		}
		if _, keyErr := decodeRevocationAuthorityJWK(trustedJWK); keyErr != nil {
			return verified, keyErr
		}
		trustedKeyID, keyIDErr := jwkKeyID(trustedJWK)
		if keyIDErr != nil || trustedKeyID != kid {
			return verified, errors.New("request is not signed by the revoker's delegated key")
		}
		allowed := make(map[string]struct{}, len(envelopes)*3)
		for index := hop; index < len(envelopes); index++ {
			allowed[envelopeDigest(envelopes[index])] = struct{}{}
			principal, digestErr := principalRevocationDigest(payloads[index].Delegatee)
			if digestErr != nil {
				return verified, digestErr
			}
			allowed[principal] = struct{}{}
			keyDigest, digestErr := keyRevocationDigest(payloads[index].DelegateeSigningKey)
			if digestErr != nil {
				return verified, digestErr
			}
			allowed[keyDigest] = struct{}{}
		}
		if _, ok := allowed[subjectDigest]; !ok {
			return verified, errors.New("subject is outside the revoker's delegated subtree")
		}
	}
	trustedKeyID, keyIDErr := jwkKeyID(trustedJWK)
	if keyIDErr != nil || trustedKeyID != kid {
		return verified, errors.New("request key ID does not match the trusted authority key")
	}
	publicKey, err := decodeRevocationAuthorityJWK(trustedJWK)
	if err != nil {
		return verified, err
	}
	if !ed25519.Verify(publicKey, []byte(parts[0]+"."+parts[1]), signature) {
		return verified, errors.New("revocation request signature did not verify")
	}
	thumbprint, err := revocationJWKThumbprint(trustedJWK)
	if err != nil {
		return verified, err
	}
	digest := sha256.Sum256([]byte(context.CompactJWS))
	verified = VerifiedRevocationRequest{EventDigest: hex.EncodeToString(digest[:]), TenantID: tenantID, JTI: jti, Revoker: revoker, Authority: authority, RevokerKeyID: kid, RevokerKeyThumbprint: thumbprint, SubjectType: subjectType, SubjectDigest: subjectDigest, ReasonCode: reasonCode, EffectiveAt: effectiveAt, ScopeChainDigest: scopeChainDigest, ScopeHop: scopeHop}
	verified.verificationSeal = sealVerifiedRevocationRequest(verified)
	return verified, nil
}

func verifyRevocationScopeChain(chain []json.RawMessage, roots map[string]json.RawMessage, now time.Time) (string, []json.RawMessage, []Payload, error) {
	if len(chain) == 0 || len(chain) > defaultMaxDepth {
		return "", nil, nil, errors.New("scope chain depth is invalid")
	}
	envelopes := make([]json.RawMessage, len(chain))
	payloads := make([]Payload, len(chain))
	digests := make([]string, len(chain))
	for index, raw := range chain {
		if err := validateJSONNoDuplicateMembers(raw); err != nil {
			return "", nil, nil, err
		}
		envelope, err := objectMembers(raw)
		if err != nil {
			return "", nil, nil, err
		}
		if err := requireExactFields(envelope, []string{"payload", "signature"}); err != nil {
			return "", nil, nil, err
		}
		payloadMembers, err := objectMembers(envelope["payload"])
		if err != nil {
			return "", nil, nil, err
		}
		payload, err := decodePayload(payloadMembers)
		if err != nil {
			return "", nil, nil, err
		}
		payloads[index] = payload
		envelopes[index] = raw
		canonical, err := Canonicalize(raw)
		if err != nil {
			return "", nil, nil, err
		}
		hash := sha256.Sum256(canonical)
		digests[index] = hex.EncodeToString(hash[:])
	}
	terminal := payloads[len(payloads)-1]
	if len(terminal.Audience) == 0 || len(terminal.Actions) == 0 || len(terminal.Resources) == 0 {
		return "", nil, nil, errors.New("terminal delegation scope is empty")
	}
	audiences := append([]string(nil), terminal.Audience...)
	actions := append([]string(nil), terminal.Actions...)
	resources := append([]string(nil), terminal.Resources...)
	sort.Strings(audiences)
	sort.Strings(actions)
	sort.Strings(resources)
	chainInput, err := json.Marshal(map[string]any{"chain": envelopes, "expected_root_issuer": payloads[0].Issuer, "audience": audiences[0], "action": actions[0], "resource": resources[0], "trusted_root_keys": roots, "now": now.Unix()})
	if err != nil {
		return "", nil, nil, err
	}
	if _, err := VerifyRequest(chainInput); err != nil {
		return "", nil, nil, err
	}
	digestRaw, err := json.Marshal(digests)
	if err != nil {
		return "", nil, nil, err
	}
	canonicalDigests, err := Canonicalize(digestRaw)
	if err != nil {
		return "", nil, nil, err
	}
	chainHash := sha256.Sum256(canonicalDigests)
	return hex.EncodeToString(chainHash[:]), envelopes, payloads, nil
}

func envelopeDigest(raw json.RawMessage) string {
	canonical, err := Canonicalize(raw)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(canonical)
	return hex.EncodeToString(hash[:])
}
func principalRevocationDigest(principal string) (string, error) {
	if principal == "" {
		return "", errors.New("revocation principal must not be empty")
	}
	raw, err := json.Marshal(map[string]string{"adae_subject": "principal/1", "value": principal})
	if err != nil {
		return "", err
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(canonical)
	return hex.EncodeToString(hash[:]), nil
}
func keyRevocationDigest(key PublicJWK) (string, error) {
	raw, err := json.Marshal(map[string]string{"crv": key.Crv, "kty": key.Kty, "x": key.X})
	if err != nil {
		return "", err
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(canonical)
	return hex.EncodeToString(hash[:]), nil
}
func revocationJWKThumbprint(raw json.RawMessage) (string, error) {
	members, err := objectMembers(raw)
	if err != nil {
		return "", err
	}
	kty, err := readString(members["kty"], "kty")
	if err != nil {
		return "", err
	}
	crv, err := readString(members["crv"], "crv")
	if err != nil {
		return "", err
	}
	x, err := readString(members["x"], "x")
	if err != nil {
		return "", err
	}
	thumbRaw, err := json.Marshal(map[string]string{"crv": crv, "kty": kty, "x": x})
	if err != nil {
		return "", err
	}
	canonical, err := Canonicalize(thumbRaw)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(hash[:]), nil
}
func jwkKeyID(raw json.RawMessage) (string, error) {
	members, err := objectMembers(raw)
	if err != nil {
		return "", err
	}
	return readString(members["kid"], "kid")
}
func sealVerifiedRevocationRequest(request VerifiedRevocationRequest) [32]byte {
	request.verificationSeal = [32]byte{}
	raw, _ := json.Marshal(request)
	return sha256.Sum256(raw)
}
