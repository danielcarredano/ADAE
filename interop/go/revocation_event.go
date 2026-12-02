package verifier

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	revocationEventVersion    = "ada-revocation/1"
	revocationEventAudience   = "ada-revocation-v1"
	revocationEventJWS        = "ada-revocation+jws"
	maxRevocationEventBytes   = 8192
	maxRevocationLifetimeSec  = int64(600)
	revocationIssuedClockSkew = int64(30)
)

var (
	revocationSubjectTypes = map[string]struct{}{
		"passport": {}, "delegation": {}, "agent_key": {}, "issuer_key": {},
		"executor_key": {}, "organization_key": {}, "principal_approval_key": {},
		"authority_source_key": {}, "workload_identity_issuer_key": {}, "trust_anchor_key": {},
	}
	revocationEventReasonPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)
)

// RevocationEventContext is supplied by the trusted ledger/authority registry.
// Never populate it from claims in CompactJWS: every expected value must come
// from server-owned tenant state or the durable event row being checked.
type RevocationEventContext struct {
	CompactJWS         string
	AuthorityPublicJWK json.RawMessage
	AuthorityKeyID     string
	AuthoritySubject   string
	TenantID           string
	SubjectType        string
	SubjectDigest      string
	ReasonCode         string
	EffectiveAt        int64
	Now                time.Time
}

// VerifiedRevocationEvent is returned only after signature, authority, tenant,
// target, reason and effective-time checks succeed. SignedJWSHash binds the
// exact compact-JWS bytes; it is deliberately NOT the separate durable ledger
// event_digest, whose canonical event-row input is supplied by the ledger host.
type VerifiedRevocationEvent struct {
	Version          string `json:"version"`
	JTI              string `json:"jti"`
	Issuer           string `json:"issuer"`
	Audience         string `json:"audience"`
	TenantID         string `json:"tenant_id"`
	SubjectType      string `json:"subject_type"`
	SubjectDigest    string `json:"subject_digest"`
	ReasonCode       string `json:"reason_code"`
	EffectiveAt      int64  `json:"effective_at"`
	IssuedAt         int64  `json:"issued_at"`
	ExpiresAt        int64  `json:"expires_at"`
	KeyID            string `json:"key_id"`
	SignedJWSHash    string `json:"signed_jws_sha256"`
	verificationSeal [32]byte
}

// VerifyRevocationJWS verifies one ada-revocation/1 EdDSA JWS against explicit
// host-supplied authority and durable-event context. It intentionally mirrors
// the existing Python verifier's JWS semantics: unknown non-critical header
// and payload members are signed but ignored; duplicate JSON names, critical
// headers, b64=false, untrusted keys and claim mismatches are rejected.
func VerifyRevocationJWS(context RevocationEventContext) (VerifiedRevocationEvent, error) {
	var verified VerifiedRevocationEvent
	if context.CompactJWS == "" || len(context.CompactJWS) > maxRevocationEventBytes {
		return verified, errors.New("revocation JWS is missing or too large")
	}
	if context.AuthorityKeyID == "" || context.AuthoritySubject == "" || context.TenantID == "" {
		return verified, errors.New("trusted revocation authority context is incomplete")
	}
	if context.Now.IsZero() {
		return verified, errors.New("revocation verifier time is required")
	}
	if !isRevocableSubjectType(context.SubjectType) {
		return verified, errors.New("unsupported revocation subject type")
	}
	if !validPrefixedSHA256(context.SubjectDigest) {
		return verified, errors.New("subject digest must be sha256:<64 lowercase hex>")
	}
	if !revocationEventReasonPattern.MatchString(context.ReasonCode) {
		return verified, errors.New("reason code is invalid")
	}
	if context.EffectiveAt < 0 || context.EffectiveAt > context.Now.Unix() {
		return verified, errors.New("revocation effective time is invalid or in the future")
	}

	parts := strings.Split(context.CompactJWS, ".")
	if len(parts) != 3 {
		return verified, errors.New("revocation object must be compact JWS")
	}
	headerRaw, err := decodeCanonicalBase64URLAny(parts[0])
	if err != nil {
		return verified, fmt.Errorf("revocation protected header encoding: %w", err)
	}
	payloadRaw, err := decodeCanonicalBase64URLAny(parts[1])
	if err != nil {
		return verified, fmt.Errorf("revocation payload encoding: %w", err)
	}
	signature, err := decodeCanonicalBase64URLAny(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return verified, errors.New("revocation JWS signature must be exactly 64 bytes")
	}
	header, err := objectMembers(headerRaw)
	if err != nil {
		return verified, fmt.Errorf("revocation JWS protected header: %w", err)
	}
	payload, err := objectMembers(payloadRaw)
	if err != nil {
		return verified, fmt.Errorf("revocation JWS payload: %w", err)
	}
	algorithm, err := readString(header["alg"], "alg")
	if err != nil || algorithm != "EdDSA" {
		return verified, errors.New("revocation JWS algorithm mismatch")
	}
	keyID, err := readString(header["kid"], "kid")
	if err != nil || keyID != context.AuthorityKeyID {
		return verified, errors.New("revocation JWS authority key ID mismatch")
	}
	typ, err := readString(header["typ"], "typ")
	if err != nil || typ != revocationEventJWS {
		return verified, errors.New("unsupported revocation JWS type")
	}
	if _, exists := header["crit"]; exists {
		return verified, errors.New("critical JWS header parameters are unsupported")
	}
	if rawB64, exists := header["b64"]; exists {
		var unencoded bool
		if json.Unmarshal(rawB64, &unencoded) == nil && !unencoded {
			return verified, errors.New("unencoded JWS payload is unsupported")
		}
	}

	publicKey, err := decodeRevocationAuthorityJWK(context.AuthorityPublicJWK)
	if err != nil {
		return verified, fmt.Errorf("revocation authority key: %w", err)
	}
	if !ed25519.Verify(publicKey, []byte(parts[0]+"."+parts[1]), signature) {
		return verified, errors.New("revocation JWS signature did not verify")
	}

	readClaimString := func(name string) (string, error) {
		value, ok := payload[name]
		if !ok {
			return "", fmt.Errorf("revocation JWS missing %s claim", name)
		}
		return readString(value, name)
	}
	version, err := readClaimString("ver")
	if err != nil || version != revocationEventVersion {
		return verified, errors.New("revocation JWS version mismatch")
	}
	issuer, err := readClaimString("iss")
	if err != nil || issuer != context.AuthoritySubject {
		return verified, errors.New("revocation JWS issuer mismatch")
	}
	audience, err := readClaimString("aud")
	if err != nil || audience != revocationEventAudience {
		return verified, errors.New("revocation JWS audience mismatch")
	}
	tenantID, err := readClaimString("tenant_id")
	if err != nil || tenantID != context.TenantID {
		return verified, errors.New("revocation JWS tenant mismatch")
	}
	subjectType, err := readClaimString("subject_type")
	if err != nil || subjectType != context.SubjectType {
		return verified, errors.New("revocation JWS subject type mismatch")
	}
	subjectDigest, err := readClaimString("subject_digest")
	if err != nil || subjectDigest != context.SubjectDigest {
		return verified, errors.New("revocation JWS subject digest mismatch")
	}
	reasonCode, err := readClaimString("reason_code")
	if err != nil || reasonCode != context.ReasonCode {
		return verified, errors.New("revocation JWS reason code mismatch")
	}
	jti, err := readClaimString("jti")
	if err != nil {
		return verified, errors.New("revocation JWS requires a non-empty jti")
	}
	effectiveAt, err := readSignedInteger(payload["effective_at"], "effective_at")
	if err != nil || effectiveAt != context.EffectiveAt || effectiveAt > context.Now.Unix() {
		return verified, errors.New("revocation JWS effective time mismatch or is in the future")
	}
	issuedAt, err := readSignedInteger(payload["iat"], "iat")
	if err != nil {
		return verified, errors.New("revocation JWS issued-at claim must be an integer")
	}
	expiresAt, err := readSignedInteger(payload["exp"], "exp")
	if err != nil {
		return verified, errors.New("revocation JWS expiry claim must be an integer")
	