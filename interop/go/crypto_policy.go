package verifier

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/mldsa"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	CryptoPolicySchemaVersion        = "adae-crypto-policy/1"
	cryptoPolicyJWSContentType       = "application/adae-crypto-policy+jws"
	maxCryptoPolicyJWSBytes          = 1 << 20
	maxCryptoPolicyEpoch       int64 = 1<<53 - 1
)

var (
	cryptoPolicyPurposes = []string{
		"tls_key_establishment", "delegation_signature", "revocation_signature", "evidence_signature",
	}
	cryptoPolicySignaturePurposes = []string{"delegation_signature", "revocation_signature", "evidence_signature"}
	cryptoPolicyHybridGroups      = map[string]struct{}{
		"X25519MLKEM768": {}, "SecP256r1MLKEM768": {}, "SecP384r1MLKEM1024": {},
	}
	cryptoPolicyPQAlgorithms = map[string]struct{}{
		"ML-DSA-44": {}, "ML-DSA-65": {}, "ML-DSA-87": {},
	}
	cryptoPolicyLegacyAlgorithms = map[string]struct{}{
		"EdDSA": {}, "ES256": {}, "RS256": {},
	}
	cryptoPolicyKIDPattern     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	cryptoPolicyDigestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	cryptoPolicyUTCTimePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$`)
)

// CryptoPolicyTrustedKey is an independently provisioned public-only ML-DSA key.
// The private policy signing key must never be controlled by the agent being governed.
type CryptoPolicyTrustedKey struct {
	KID            string
	Algorithm      string
	Issuer         string
	PublicKeyBytes []byte
	NotBefore      *time.Time
	NotAfter       *time.Time
	Revoked        bool
}

// CryptoPolicyVerifyInput contains independently authenticated verifier state.
// MinimumEpoch and ExpectedParentDigest must come from durable trusted storage,
// not from the agent or the signed policy document itself.
type CryptoPolicyVerifyInput struct {
	CompactJWS           string
	TrustedKeys          map[string]CryptoPolicyTrustedKey
	ExpectedTenantID     string
	ExpectedTargetSPIFFE string
	MinimumEpoch         int64
	ExpectedParentDigest string
	Now                  time.Time
	MaxPolicyLifetime    time.Duration
	AllowedClockSkew     time.Duration
}

type CryptoPolicyTLSKeyEstablishment struct {
	AllowedGroups          []string `json:"allowed_groups"`
	AllowClassicalFallback bool     `json:"allow_classical_fallback"`
}

type CryptoPolicySignaturePurpose struct {
	RequiredAlgorithms []string `json:"required_algorithms"`
	AllowedAlgorithms  []string `json:"allowed_algorithms"`
	LegacyAllowedUntil *string  `json:"legacy_allowed_until"`
}

type CryptoPolicyPurposes struct {
	TLSKeyEstablishment CryptoPolicyTLSKeyEstablishment `json:"tls_key_establishment"`
	DelegationSignature CryptoPolicySignaturePurpose    `json:"delegation_signature"`
	RevocationSignature CryptoPolicySignaturePurpose    `json:"revocation_signature"`
	EvidenceSignature   CryptoPolicySignaturePurpose    `json:"evidence_signature"`
}

type CryptoPolicyPayload struct {
	SchemaVersion      string               `json:"schema_version"`
	PolicyID           string               `json:"policy_id"`
	Issuer             string               `json:"issuer"`
	TenantID           string               `json:"tenant_id"`
	TargetSPIFFEID     string               `json:"target_spiffe_id"`
	Epoch              int64                `json:"epoch"`
	IssuedAt           string               `json:"issued_at"`
	NotBefore          string               `json:"not_before"`
	ExpiresAt          string               `json:"expires_at"`
	ParentPolicyDigest *string              `json:"parent_policy_digest"`
	Purposes           CryptoPolicyPurposes `json:"purposes"`
}

// VerifiedCryptoPolicy represents a policy whose signature, trust scope,
// validity interval, anti-rollback inputs and purpose-specific rules passed.
// Runtime observation-source authentication remains a separate requirement.
type VerifiedCryptoPolicy struct {
	policy             CryptoPolicyPayload
	policyDigest       string
	signingKID         string
	signingAlgorithm   string
	issuedAt           time.Time
	notBefore          time.Time
	expiresAt          time.Time
	parentPolicyDigest string
}

// PolicySnapshot returns a deep copy of the verified policy for display or
// logging. Mutating the returned value cannot change the policy used by checks.
func (p VerifiedCryptoPolicy) PolicySnapshot() CryptoPolicyPayload {
	copy := p.policy
	copy.ParentPolicyDigest = cloneStringPointer(p.policy.ParentPolicyDigest)
	copy.Purposes.TLSKeyEstablishment.AllowedGroups = append([]string(nil), p.policy.Purposes.TLSKeyEstablishment.AllowedGroups...)
	copy.Purposes.DelegationSignature = cloneCryptoPolicySignaturePurpose(p.policy.Purposes.DelegationSignature)
	copy.Purposes.RevocationSignature = cloneCryptoPolicySignaturePurpose(p.policy.Purposes.RevocationSignature)
	copy.Purposes.EvidenceSignature = cloneCryptoPolicySignaturePurpose(p.policy.Purposes.EvidenceSignature)
	return copy
}

func (p VerifiedCryptoPolicy) PolicyDigest() string       { return p.policyDigest }
func (p VerifiedCryptoPolicy) SigningKID() string         { return p.signingKID }
func (p VerifiedCryptoPolicy) SigningAlgorithm() string   { return p.signingAlgorithm }
func (p VerifiedCryptoPolicy) IssuedAt() time.Time        { return p.issuedAt }
func (p VerifiedCryptoPolicy) NotBefore() time.Time       { return p.notBefore }
func (p VerifiedCryptoPolicy) ExpiresAt() time.Time       { return p.expiresAt }
func (p VerifiedCryptoPolicy) ParentPolicyDigest() string { return p.parentPolicyDigest }

func cloneStringPointer(value *string) *string {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneCryptoPolicySignaturePurpose(value CryptoPolicySignaturePurpose) CryptoPolicySignaturePurpose {
	return CryptoPolicySignaturePurpose{
		RequiredAlgorithms: append([]string(nil), value.RequiredAlgorithms...),
		AllowedAlgorithms:  append([]string(nil), value.AllowedAlgorithms...),
		LegacyAllowedUntil: cloneStringPointer(value.LegacyAllowedUntil),
	}
}

// VerifyCryptoPolicy verifies an RFC 9964 ML-DSA compact JWS policy.
func VerifyCryptoPolicy(input CryptoPolicyVerifyInput) (VerifiedCryptoPolicy, error) {
	var result VerifiedCryptoPolicy
	if len(input.CompactJWS) == 0 || len(input.CompactJWS) > maxCryptoPolicyJWSBytes || !isASCII(input.CompactJWS) {
		return result, errors.New("crypto_policy_signature_invalid: JWS is missing, non-ASCII or exceeds the size limit")
	}
	if input.ExpectedTenantID == "" || input.ExpectedTargetSPIFFE == "" {
		return result, errors.New("crypto_policy_scope_invalid: expected tenant and exact SPIFFE target are required")
	}
	spiffeID, err := spiffeid.FromString(input.ExpectedTargetSPIFFE)
	if err != nil || spiffeID.String() != input.ExpectedTargetSPIFFE {
		return result, errors.New("crypto_policy_scope_invalid: expected target must be a canonical SPIFFE ID")
	}
	if input.MinimumEpoch < 1 {
		return result, errors.New("crypto_policy_rollback: minimum epoch must be positive")
	}
	if len(input.TrustedKeys) == 0 {
		return result, errors.New("crypto_policy_key_untrusted: no independently trusted policy keys configured")
	}
	if input.MaxPolicyLifetime == 0 {
		input.MaxPolicyLifetime = 30 * 24 * time.Hour
	}
	if input.AllowedClockSkew == 0 {
		input.AllowedClockSkew = time.Minute
	}
	if input.MaxPolicyLifetime < 0 || input.AllowedClockSkew < 0 {
		return result, errors.New("crypto_policy_time_invalid: lifetime and clock skew must be non-negative")
	}
	if input.Now.IsZero() {
		input.Now = time.Now().UTC()
	}
	now := input.Now.UTC()

	segments := strings.Split(input.CompactJWS, ".")
	if len(segments) != 3 {
		return result, errors.New("crypto_policy_signature_invalid: policy must use compact JWS serialization")
	}
	protectedRaw, err := decodeCryptoPolicySegment(segments[0])
	if err != nil {
		return result, fmt.Errorf("crypto_policy_signature_invalid: protected header: %w", err)
	}
	payloadRaw, err := decodeCryptoPolicySegment(segments[1])
	if err != nil {
		return result, fmt.Errorf("crypto_policy_signature_invalid: payload: %w", err)
	}
	signature, err := decodeCryptoPolicySegment(segments[2])
	if err != nil {
		return result, fmt.Errorf("crypto_policy_signature_invalid: signature: %w", err)
	}
	header, err := objectMembers(protectedRaw)
	if err != nil {
		return result, fmt.Errorf("crypto_policy_signature_invalid: invalid protected header: %w", err)
	}
	if err := requireExactFields(header, []string{"alg", "kid", "typ"}); err != nil {
		return result, fmt.Errorf("crypto_policy_signature_invalid: protected header: %w", err)
	}
	algorithm, err := readString(header["alg"], "alg")
	if err != nil {
		return result, fmt.Errorf("crypto_policy_signature_invalid: %w", err)
	}
	if _, ok := cryptoPolicyPQAlgorithms[algorithm]; !ok {
		return result, errors.New("crypto_policy_signature_invalid: policy JWS must use an RFC 9964 ML-DSA algorithm")
	}
	kid, err := readString(header["kid"], "kid")
	if err != nil || !cryptoPolicyKIDPattern.MatchString(kid) {
		return result, errors.New("crypto_policy_signature_invalid: JWS kid is invalid")
	}
	typ, err := readString(header["typ"], "typ")
	if err != nil || typ != cryptoPolicyJWSContentType {
		return result, errors.New("crypto_policy_signature_invalid: JWS typ does not identify an ADAE crypto-policy")
	}
	canonicalHeader, err := Canonicalize(protectedRaw)
	if err != nil || !bytes.Equal(canonicalHeader, protectedRaw) {
		return result, errors.New("crypto_policy_signature_invalid: protected header is not canonical JCS JSON")
	}

	trustedKey, ok := input.TrustedKeys[kid]
	if !ok {
		return result, errors.New("crypto_policy_key_untrusted: policy signing key id is not trusted")
	}
	if trustedKey.KID != kid || trustedKey.Issuer == "" || trustedKey.Algorithm != algorithm || trustedKey.Revoked {
		return result, errors.New("crypto_policy_key_untrusted: policy signing key metadata is invalid, revoked or mismatched")
	}
	if trustedKey.NotBefore != nil && trustedKey.NotAfter != nil && !trustedKey.NotAfter.After(*trustedKey.NotBefore) {
		return result, errors.New("crypto_policy_key_untrusted: policy signing key validity window is empty")
	}
	if trustedKey.NotBefore != nil && now.Before(*trustedKey.NotBefore) {
		return result, errors.New("crypto_policy_key_untrusted: policy signing key is not yet valid")
	}
	if trustedKey.NotAfter != nil && !now.Before(*trustedKey.NotAfter) {
		return result, errors.New("crypto_policy_key_untrusted: policy signing key is expired")
	}
	params, publicKeySize, err := cryptoPolicyMLDSAParameters(algorithm)
	if err != nil || len(trustedKey.PublicKeyBytes) != publicKeySize {
		return result, errors.New("crypto_policy_key_untrusted: ML-DSA public key has an invalid algorithm or length")
	}
	publicKey, err := mldsa.NewPublicKey(params, trustedKey.PublicKeyBytes)
	if err != nil {
		return result, fmt.Errorf("crypto_policy_key_untrusted: invalid ML-DSA public key: %w", err)
	}
	signingInput := []byte(segments[0] + "." + segments[1])
	if err := mldsa.Verify(publicKey, signingInput, signature, &mldsa.Options{Context: ""}); err != nil {
		return result, errors.New("crypto_policy_signature_invalid: ML-DSA signature verification failed")
	}

	canonicalPayload, err := Canonicalize(payloadRaw)
	if err != nil || !bytes.Equal(canonicalPayload, payloadRaw) {
		return result, errors.New("crypto_policy_invalid: payload must be strict canonical JCS JSON")
	}
	policyMembers, err := objectMembers(payloadRaw)
	if err != nil {
		return result, fmt.Errorf("crypto_policy_invalid: payload must be an object: %w", err)
	}
	if err := requireExactFields(policyMembers, []string{
		"schema_version", "policy_id", "issuer", "tenant_id", "target_spiffe_id", "epoch",
		"issued_at", "not_before", "expires_at", "parent_policy_digest", "purposes",
	}); err != nil {
		return result, fmt.Errorf("crypto_policy_invalid: %w", err)
	}
	purposeMembers, err := objectMembers(policyMembers["purposes"])
	if err != nil {
		return result, fmt.Errorf("crypto_policy_invalid: purposes must be an object: %w", err)
	}
	if err := requireExactFields(purposeMembers, cryptoPolicyPurposes); err != nil {
		return result, fmt.Errorf("crypto_policy_invalid: purposes: %w", err)
	}
	tlsMembers, err := objectMembers(purposeMembers["tls_key_establishment"])
	if err != nil {
		return result, fmt.Errorf("crypto_policy_invalid: TLS purpose must be an object: %w", err)
	}
	if err := requireExactFields(tlsMembers, []string{"allowed_groups", "allow_classical_fallback"}); err != nil {
		return result, fmt.Errorf("crypto_policy_invalid: TLS purpose: %w", err)
	}
	if !bytes.Equal(bytes.TrimSpace(tlsMembers["allow_classical_fallback"]), []byte("false")) {
		return result, errors.New("crypto_policy_invalid: classical-only TLS fallback is prohibited")
	}
	for _, name := range cryptoPolicySignaturePurposes {
		members, err := objectMembers(purposeMembers[name])
		if err != nil {
			return result, fmt.Errorf("crypto_policy_invalid: %s must be an object: %w", name, err)
		}
		if err := requireExactFields(members, []string{"required_algorithms", "allowed_algorithms", "legacy_allowed_until"}); err != nil {
			return result, fmt.Errorf("crypto_policy_invalid: %s: %w", name, err)
		}
	}
	var policy CryptoPolicyPayload
	if err := json.Unmarshal(payloadRaw, &policy); err != nil {
		return result, fmt.Errorf("crypto_policy_invalid: cannot decode payload: %w", err)
	}
	if policy.SchemaVersion != CryptoPolicySchemaVersion || policy.PolicyID == "" || utf8.RuneCountInString(policy.PolicyID) > 256 ||
		policy.Issuer == "" || utf8.RuneCountInString(policy.Issuer) > 512 || policy.TenantID == "" || utf8.RuneCountInString(policy.TenantID) > 256 ||
		policy.TargetSPIFFEID == "" || utf8.RuneCountInString(policy.TargetSPIFFEID) > 512 ||
		policy.Epoch < 1 || policy.Epoch > maxCryptoPolicyEpoch {
		return result, errors.New("crypto_policy_invalid: schema version, identity or epoch is invalid")
	}
	if policy.Issuer != trustedKey.Issuer {
		return result, errors.New("crypto_policy_invalid: issuer does not match the trusted policy signing key")
	}
	if policy.TenantID != input.ExpectedTenantID {
		return result, errors.New("crypto_policy_scope_invalid: tenant scope does not match the protected action")
	}
	if policy.TargetSPIFFEID != input.ExpectedTargetSPIFFE {
		return result, errors.New("crypto_policy_scope_invalid: SPIFFE target does not match the protected workload")
	}
	policyTarget, err := spiffeid.FromString(policy.TargetSPIFFEID)
	if err != nil || policyTarget.String() != policy.TargetSPIFFEID {
		return result, errors.New("crypto_policy_scope_invalid: target is not a canonical SPIFFE ID")
	}
	if policy.Epoch < input.MinimumEpoch {
		return result, errors.New("crypto_policy_rollback: policy epoch is below the trusted high-water mark")
	}
	parentDigest := ""
	if policy.Epoch == 1 {
		if policy.ParentPolicyDigest != nil || input.ExpectedParentDigest != "" {
			return result, errors.New("crypto_policy_rollback: genesis policy must not have a parent digest")
		}
	} else {
		if policy.ParentPolicyDigest == nil || !cryptoPolicyDigestPattern.MatchString(*policy.ParentPolicyDigest) ||
			!cryptoPolicyDigestPattern.MatchString(input.ExpectedParentDigest) || *policy.ParentPolicyDigest != input.ExpectedParentDigest {
			return result, errors.New("crypto_policy_rollback: policy parent digest does not match trusted state")
		}
		parentDigest = *policy.ParentPolicyDigest
	}

	issuedAt, err := parseCryptoPolicyTime(policy.IssuedAt, "issued_at")
	if err != nil {
		return result, err
	}
	notBefore, err := parseCryptoPolicyTime(policy.NotBefore, "not_before")
	if err != nil {
		return result, err
	}
	expiresAt, err := parseCryptoPolicyTime(policy.ExpiresAt, "expires_at")
	if err != nil {
		return result, err
	}
	if issuedAt.After(now.Add(input.AllowedClockSkew)) || issuedAt.After(notBefore) || notBefore.After(now) ||
		!expiresAt.After(now) || !expiresAt.After(notBefore) || expiresAt.Sub(notBefore) > input.MaxPolicyLifetime {
		return result, errors.New("crypto_policy_time_invalid: issued, validity or expiry constraints failed")
	}
	if err := validateCryptoPolicyPurposes(policy.Purposes, expiresAt); err != nil {
		return result, err
	}

	digest := sha256.Sum256(payloadRaw)
	return VerifiedCryptoPolicy{
		policy: policy, policyDigest: "sha256:" + hex.EncodeToString(digest[:]),
		signingKID: kid, signingAlgorithm: algorithm, issuedAt: issuedAt,
		notBefore: notBefore, expiresAt: expiresAt, parentPolicyDigest: parentDigest,
	}, nil
}

// CryptoPolicyTLSObservation is built from a completed crypto/tls connection.
// Its fields are private so callers cannot fabricate a successful measurement.
type CryptoPolicyTLSObservation struct {
	tlsVersion      string
	negotiatedGroup string
	peerSPIFFEID    string
	peerCertSHA256  string
	policyDigest    string
	observedAt      time.Time
}

func (o CryptoPolicyTLSObservation) TLSVersion() string            { return o.tlsVersion }
func (o CryptoPolicyTLSObservation) NegotiatedGroup() string       { return o.negotiatedGroup }
func (o CryptoPolicyTLSObservation) PeerSPIFFEID() string          { return o.peerSPIFFEID }
func (o CryptoPolicyTLSObservation) PeerCertificateSHA256() string { return o.peerCertSHA256 }
func (o CryptoPolicyTLSObservation) PolicyDigest() string          { return o.policyDigest }
func (o CryptoPolicyTLSObservation) ObservedAt() time.Time         { return o.observedAt }

// ObserveCryptoPolicyTLSConnection reads the negotiated TLS facts directly
// from a completed crypto/tls connection, requires normal certificate-chain
// verification and an exact expected SPIFFE peer ID, and enforces the verified
// policy's validity window and hybrid group allowlist. It does not itself
// prove a local workload identity or produce a signed remote attestation; the
// caller must bind this observation to the authenticated local workload and
// protected action before relying on it as enforcement evidence.
func ObserveCryptoPolicyTLSConnection(
	policy VerifiedCryptoPolicy,
	connection *tls.Conn,
	expectedPeerSPIFFE string,
	now time.Time,
) (CryptoPolicyTLSObservation, error) {
	var observation CryptoPolicyTLSObservation
	if policy.policyDigest == "" || connection == nil {
		return observation, errors.New("crypto_policy_denied: a verified policy and live TLS connection are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if now.Before(policy.notBefore) || !now.Before(policy.expiresAt) {
		return observation, errors.New("crypto_policy_denied: verified crypto policy is not currently valid")
	}
	expectedPeer, err := spiffeid.FromString(expectedPeerSPIFFE)
	if err != nil || expectedPeer.String() != expectedPeerSPIFFE {
		return observation, errors.New("crypto_policy_denied: expected peer must be a canonical SPIFFE ID")
	}
	state := connection.ConnectionState()
	if !state.HandshakeComplete {
		return observation, errors.New("crypto_policy_denied: TLS handshake is not complete")
	}
	if state.Version != tls.VersionTLS13 {
		return observation, errors.New("crypto_policy_denied: TLS version is not TLS 1.3")
	}
	group := state.CurveID.String()
	if !contains(policy.policy.Purposes.TLSKeyEstablishment.AllowedGroups, group) {
		return observation, errors.New("crypto_policy_denied: actual negotiated TLS group is not an allowed PQ/T hybrid group")
	}
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return observation, errors.New("crypto_policy_denied: peer certificate chain was not verified")
	}
	leaf := state.PeerCertificates[0]
	matched := false
	for _, uri := range leaf.URIs {
		peerID, parseErr := spiffeid.FromURI(uri)
		if parseErr == nil && peerID.String() == expectedPeer.String() {
			matched = true
			break
		}
	}
	if !matched {
		return observation, errors.New("crypto_policy_denied: verified peer certificate does not contain the expected SPIFFE ID")
	}
	certDigest := sha256.Sum256(leaf.Raw)
	return CryptoPolicyTLSObservation{
		tlsVersion: "TLSv1.3", negotiatedGroup: group,
		peerSPIFFEID: expectedPeer.String(), peerCertSHA256: "sha256:" + hex.EncodeToString(certDigest[:]),
		policyDigest: policy.policyDigest, observedAt: now,
	}, nil
}

// CheckCryptoPolicyTLS verifies measured TLS 1.3 negotiation results.
// The caller must independently authenticate the measurement source and bind
// it to the protected connection, workload identity and action.
func CheckCryptoPolicyTLS(policy VerifiedCryptoPolicy, tlsVersion, negotiatedGroup string) error {
	return CheckCryptoPolicyTLSAt(policy, tlsVersion, negotiatedGroup, time.Now().UTC())
}

// CheckCryptoPolicyTLSAt evaluates measured TLS values at an explicit decision time.
// The policy is valid on [not_before, expires_at), matching the live observer.
func CheckCryptoPolicyTLSAt(policy VerifiedCryptoPolicy, tlsVersion, negotiatedGroup string, now time.Time) error {
	if policy.policyDigest == "" {
		return errors.New("crypto_policy_denied: a verified policy is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if now.Before(policy.notBefore) || !now.Before(policy.expiresAt) {
		return errors.New("crypto_policy_denied: crypto policy is not currently valid")
	}
	if tlsVersion != "TLSv1.3" {
		return errors.New("crypto_policy_denied: TLS version is not TLS 1.3")
	}
	if !contains(policy.policy.Purposes.TLSKeyEstablishment.AllowedGroups, negotiatedGroup) {
		return errors.New("crypto_policy_denied: actual negotiated TLS group is not an allowed PQ/T hybrid group")
	}
	return nil
}

// CheckCryptoPolicySignatureAlgorithms requires the full PQ algorithm set for
// the requested purpose. Signature bytes and key bindings must be verified by
// the caller; this function only enforces the authenticated algorithm set.
func CheckCryptoPolicySignatureAlgorithms(policy VerifiedCryptoPolicy, purpose string, observed []string, now time.Time) error {
	if policy.policyDigest == "" {
		return errors.New("crypto_policy_denied: a verified policy is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if now.Before(policy.notBefore) || !now.Before(policy.expiresAt) {
		return errors.New("crypto_policy_denied: crypto policy is not currently valid")
	}
	var requirement CryptoPolicySignaturePurpose
	switch purpose {
	case "delegation_signature":
		requirement = policy.policy.Purposes.DelegationSignature
	case "revocation_signature":
		requirement = policy.policy.Purposes.RevocationSignature
	case "evidence_signature":
		requirement = policy.policy.Purposes.EvidenceSignature
	default:
		return errors.New("crypto_policy_denied: unknown signature purpose")
	}
	if len(observed) == 0 || hasDuplicateOrEmptyString(observed) {
		return errors.New("crypto_policy_denied: observed signature algorithm set is empty, malformed or duplicated")
	}
	for _, algorithm := range observed {
		if !contains(requirement.AllowedAlgorithms, algorithm) {
			return errors.New("crypto_policy_denied: observed signature set contains an algorithm not allowed by policy")
		}
	}
	for _, algorithm := range requirement.RequiredAlgorithms {
		if !contains(observed, algorithm) {
			return errors.New("crypto_policy_denied: one or more policy-required PQ signatures are missing")
		}
	}
	for _, algorithm := range observed {
		if _, legacy := cryptoPolicyLegacyAlgorithms[algorithm]; legacy {
			if requirement.LegacyAllowedUntil == nil {
				return errors.New("crypto_policy_denied: legacy signature has no valid transition deadline")
			}
			deadline, err := parseCryptoPolicyTime(*requirement.LegacyAllowedUntil, "legacy_allowed_until")
			if err != nil || !now.Before(deadline) {
				return errors.New("crypto_policy_denied: legacy signature appeared after its approved transition deadline")
			}
		}
	}
	return nil
}

func validateCryptoPolicyPurposes(purposes CryptoPolicyPurposes, policyExpiresAt time.Time) error {
	if purposes.TLSKeyEstablishment.AllowClassicalFallback {
		return errors.New("crypto_policy_invalid: classical-only TLS fallback is prohibited")
	}
	if len(purposes.TLSKeyEstablishment.AllowedGroups) == 0 || hasDuplicateOrEmptyString(purposes.TLSKeyEstablishment.AllowedGroups) {
		return errors.New("crypto_policy_invalid: TLS allowed groups must be unique and non-empty")
	}
	for _, group := range purposes.TLSKeyEstablishment.AllowedGroups {
		if _, ok := cryptoPolicyHybridGroups[group]; !ok {
			return errors.New("crypto_policy_invalid: TLS policy includes a non-RFC-10024 hybrid group")
		}
	}
	for _, name := range cryptoPolicySignaturePurposes {
		var requirement CryptoPolicySignaturePurpose
		switch name {
		case "delegation_signature":
			requirement = purposes.DelegationSignature
		case "revocation_signature":
			requirement = purposes.RevocationSignature
		case "evidence_signature":
			requirement = purposes.EvidenceSignature
		}
		if len(requirement.RequiredAlgorithms) == 0 || len(requirement.AllowedAlgorithms) == 0 ||
			hasDuplicateOrEmptyString(requirement.RequiredAlgorithms) || hasDuplicateOrEmptyString(requirement.AllowedAlgorithms) {
			return fmt.Errorf("crypto_policy_invalid: %s algorithms must be unique and non-empty", name)
		}
		allowed := make(map[string]struct{}, len(requirement.AllowedAlgorithms))
		for _, algorithm := range requirement.AllowedAlgorithms {
			if _, pq := cryptoPolicyPQAlgorithms[algorithm]; !pq {
				if _, legacy := cryptoPolicyLegacyAlgorithms[algorithm]; !legacy {
					return fmt.Errorf("crypto_policy_invalid: %s allows an unknown signature algorithm", name)
				}
			}
			allowed[algorithm] = struct{}{}
		}
		for _, algorithm := range requirement.RequiredAlgorithms {
			if _, pq := cryptoPolicyPQAlgorithms[algorithm]; !pq {
				return fmt.Errorf("crypto_policy_invalid: %s must require one or more PQ signature algorithms", name)
			}
			if _, ok := allowed[algorithm]; !ok {
				return fmt.Errorf("crypto_policy_invalid: %s required algorithms must also be allowed", name)
			}
		}
		legacyAllowed := false
		for _, algorithm := range requirement.AllowedAlgorithms {
			if _, ok := cryptoPolicyLegacyAlgorithms[algorithm]; ok {
				legacyAllowed = true
			}
		}
		if legacyAllowed {
			if requirement.LegacyAllowedUntil == nil {
				return fmt.Errorf("crypto_policy_invalid: %s legacy algorithms require a bounded deadline", name)
			}
			deadline, err := parseCryptoPolicyTime(*requirement.LegacyAllowedUntil, name+" legacy_allowed_until")
			if err != nil || deadline.After(policyExpiresAt) {
				return fmt.Errorf("crypto_policy_invalid: %s legacy exception is invalid or outlives the policy", name)
			}
		} else if requirement.LegacyAllowedUntil != nil {
			return fmt.Errorf("crypto_policy_invalid: %s has a legacy deadline but permits no legacy algorithm", name)
		}
	}
	return nil
}

func parseCryptoPolicyTime(value, field string) (time.Time, error) {
	if !cryptoPolicyUTCTimePattern.MatchString(value) {
		return time.Time{}, fmt.Errorf("crypto_policy_time_invalid: %s must be an RFC 3339 UTC timestamp ending in Z", field)
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.Year() < 1 || !strings.Contains(value, "T") || len(value) < len("2006-01-02T15:04:05Z") {
		return time.Time{}, fmt.Errorf("crypto_policy_time_invalid: %s must be a valid RFC 3339 UTC timestamp", field)
	}
	return parsed.UTC(), nil
}

func cryptoPolicyMLDSAParameters(algorithm string) (mldsa.Parameters, int, error) {
	switch algorithm {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), 1312, nil
	case "ML-DSA-65":
		return mldsa.MLDSA65(), 1952, nil
	case "ML-DSA-87":
		return mldsa.MLDSA87(), 2592, nil
	default:
		return mldsa.Parameters{}, 0, errors.New("unsupported ML-DSA algorithm")
	}
}

func decodeCryptoPolicySegment(value string) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") {
		return nil, errors.New("base64url segment must be non-empty and unpadded")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("base64url segment is not canonical")
	}
	return decoded, nil
}

func hasDuplicateOrEmptyString(values []string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			return true
		}
		if _, exists := seen[value]; exists {
			return true
		}
		seen[value] = struct{}{}
	}
	return false
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return false
		}
	}
	return true
}
