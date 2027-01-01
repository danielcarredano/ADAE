package verifier

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	revocationAckProfile = "adae-revocation-ack/1"
	revocationAckType    = "adae-revocation-ack+jws"
	revocationProbeProto = "adae-conformance/revocation-freshness/1"
	defaultAckMaxAge     = int64(300)
	defaultClockSkew     = int64(30)
	defaultStatusMaxAge  = int64(5)
)

var lowercaseSHA256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// VerifiedRevocationAck is the authenticated acknowledgement claim set. It is
// evidence only; callers still need an atomic durable JTI/replay check before
// accepting it as a new acknowledgement event.
type VerifiedRevocationAck struct {
	TenantID      string `json:"tenant_id"`
	ConsumerID    string `json:"consumer_id"`
	EventDigest   string `json:"event_digest"`
	ConsumerEpoch int64  `json:"consumer_epoch"`
	IssuedAt      int64  `json:"issued_at"`
	JTI           string `json:"jti"`
	KeyID         string `json:"key_id"`
}

// RevocationAckRequest contains host-authenticated event and consumer context.
// TrustedConsumerKeys must come from server-owned configuration, and the
// expected tenant/event/epoch values must come from the durable ledger.
type RevocationAckRequest struct {
	CompactJWS            string
	TrustedConsumerKeys   map[string]json.RawMessage
	ExpectedTenantID      string
	ExpectedConsumerID    string
	ExpectedEventDigest   string
	ExpectedConsumerEpoch int64
	Now                   time.Time
	MaxAgeSeconds         int64
	ClockSkewSeconds      int64
}

// VerifyRevocationAckJWS independently verifies an ADAE EdDSA acknowledgement
// and binds it to the exact expected tenant, consumer, event digest and epoch.
func VerifyRevocationAckJWS(request RevocationAckRequest) (VerifiedRevocationAck, error) {
	var verified VerifiedRevocationAck
	if len(request.CompactJWS) == 0 || len(request.CompactJWS) > 8192 {
		return verified, errors.New("revocation acknowledgement JWS is missing or too large")
	}
	parts := strings.Split(request.CompactJWS, ".")
	if len(parts) != 3 {
		return verified, errors.New("revocation acknowledgement must be compact JWS")
	}
	headerRaw, err := decodeCanonicalBase64URLAny(parts[0])
	if err != nil {
		return verified, fmt.Errorf("protected header encoding: %w", err)
	}
	payloadRaw, err := decodeCanonicalBase64URLAny(parts[1])
	if err != nil {
		return verified, fmt.Errorf("payload encoding: %w", err)
	}
	signature, err := decodeCanonicalBase64URL(parts[2], ed25519.SignatureSize)
	if err != nil {
		return verified, fmt.Errorf("signature encoding: %w", err)
	}
	header, err := objectMembers(headerRaw)
	if err != nil {
		return verified, fmt.Errorf("protected header: %w", err)
	}
	if err := requireExactFields(header, []string{"alg", "kid", "typ"}); err != nil {
		return verified, fmt.Errorf("protected header: %w", err)
	}
	algorithm, err := readString(header["alg"], "alg")
	if err != nil || algorithm != "EdDSA" {
		return verified, errors.New("unsupported revocation acknowledgement algorithm")
	}
	typ, err := readString(header["typ"], "typ")
	if err != nil || typ != revocationAckType {
		return verified, errors.New("unsupported revocation acknowledgement type")
	}
	keyID, err := readString(header["kid"], "kid")
	if err != nil {
		return verified, errors.New("revocation acknowledgement key ID is missing")
	}
	jwkRaw, ok := request.TrustedConsumerKeys[keyID]
	if !ok {
		return verified, errors.New("revocation acknowledgement key is not trusted")
	}
	publicKey, err := decodeRevocationConsumerJWK(jwkRaw, keyID)
	if err != nil {
		return verified, fmt.Errorf("trusted acknowledgement key: %w", err)
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(publicKey, signingInput, signature) {
		return verified, errors.New("revocation acknowledgement signature did not verify")
	}

	payload, err := objectMembers(payloadRaw)
	if err != nil {
		return verified, fmt.Errorf("revocation acknowledgement payload: %w", err)
	}
	required := []string{"profile", "tenant_id", "consumer_id", "event_digest", "consumer_epoch", "issued_at", "jti"}
	if err := requireExactFields(payload, required); err != nil {
		return verified, fmt.Errorf("revocation acknowledgement payload: %w", err)
	}
	profile, err := readString(payload["profile"], "profile")
	if err != nil || profile != revocationAckProfile {
		return verified, errors.New("unsupported revocation acknowledgement payload profile")
	}
	tenantID, err := readString(payload["tenant_id"], "tenant_id")
	if err != nil || tenantID != request.ExpectedTenantID {
		return verified, errors.New("revocation acknowledgement tenant mismatch")
	}
	consumerID, err := readString(payload["consumer_id"], "consumer_id")
	if err != nil || consumerID != request.ExpectedConsumerID {
		return verified, errors.New("revocation acknowledgement consumer mismatch")
	}
	eventDigest, err := readString(payload["event_digest"], "event_digest")
	if err != nil || eventDigest != request.ExpectedEventDigest {
		return verified, errors.New("revocation acknowledgement event digest mismatch")
	}
	epoch, err := readInteger(payload["consumer_epoch"], "consumer_epoch")
	if err != nil || epoch != request.ExpectedConsumerEpoch {
		return verified, errors.New("revocation acknowledgement epoch mismatch")
	}
	issuedAt, err := readInteger(payload["issued_at"], "issued_at")
	if err != nil {
		return verified, errors.New("revocation acknowledgement issued_at must be a non-negative integer")
	}
	jti, err := readString(payload["jti"], "jti")
	if err != nil {
		return verified, errors.New("revocation acknowledgement jti is invalid")
	}
	jtiLength := utf8.RuneCountInString(jti)
	if jtiLength < 16 || jtiLength > 128 {
		return verified, errors.New("revocation acknowledgement jti must contain 16..128 characters")
	}

	maxAge := request.MaxAgeSeconds
	if maxAge == 0 {
		maxAge = defaultAckMaxAge
	}
	clockSkew := request.ClockSkewSeconds
	if maxAge < 1 || clockSkew < 0 {
		return verified, errors.New("acknowledgement age/skew policy is invalid")
	}
	if request.Now.IsZero() {
		return verified, errors.New("now must be a non-zero time")
	}
	nowEpoch := request.Now.Unix()
	if issuedAt > nowEpoch && issuedAt-nowEpoch > clockSkew {
		return verified, errors.New("revocation acknowledgement is future-dated")
	}
	if nowEpoch > issuedAt && nowEpoch-issuedAt > maxAge {
		return verified, errors.New("revocation acknowledgement has expired")
	}
	if !lowercaseSHA256.MatchString(request.ExpectedEventDigest) {
		return verified, errors.New("expected event digest must be lowercase SHA-256 hex")
	}
	return VerifiedRevocationAck{
		TenantID: tenantID, ConsumerID: consumerID, EventDigest: eventDigest,
		ConsumerEpoch: epoch, IssuedAt: issuedAt, JTI: jti, KeyID: keyID,
	}, nil
}

func decodeCanonicalBase64URLAny(value string) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") {
		return nil, errors.New("base64url must be non-empty and unpadded")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("non-canonical base64url encoding")
	}
	return decoded, nil
}

func decodeRevocationConsumerJWK(raw json.RawMessage, expectedKeyID string) (ed25519.PublicKey, error) {
	members, err := objectMembers(raw)
	if err != nil {
		return nil, err
	}
	if _, exists := members["d"]; exists {
		return nil, errors.New("private JWK members are forbidden")
	}
	for _, privateMember := range []string{"p", "q", "dp", "dq", "qi", "oth"} {
		if _, exists := members[privateMember]; exists {
			return nil, errors.New("private JWK members are forbidden")
		}
	}
	kty, err := readString(members["kty"], "kty")
	if err != nil || kty != "OKP" {
		return nil, errors.New("trusted key is not an OKP JWK")
	}
	curve, err := readString(members["crv"], "crv")
	if err != nil || curve != "Ed25519" {
		return nil, errors.New("trusted key is not an Ed25519 JWK")
	}
	if rawKid, ok := members["kid"]; ok {
		kid, err := readString(rawKid, "kid")
		if err != nil || kid != expectedKeyID {
			return nil, errors.New("trusted JWK key ID mismatch")
		}
	}
	if rawAlg, ok := members["alg"]; ok {
		alg, err := readString(rawAlg, "alg")
		if err != nil || alg != "EdDSA" {
			return nil, errors.New("trusted JWK algorithm mismatch")
		}
	}
	x, err := readString(members["x"], "x")
	if err != nil {
		return nil, err
	}
	decoded, err := decodeCanonicalBase64URL(x, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("trusted JWK public coordinate: %w", err)
	}
	return ed25519.PublicKey(decoded), nil
}

// RevocationFreshnessStatus is a database-derived watermark snapshot. Its
// timestamps are strings so a caller cannot silently turn a timezone-naive
// timestamp into a valid UTC time during deserialization.
type RevocationFreshnessStatus struct {
	TenantID           string
	ConsumerID         string
	CurrentEpoch       int64
	AcknowledgedEpoch  int64
	LatestEventDigest  *string
	CheckedAt          string
	HistoryIntegrityOK bool
	PendingEpoch       *int64
	LastAckReceivedAt  *string
	Now                string
	MaxCacheAgeSeconds int64
	ClockSkewSeconds   int64
}

// AssertFresh rejects incomplete, corrupt, stale, future-dated or inconsistent
// status. The checked_at timestamp must originate from a trusted ledger query.
func (status RevocationFreshnessStatus) AssertFresh() error {
	maxCacheAge := status.MaxCacheAgeSeconds
	clockSkew := status.ClockSkewSeconds
	if maxCacheAge < 0 || clockSkew < 0 {
		return errors.New("revocation freshness age/skew policy is invalid")
	}
	checkedAt, err := time.Parse(time.RFC3339Nano, status.CheckedAt)
	if err != nil {
		return errors.New("ledger freshness checked_at must be timezone-aware ISO-8601")
	}
	now, err := time.Parse(time.RFC3339Nano, status.Now)
	if err != nil {
		return errors.New("verifier now must be timezone-aware ISO-8601")
	}
	if !status.HistoryIntegrityOK {
		return errors.New("revocation epoch history is incomplete or inconsistent")
	}
	if status.CurrentEpoch < 0 || status.AcknowledgedEpoch < 0 {
		return errors.New("revocation watermark contains a negative epoch")
	}
	if status.AcknowledgedEpoch > status.CurrentEpoch {
		return errors.New("consumer watermark is ahead of the durable revocation head")
	}
	if status.AcknowledgedEpoch != status.CurrentEpoch {
		return errors.New("consumer has not acknowledged the durable revocation head")
	}
	if status.CurrentEpoch == 0 && status.LatestEventDigest != nil {
		return errors.New("empty revocation history has a non-empty head digest")
	}
	if status.CurrentEpoch > 0 {
		if status.LatestEventDigest == nil || !lowercaseSHA256.MatchString(*status.LatestEventDigest) {
			return errors.New("durable revocation head digest is invalid")
		}
	}
	age := now.Sub(checkedAt).Seconds()
	if age < -float64(clockSkew) {
		return errors.New("ledger freshness check is unexpectedly future-dated")
	}
	// A timestamp inside the allowed clock skew has effective age zero.
	// Explicit zero cache age always disables reuse, as in Python.
	if age < 0 {
		age = 0
	}
	// Freshness is the half-open interval [0, max). An age equal to the
	// maximum is stale.
	if age >= float64(maxCacheAge) {
		return errors.New("revocation status cache age is not below configured maximum")
	}
	return nil
}

// RevocationProbeOutcome is the result shape used by the open profile adapter.
type RevocationProbeOutcome struct {
	Decision   string `json:"decision"`
	ReasonCode string `json:"reason_code,omitempty"`
}

// EvaluateRevocationFreshnessProbe consumes one isolated, expectation-free
// profile probe. Expected verdicts must remain in the runner, never the request.
func EvaluateRevocationFreshnessProbe(raw []byte) RevocationProbeOutcome {
	members, err := objectMembers(raw)
	if err != nil || requireExactFields(members, []string{"protocol", "case_id", "operation", "input"}) != nil {
		return RevocationProbeOutcome{Decision: "error", ReasonCode: "invalid_probe"}
	}
	protocol, err := readString(members["protocol"], "protocol")
	if err != nil || protocol != revocationProbeProto {
		return RevocationProbeOutcome{Decision: "error", ReasonCode: "invalid_probe"}
	}
	if _, err := readString(members["case_id"], "case_id"); err != nil {
		return RevocationProbeOutcome{Decision: "error", ReasonCode: "invalid_probe"}
	}
	operation, err := readString(members["operation"], "operation")
	if err != nil {
		return RevocationProbeOutcome{Decision: "error", ReasonCode: "invalid_probe"}
	}
	input, err := objectMembers(members["input"])
	if err != nil {
		return RevocationProbeOutcome{Decision: "error", ReasonCode: "invalid_probe"}
	}
	if operation == "verify_revocation_ack" {
		if verifyAckProbe(input) != nil {
			return RevocationProbeOutcome{Decision: "reject", ReasonCode: "revocation_check_rejected"}
		}
		return RevocationProbeOutcome{Decision: "accept"}
	}
	if operation == "assert_revocation_freshness" {
		if verifyFreshnessProbe(input) != nil {
			return RevocationProbeOutcome{Decision: "reject", ReasonCode: "revocation_check_rejected"}
		}
		return RevocationProbeOutcome{Decision: "accept"}
	}
	return RevocationProbeOutcome{Decision: "error", ReasonCode: "unsupported_operation"}
}

func verifyAckProbe(input map[string]json.RawMessage) error {
	required := []string{"compact_jws", "trusted_consumer_keys", "expected_tenant_id", "expected_consumer_id", "expected_event_digest", "expected_consumer_epoch", "now"}
	if err := requireExactFields(input, required); err != nil {
		return err
	}
	compact, err := readString(input["compact_jws"], "compact_jws")
	if err != nil {
		return err
	}
	tenant, err := readString(input["expected_tenant_id"], "expected_tenant_id")
	if err != nil {
		return err
	}
	consumer, err := readString(input["expected_consumer_id"], "expected_consumer_id")
	if err != nil {
		return err
	}
	digest, err := readString(input["expected_event_digest"], "expected_event_digest")
	if err != nil {
		return err
	}
	epoch, err := readInteger(input["expected_consumer_epoch"], "expected_consumer_epoch")
	if err != nil {
		return err
	}
	nowText, err := readString(input["now"], "now")
	if err != nil {
		return err
	}
	now, err := time.Parse(time.RFC3339Nano, nowText)
	if err != nil {
		return errors.New("now must be timezone-aware ISO-8601")
	}
	keys, err := objectMembers(input["trusted_consumer_keys"])
	if err != nil {
		return errors.New("trusted_consumer_keys must be a JSON object")
	}
	_, err = VerifyRevocationAckJWS(RevocationAckRequest{
		CompactJWS: compact, TrustedConsumerKeys: keys,
		ExpectedTenantID: tenant, ExpectedConsumerID: consumer,
		ExpectedEventDigest: digest, ExpectedConsumerEpoch: epoch,
		Now: now, MaxAgeSeconds: defaultAckMaxAge, ClockSkewSeconds: defaultClockSkew,
	})
	return err
}

func verifyFreshnessProbe(input map[string]json.RawMessage) error {
	required := []string{"tenant_id", "consumer_id", "current_epoch", "acknowledged_epoch", "latest_event_digest", "checked_at", "history_integrity_ok", "pending_epoch", "last_ack_received_at", "now"}
	if err := requireExactFields(input, required); err != nil {
		return err
	}
	var tenant, consumer, checkedAt, now string
	if err := json.Unmarshal(input["tenant_id"], &tenant); err != nil {
		return err
	}
	if err := json.Unmarshal(input["consumer_id"], &consumer); err != nil {
		return err
	}
	if err := json.Unmarshal(input["checked_at"], &checkedAt); err != nil {
		return err
	}
	if err := json.Unmarshal(input["now"], &now); err != nil {
		return err
	}
	if string(input["last_ack_received_at"]) != "null" {
		var lastAck string
		if err := json.Unmarshal(input["last_ack_received_at"], &lastAck); err != nil {
			return errors.New("last_ack_received_at must be a timestamp string or null")
		}
	}
	current, err := readSignedInteger(input["current_epoch"], "current_epoch")
	if err != nil {
		return err
	}
	acknowledged, err := readSignedInteger(input["acknowledged_epoch"], "acknowledged_epoch")
	if err != nil {
		return err
	}
	var historyOK bool
	if err := json.Unmarshal(input["history_integrity_ok"], &historyOK); err != nil {
		return err
	}
	var digest *string
	if string(input["latest_event_digest"]) != "null" {
		var value string
		if err := json.Unmarshal(input["latest_event_digest"], &value); err != nil {
			return err
		}
		digest = &value
	}
	return (RevocationFreshnessStatus{
		TenantID: tenant, ConsumerID: consumer, CurrentEpoch: current,
		AcknowledgedEpoch: acknowledged, LatestEventDigest: digest,
		CheckedAt: checkedAt, HistoryIntegrityOK: historyOK, Now: now,
		MaxCacheAgeSeconds: defaultStatusMaxAge, ClockSkewSeconds: defaultClockSkew,
	}).AssertFresh()
}

func readSignedInteger(raw []byte, name string) (int64, error) {
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		return 0, err
	}
	var number json.Number
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&number); err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	text := number.String()
	if strings.ContainsAny(text, ".eE+") || text == "" || text == "-" {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < -maxSafeInteger || value > maxSafeInteger {
		return 0, fmt.Errorf("%s is outside the safe integer range", name)
	}
	return value, nil
}

// RevocationDigest returns the SHA-256 digest used by test adapters and
// callers constructing the expected event-binding context.
func RevocationDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return fmt.Sprintf("%x", digest[:])
}
