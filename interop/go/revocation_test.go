package verifier

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type revocationManifest struct {
	SuiteID  string `json:"suite_id"`
	Version  string `json:"version"`
	Protocol string `json:"protocol"`
	Cases    []struct {
		ID               string `json:"id"`
		Title            string `json:"title"`
		ExpectedDecision string `json:"expected_decision"`
		Mutation         string `json:"mutation"`
	} `json:"cases"`
}

func loadRevocationManifest(t *testing.T) revocationManifest {
	t.Helper()
	candidates := []string{
		filepath.Join("testdata", "revocation_freshness_v1.json"),
		filepath.Join("interop", "go", "testdata", "revocation_freshness_v1.json"),
	}
	var raw []byte
	var err error
	for _, candidate := range candidates {
		raw, err = os.ReadFile(candidate)
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("read revocation profile manifest: %v", err)
	}
	var manifest revocationManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	return manifest
}

func revocationTestKey(caseID string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ADAE revocation freshness Go test key:" + caseID))
	return ed25519.NewKeyFromSeed(seed[:])
}

func signRevocationFixture(t *testing.T, key ed25519.PrivateKey, header, payload map[string]any) string {
	t.Helper()
	headerRaw, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerRaw)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadRaw)
	input := encodedHeader + "." + encodedPayload
	signature := ed25519.Sign(key, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func ackFixture(t *testing.T, caseID string, now time.Time) (map[string]any, ed25519.PrivateKey) {
	t.Helper()
	key := revocationTestKey(caseID)
	publicKey := key.Public().(ed25519.PublicKey)
	keyID := "consumer-key-1"
	event := sha256.Sum256([]byte("adae-revocation-event-fixture"))
	digest := fmt.Sprintf("%x", event[:])
	payload := map[string]any{
		"profile":        revocationAckProfile,
		"tenant_id":      "tenant-1",
		"consumer_id":    "consumer-a",
		"event_digest":   digest,
		"consumer_epoch": int64(7),
		"issued_at":      now.Unix(),
		"jti":            "acknowledgement-id-0001",
	}
	header := map[string]any{"alg": "EdDSA", "kid": keyID, "typ": revocationAckType}
	token := signRevocationFixture(t, key, header, payload)
	jwk := map[string]any{
		"kty": "OKP", "crv": "Ed25519", "kid": keyID, "alg": "EdDSA", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(publicKey),
	}
	return map[string]any{
		"compact_jws":             token,
		"trusted_consumer_keys":   map[string]any{keyID: jwk},
		"expected_tenant_id":      "tenant-1",
		"expected_consumer_id":    "consumer-a",
		"expected_event_digest":   digest,
		"expected_consumer_epoch": int64(7),
		"now":                     now.Format(time.RFC3339Nano),
	}, key
}

func parseFixturePayload(t *testing.T, compact string) map[string]any {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("fixture compact JWS has %d segments", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func validAckHeader() map[string]any {
	return map[string]any{"alg": "EdDSA", "kid": "consumer-key-1", "typ": revocationAckType}
}

func ackMutation(t *testing.T, mutation, caseID string, now time.Time) map[string]any {
	t.Helper()
	values, key := ackFixture(t, caseID, now)
	parts := strings.Split(values["compact_jws"].(string), ".")
	payload := parseFixturePayload(t, values["compact_jws"].(string))
	header := validAckHeader()
	switch mutation {
	case "valid_ack":
	case "forged_signature":
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		signature[0] ^= 1
		values["compact_jws"] = parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(signature)
	case "untrusted_key":
		values["trusted_consumer_keys"] = map[string]any{}
	case "wrong_algorithm":
		header["alg"] = "HS256"
		values["compact_jws"] = signRevocationFixture(t, key, header, payload)
	case "wrong_type":
		header["typ"] = "JWT"
		values["compact_jws"] = signRevocationFixture(t, key, header, payload)
	case "extra_header_field":
		header["crit"] = []string{"test"}
		values["compact_jws"] = signRevocationFixture(t, key, header, payload)
	case "tenant_substitution":
		payload["tenant_id"] = "tenant-other"
	case "consumer_substitution":
		payload["consumer_id"] = "consumer-other"
	case "event_digest_substitution":
		payload["event_digest"] = strings.Repeat("f", 64)
	case "epoch_substitution":
		payload["consumer_epoch"] = int64(8)
	case "future_issued_at":
		payload["issued_at"] = now.Add(120 * time.Second).Unix()
	case "expired_ack":
		payload["issued_at"] = now.Add(-600 * time.Second).Unix()
	case "negative_issued_at":
		payload["issued_at"] = int64(-1)
	case "short_jti":
		payload["jti"] = "short"
	case "extra_payload_field":
		payload["unexpected"] = "not-allowed"
	case "missing_payload_field":
		delete(payload, "consumer_epoch")
	case "short_signature":
		values["compact_jws"] = parts[0] + "." + parts[1] + ".AA"
	case "trusted_jwk_kid_mismatch":
		keys := values["trusted_consumer_keys"].(map[string]any)
		jwk := keys["consumer-key-1"].(map[string]any)
		jwk["kid"] = "other-key"
	case "trusted_jwk_algorithm_mismatch":
		keys := values["trusted_consumer_keys"].(map[string]any)
		jwk := keys["consumer-key-1"].(map[string]any)
		jwk["alg"] = "RS256"
	case "invalid_expected_digest":
		payload["event_digest"] = "bad"
		values["expected_event_digest"] = "bad"
	case "malformed_compact_jws":
		values["compact_jws"] = "not-a-compact-jws"
	case "missing_kid":
		delete(header, "kid")
		values["compact_jws"] = signRevocationFixture(t, key, header, payload)
	default:
		t.Fatalf("unknown ack mutation %q", mutation)
	}
	// Re-sign all claim/header mutations. Signature tamper and malformed compact
	// cases intentionally retain their already-mutated token representation.
	switch mutation {
	case "tenant_substitution", "consumer_substitution", "event_digest_substitution", "epoch_substitution", "future_issued_at", "expired_ack", "negative_issued_at", "short_jti", "extra_payload_field", "missing_payload_field", "invalid_expected_digest":
		values["compact_jws"] = signRevocationFixture(t, key, header, payload)
	}
	return values
}

func freshnessFixture(now time.Time) map[string]any {
	head := sha256.Sum256([]byte("head"))
	lastAck := now.Add(-time.Second).Format(time.RFC3339Nano)
	return map[string]any{
		"tenant_id": "tenant-1", "consumer_id": "consumer-a",
		"current_epoch": int64(7), "acknowledged_epoch": int64(7),
		"latest_event_digest":  fmt.Sprintf("%x", head[:]),
		"checked_at":           now.Add(-time.Second).Format(time.RFC3339Nano),
		"history_integrity_ok": true, "pending_epoch": nil,
		"last_ack_received_at": lastAck,
		"now":                  now.Format(time.RFC3339Nano),
	}
}

func freshnessMutation(mutation string, now time.Time) map[string]any {
	values := freshnessFixture(now)
	switch mutation {
	case "fresh_nonempty":
	case "fresh_empty":
		values["current_epoch"] = int64(0)
		values["acknowledged_epoch"] = int64(0)
		values["latest_event_digest"] = nil
		values["last_ack_received_at"] = nil
	case "acknowledgement_lag":
		values["acknowledged_epoch"] = int64(6)
	case "acknowledgement_ahead":
		values["acknowledged_epoch"] = int64(8)
	case "broken_history":
		values["history_integrity_ok"] = false
	case "negative_current_epoch":
		values["current_epoch"] = int64(-1)
		values["acknowledged_epoch"] = int64(-1)
	case "negative_acknowledged_epoch":
		values["acknowledged_epoch"] = int64(-1)
	case "empty_history_digest":
		values["current_epoch"] = int64(0)
		values["acknowledged_epoch"] = int64(0)
		values["latest_event_digest"] = strings.Repeat("a", 64)
	case "malformed_head_digest":
		values["latest_event_digest"] = strings.Repeat("g", 64)
	case "stale_check":
		values["checked_at"] = now.Add(-10 * time.Second).Format(time.RFC3339Nano)
	case "age_below_max":
		values["checked_at"] = now.Add(-4 * time.Second).Format(time.RFC3339Nano)
	case "age_at_max":
		values["checked_at"] = now.Add(-5 * time.Second).Format(time.RFC3339Nano)
	case "age_above_max":
		values["checked_at"] = now.Add(-6 * time.Second).Format(time.RFC3339Nano)
	case "future_check":
		values["checked_at"] = now.Add(60 * time.Second).Format(time.RFC3339Nano)
	case "naive_checked_at":
		values["checked_at"] = now.UTC().Format("2006-01-02T15:04:05")
	case "naive_now":
		values["now"] = now.UTC().Format("2006-01-02T15:04:05")
	default:
		panic("unknown freshness mutation: " + mutation)
	}
	return values
}

func TestPublishedRevocationFreshnessConformance(t *testing.T) {
	manifest := loadRevocationManifest(t)
	if manifest.SuiteID != "adae.revocation-freshness.v1" || manifest.Protocol != revocationProbeProto {
		t.Fatalf("unexpected manifest identity: %+v", manifest)
	}
	if len(manifest.Cases) != 38 {
		t.Fatalf("expected 38 published cases, got %d", len(manifest.Cases))
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	ackCount, freshCount := 0, 0
	for _, tc := range manifest.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			var input map[string]any
			operation := "verify_revocation_ack"
			if strings.HasPrefix(tc.ID, "ACK-") {
				ackCount++
				input = ackMutation(t, tc.Mutation, tc.ID, now)
			} else {
				freshCount++
				operation = "assert_revocation_freshness"
				input = freshnessMutation(tc.Mutation, now)
			}
			probe := map[string]any{"protocol": revocationProbeProto, "case_id": tc.ID, "operation": operation, "input": input}
			raw, err := json.Marshal(probe)
			if err != nil {
				t.Fatal(err)
			}
			outcome := EvaluateRevocationFreshnessProbe(raw)
			if outcome.Decision != tc.ExpectedDecision {
				t.Fatalf("decision mismatch: got %s (%s), want %s; request=%s", outcome.Decision, outcome.ReasonCode, tc.ExpectedDecision, raw)
			}
		})
	}
	if ackCount != 22 || freshCount != 16 {
		t.Fatalf("published coverage mismatch: ack=%d freshness=%d", ackCount, freshCount)
	}
}

func TestRevocationAckRejectsDuplicateMembersAndPrivateJWK(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	values, key := ackFixture(t, "strict-edge", now)
	public := key.Public().(ed25519.PublicKey)
	digest := values["expected_event_digest"].(string)
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "consumer-key-1", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(public)}
	payload := map[string]any{"profile": revocationAckProfile, "tenant_id": "tenant-1", "consumer_id": "consumer-a", "event_digest": digest, "consumer_epoch": int64(7), "issued_at": now.Unix(), "jti": "acknowledgement-id-0001"}
	header := validAckHeader()
	token := signRevocationFixture(t, key, header, payload)
	keys := map[string]json.RawMessage{}
	encoded, _ := json.Marshal(jwk)
	keys["consumer-key-1"] = encoded
	request := RevocationAckRequest{CompactJWS: token, TrustedConsumerKeys: keys, ExpectedTenantID: "tenant-1", ExpectedConsumerID: "consumer-a", ExpectedEventDigest: digest, ExpectedConsumerEpoch: 7, Now: now}
	if _, err := VerifyRevocationAckJWS(request); err != nil {
		t.Fatalf("valid signed acknowledgement rejected: %v", err)
	}
	privateJWK := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "consumer-key-1", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(public), "d": base64.RawURLEncoding.EncodeToString(key.Seed())}
	encoded, _ = json.Marshal(privateJWK)
	request.TrustedConsumerKeys = map[string]json.RawMessage{"consumer-key-1": encoded}
	if _, err := VerifyRevocationAckJWS(request); err == nil {
		t.Fatal("private JWK member unexpectedly accepted")
	}
	request.TrustedConsumerKeys = keys
	parts := strings.Split(token, ".")
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	duplicatePayload := strings.Replace(string(payloadBytes), `"profile":"adae-revocation-ack/1"`, `"profile":"adae-revocation-ack/1","profile":"adae-revocation-ack/1"`, 1)
	if duplicatePayload == string(payloadBytes) {
		t.Fatal("duplicate fixture mutation did not apply")
	}
	request.CompactJWS = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(duplicatePayload)) + "." + parts[2]
	if _, err := VerifyRevocationAckJWS(request); err == nil {
		t.Fatal("duplicate JSON member unexpectedly accepted")
	}
}

func TestRevocationFreshnessHalfOpenBoundary(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	head := sha256.Sum256([]byte("head"))
	digest := fmt.Sprintf("%x", head[:])
	cases := []struct {
		age   int64
		fresh bool
	}{{299, true}, {300, false}, {301, false}}
	for _, tc := range cases {
		status := RevocationFreshnessStatus{
			TenantID: "tenant-1", ConsumerID: "consumer-a",
			CurrentEpoch: 7, AcknowledgedEpoch: 7, LatestEventDigest: &digest,
			CheckedAt:          now.Add(-time.Duration(tc.age) * time.Second).Format(time.RFC3339Nano),
			HistoryIntegrityOK: true, Now: now.Format(time.RFC3339Nano),
			MaxCacheAgeSeconds: 300, ClockSkewSeconds: 30,
		}
		err := status.AssertFresh()
		if tc.fresh && err != nil {
			t.Fatalf("age %d of 300 must be fresh: %v", tc.age, err)
		}
		if !tc.fresh && err == nil {
			t.Fatalf("age %d of 300 must be stale", tc.age)
		}
	}
}

func TestRevocationFreshnessZeroLimit(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	for _, offset := range []int{0, 1, 30} {
		s := RevocationFreshnessStatus{
			TenantID: "tenant-1", ConsumerID: "consumer-a",
			CheckedAt:          now.Add(time.Duration(offset) * time.Second).Format(time.RFC3339Nano),
			HistoryIntegrityOK: true, Now: now.Format(time.RFC3339Nano), ClockSkewSeconds: 30,
		}
		if s.AssertFresh() == nil {
			t.Fatal("zero maximum must disable cache reuse")
		}
		s.MaxCacheAgeSeconds = 1
		if err := s.AssertFresh(); err != nil {
			t.Fatal(err)
		}
	}
}
