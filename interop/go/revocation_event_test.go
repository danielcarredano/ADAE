package verifier

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadRevocationEventManifest(t *testing.T) revocationManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "revocation_event_v1.json"))
	if err != nil {
		t.Fatalf("read revocation event manifest: %v", err)
	}
	var manifest revocationManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode revocation event manifest: %v", err)
	}
	return manifest
}

func eventFixtureMaps(t *testing.T, caseID, mutation string, now time.Time) (map[string]any, ed25519.PrivateKey) {
	t.Helper()
	jti := "revocation-event-" + strings.ToLower(caseID)
	subjectDigest := "sha256:" + rawDigest('a')
	_, context := eventFixture(t, jti, "delegation", subjectDigest, now)
	key := cascadeAuthorityKey()
	var jwk map[string]any
	if err := json.Unmarshal(context.AuthorityPublicJWK, &jwk); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"ver":            revocationEventVersion,
		"iss":            cascadeIssuer,
		"aud":            revocationEventAudience,
		"tenant_id":      cascadeTenant,
		"subject_type":   "delegation",
		"subject_digest": subjectDigest,
		"reason_code":    "key_compromise",
		"effective_at":   now.Add(-time.Second).Unix(),
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"jti":            jti,
	}
	header := map[string]any{"alg": "EdDSA", "kid": cascadeKid, "typ": revocationEventJWS}
	parts := strings.Split(context.CompactJWS, ".")
	_ = parts
	values := map[string]any{
		"compact_jws":          context.CompactJWS,
		"authority_public_jwk": jwk,
		"authority_key_id":     cascadeKid,
		"authority_subject":    cascadeIssuer,
		"tenant_id":            cascadeTenant,
		"subject_type":         "delegation",
		"subject_digest":       subjectDigest,
		"reason_code":          "key_compromise",
		"effective_at":         now.Add(-time.Second).Unix(),
		"now":                  now.Format(time.RFC3339Nano),
	}
	switch mutation {
	case "valid_event":
	case "forged_signature":
		p := strings.Split(values["compact_jws"].(string), ".")
		sig, err := base64.RawURLEncoding.DecodeString(p[2])
		if err != nil {
			t.Fatal(err)
		}
		sig[0] ^= 1
		p[2] = base64.RawURLEncoding.EncodeToString(sig)
		values["compact_jws"] = strings.Join(p, ".")
	case "untrusted_authority_key":
		other := ed25519.NewKeyFromSeed(revocationTestKey(caseID + "other")[:ed25519.SeedSize])
		values["authority_public_jwk"] = map[string]any{
			"kty": "OKP", "crv": "Ed25519", "kid": cascadeKid, "alg": "EdDSA",
			"x": base64.RawURLEncoding.EncodeToString(other.Public().(ed25519.PublicKey)),
		}
	case "wrong_algorithm":
		header["alg"] = "HS256"
	case "wrong_type":
		header["typ"] = "JWT"
	case "authority_key_id_mismatch":
		header["kid"] = "unregistered-authority"
	case "issuer_substitution":
		payload["iss"] = "urn:attacker:revocation-authority"
	case "audience_substitution":
		payload["aud"] = "adae://another-profile"
	case "tenant_substitution":
		payload["tenant_id"] = "tenant-other"
	case "subject_type_substitution":
		payload["subject_type"] = "passport"
	case "subject_digest_substitution":
		payload["subject_digest"] = "sha256:" + rawDigest('b')
	case "reason_substitution":
		payload["reason_code"] = "other_reason"
	case "effective_time_substitution":
		payload["effective_at"] = now.Add(-2 * time.Second).Unix()
	case "future_effective_at":
		future := now.Add(time.Minute).Unix()
		payload["effective_at"] = future
		values["effective_at"] = future
	case "future_issued_at":
		issued := now.Add(120 * time.Second).Unix()
		payload["iat"] = issued
		payload["exp"] = issued + 300
	case "expired_event":
		payload["iat"] = now.Add(-700 * time.Second).Unix()
		payload["exp"] = now.Add(-100 * time.Second).Unix()
	case "excessive_lifetime":
		payload["exp"] = payload["iat"].(int64) + 601
	case "expiry_before_issued_at":
		// Both times stay inside the accepted window so the ordering defect is
		// the first failure: iat is 20s ahead and exp is iat minus 1.
		payload["iat"] = now.Add(20 * time.Second).Unix()
		payload["exp"] = payload["iat"].(int64) - 1
	case "short_signature":
		p := strings.Split(values["compact_jws"].(string), ".")
		values["compact_jws"] = p[0] + "." + p[1] + ".AA"
	case "malformed_compact_jws":
		values["compact_jws"] = "not-a-compact-jws"
	case "private_jwk_material":
		jwk["d"] = "private-key-material"
	case "missing_jti":
		delete(payload, "jti")
	case "empty_jti":
		payload["jti"] = ""
	case "invalid_subject_digest":
		payload["subject_digest"] = "bad"
		values["subject_digest"] = "bad"
	case "invalid_reason_code":
		payload["reason_code"] = "Bad Reason"
		values["reason_code"] = "Bad Reason"
	case "unsupported_subject_type":
		payload["subject_type"] = "executor"
		values["subject_type"] = "executor"
	case "critical_header":
		header["crit"] = []string{"test-extension"}
	case "unencoded_payload":
		header["b64"] = false
	case "duplicate_header_member":
		raw, _ := json.Marshal(header)
		headerText := strings.Replace(string(raw), `"alg":"EdDSA"`, `"alg":"EdDSA","alg":"EdDSA"`, 1)
		payloadRaw, _ := json.Marshal(payload)
		values["compact_jws"] = signRawRevocationEventFixture(t, key, []byte(headerText), payloadRaw)
	case "duplicate_payload_member":
		headerRaw, _ := json.Marshal(header)
		payloadRaw, _ := json.Marshal(payload)
		payloadText := strings.Replace(string(payloadRaw), `"ver":"ada-revocation/1"`, `"ver":"ada-revocation/1","ver":"ada-revocation/1"`, 1)
		values["compact_jws"] = signRawRevocationEventFixture(t, key, headerRaw, []byte(payloadText))
	case "noncritical_header_extension":
		header["x-test-extension"] = "ignored"
	case "unknown_payload_extension":
		payload["x-test-extension"] = map[string]any{"version": 1}
	case "padded_base64url":
		p := strings.Split(values["compact_jws"].(string), ".")
		values["compact_jws"] = p[0] + "." + p[1] + "." + p[2] + "="
	default:
		t.Fatalf("unknown event mutation %q", mutation)
	}
	if mutation != "forged_signature" && mutation != "untrusted_authority_key" && mutation != "short_signature" && mutation != "malformed_compact_jws" && mutation != "duplicate_header_member" && mutation != "duplicate_payload_member" && mutation != "padded_base64url" {
		values["compact_jws"] = signRevocationFixtureForTest(t, key, header, payload)
	}
	// For the direct raw duplicate cases, preserve the exact duplicate serialization.
	return values, key
}

func signRevocationFixtureForTest(t *testing.T, key ed25519.PrivateKey, header, payload map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return signRawRevocationEventFixture(t, key, h, p)
}

func signRawRevocationEventFixture(t *testing.T, key ed25519.PrivateKey, header, payload []byte) string {
	t.Helper()
	h := base64.RawURLEncoding.EncodeToString(header)
	p := base64.RawURLEncoding.EncodeToString(payload)
	input := h + "." + p
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}

func TestPublishedRevocationEventConformance(t *testing.T) {
	manifest := loadRevocationEventManifest(t)
	if manifest.SuiteID != "adae.revocation-event.v1" || manifest.Protocol != revocationEventProbeProtocol {
		t.Fatalf("unexpected event manifest: %+v", manifest)
	}
	if len(manifest.Cases) != 33 {
		t.Fatalf("expected 33 published event vectors, got %d", len(manifest.Cases))
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	for _, tc := range manifest.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			input, _ := eventFixtureMaps(t, tc.ID, tc.Mutation, now)
			probe := map[string]any{"protocol": revocationEventProbeProtocol, "case_id": tc.ID, "operation": "verify_revocation_event", "input": input}
			raw, err := json.Marshal(probe)
			if err != nil {
				t.Fatal(err)
			}
			outcome := EvaluateRevocationEventProbe(raw)
			if outcome.Decision != tc.ExpectedDecision {
				t.Fatalf("got %s (%s), want %s; request=%s", outcome.Decision, outcome.ReasonCode, tc.ExpectedDecision, raw)
			}
		})
	}
}

func FuzzRevocationEventProbeNeverPanics(f *testing.F) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	var fixture map[string]any
	// Build the signed positive probe with a tiny test helper local to this seed.
	key := cascadeAuthorityKey()
	digest := "sha256:" + rawDigest('f')
	payload := map[string]any{
		"ver": revocationEventVersion, "iss": cascadeIssuer, "aud": revocationEventAudience,
		"tenant_id": cascadeTenant, "subject_type": "delegation", "subject_digest": digest,
		"reason_code": "key_compromise", "effective_at": now.Add(-time.Second).Unix(),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "fuzz-revocation-event-0001",
	}
	header := map[string]any{"alg": "EdDSA", "kid": cascadeKid, "typ": revocationEventJWS}
	jwk, _ := json.Marshal(map[string]any{
		"kty": "OKP", "crv": "Ed25519", "kid": cascadeKid, "alg": "EdDSA",
		"x": base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	})
	headerRaw, _ := json.Marshal(header)
	payloadRaw, _ := json.Marshal(payload)
	headerSegment := base64.RawURLEncoding.EncodeToString(headerRaw)
	payloadSegment := base64.RawURLEncoding.EncodeToString(payloadRaw)
	signingInput := headerSegment + "." + payloadSegment
	compact := signingInput + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signingInput)))
	fixture = map[string]any{
		"compact_jws":          compact,
		"authority_public_jwk": json.RawMessage(jwk), "authority_key_id": cascadeKid,
		"authority_subject": cascadeIssuer, "tenant_id": cascadeTenant,
		"subject_type": "delegation", "subject_digest": digest,
		"reason_code": "key_compromise", "effective_at": now.Add(-time.Second).Unix(),
		"now": now.Format(time.RFC3339Nano),
	}
	probe, _ := json.Marshal(map[string]any{
		"protocol": revocationEventProbeProtocol, "case_id": "FUZZ-VALID",
		"operation": "verify_revocation_event", "input": fixture,
	})
	f.Add(probe)
	f.Add([]byte(`{"protocol":"adae-conformance/revocation-event/1","case_id":"x","operation":"verify_revocation_event","input":{}}`))
	f.Add([]byte(`{"protocol":"adae-conformance/revocation-event/1","case_id":"x","case_id":"y"}`))
	f.Add([]byte("not-json"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_ = EvaluateRevocationEventProbe(raw)
	})
}
