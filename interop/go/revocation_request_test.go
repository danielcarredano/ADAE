package verifier

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type revocationRequestFixture struct {
	context RevocationRequestContext
	chain   []json.RawMessage
	root    ed25519.PrivateKey
	issuers []ed25519.PrivateKey
	tenant  ed25519.PrivateKey
	now     time.Time
}

func newRequestTestKey(t *testing.T, kid string) (ed25519.PublicKey, ed25519.PrivateKey, PublicJWK) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := PublicJWK{Kty: "OKP", Crv: "Ed25519", Kid: kid, X: base64.RawURLEncoding.EncodeToString(public)}
	return public, private, jwk
}

func revocationTestEnvelope(t *testing.T, payload map[string]any, signer ed25519.PrivateKey) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	envelope := map[string]any{"payload": payload, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, canonical))}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func revocationTestJWS(t *testing.T, signer ed25519.PrivateKey, kid string, payload map[string]any) string {
	t.Helper()
	headerRaw, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": kid, "typ": revocationRequestType})
	payloadRaw, _ := json.Marshal(payload)
	header, err := Canonicalize(headerRaw)
	if err != nil {
		t.Fatal(err)
	}
	body, err := Canonicalize(payloadRaw)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, []byte(input)))
}

func newRevocationRequestFixture(t *testing.T) revocationRequestFixture {
	t.Helper()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	rootPub, rootPriv, rootJWK := newRequestTestKey(t, "root-key")
	_ = rootPub
	pubA, privA, jwkA := newRequestTestKey(t, "agent-a-key")
	pubB, privB, jwkB := newRequestTestKey(t, "agent-b-key")
	_, privC, jwkC := newRequestTestKey(t, "agent-c-key")
	_ = pubA
	_ = pubB
	_ = privC
	issuerKeys := []ed25519.PrivateKey{rootPriv, privA, privB}
	issuers := []string{"org:acme", "agent:a", "agent:b"}
	delegatees := []string{"agent:a", "agent:b", "agent:c"}
	delegateeKeys := []PublicJWK{jwkA, jwkB, jwkC}
	chain := make([]json.RawMessage, 3)
	var parentDigest *string
	for i := 0; i < 3; i++ {
		payload := map[string]any{
			"version": "adae-delegation/1", "id": "node-" + string(rune('0'+i)), "root_id": "root-1", "parent_digest": parentDigest,
			"hop": i, "issuer": issuers[i], "issuer_key_id": []string{"root-key", "agent-a-key", "agent-b-key"}[i],
			"delegatee": delegatees[i], "audience": []string{"payments-api"}, "actions": []string{"payment:create", "payment:read"},
			"resources": []string{"account:123"}, "not_before": now.Add(-time.Hour).Unix(), "expires_at": now.Add(time.Hour).Unix(),
			"max_hops": 4 - i, "max_calls": 10 - 2*i, "max_spend_minor": 1000 - 200*i, "currency": "USD", "delegatee_signing_key": delegateeKeys[i],
		}
		chain[i] = revocationTestEnvelope(t, payload, issuerKeys[i])
		canonical, err := Canonicalize(chain[i])
		if err != nil {
			t.Fatal(err)
		}
		d := sha256.Sum256(canonical)
		value := hex.EncodeToString(d[:])
		parentDigest = &value
	}
	rootRaw, _ := json.Marshal(rootJWK)
	roots := map[string]json.RawMessage{"root-key": rootRaw}
	tenantPub, tenantPriv, tenantJWK := newRequestTestKey(t, "tenant-admin-key")
	_ = tenantPub
	_ = tenantJWK
	return revocationRequestFixture{context: RevocationRequestContext{TenantID: "tenant-1", TrustedRootKeys: roots, ScopeChain: chain, Now: now}, chain: chain, root: rootPriv, issuers: []ed25519.PrivateKey{privA, privB}, tenant: tenantPriv, now: now}
}

func revocationRequestPayload(f revocationRequestFixture, authority, revoker, subjectType, subjectDigest, scopeDigest string) map[string]any {
	var scope any
	if scopeDigest != "" {
		scope = scopeDigest
	}
	return map[string]any{"profile": revocationRequestProfile, "tenant_id": "tenant-1", "jti": "request-12345678", "iss": revoker, "authority": authority, "subject_type": subjectType, "subject_digest": subjectDigest, "reason_code": "key_compromise", "effective_at": f.now.Unix(), "scope_chain_digest": scope, "iat": f.now.Unix(), "exp": f.now.Add(5 * time.Minute).Unix()}
}

func revocationScopeDigest(t *testing.T, chain []json.RawMessage) string {
	t.Helper()
	values := make([]string, len(chain))
	for i, item := range chain {
		c, err := Canonicalize(item)
		if err != nil {
			t.Fatal(err)
		}
		d := sha256.Sum256(c)
		values[i] = hex.EncodeToString(d[:])
	}
	raw, _ := json.Marshal(values)
	c, err := Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(c)
	return hex.EncodeToString(d[:])
}

func TestRevocationRequestDelegatedSubtreeAcceptsDescendantsAndRejectsAncestors(t *testing.T) {
	f := newRevocationRequestFixture(t)
	f.context.ScopeChain = f.chain
	digest := revocationScopeDigest(t, f.chain)
	// The issuer at hop 1 may revoke the child delegation, child principal and child key.
	childCanonical, err := Canonicalize(f.chain[2])
	if err != nil {
		t.Fatal(err)
	}
	childHash := sha256.Sum256(childCanonical)
	childDigest := hex.EncodeToString(childHash[:])
	principal, err := principalRevocationDigest("agent:c")
	if err != nil {
		t.Fatal(err)
	}
	keyDigest, err := keyRevocationDigest(mustPayload(t, f.chain[2]).DelegateeSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []struct{ typ, digest string }{{"delegation", childDigest}, {"principal", principal}, {"agent_key", keyDigest}} {
		payload := revocationRequestPayload(f, "delegation", "agent:a", subject.typ, subject.digest, digest)
		jws := revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
		if _, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now}); err != nil {
			t.Fatalf("valid delegated subtree target %s rejected: %v", subject.typ, err)
		}
	}
	rootCanonical, _ := Canonicalize(f.chain[0])
	rootHash := sha256.Sum256(rootCanonical)
	rootPrincipal, _ := principalRevocationDigest("org:acme")
	ownPrincipal, _ := principalRevocationDigest("agent:a")
	for _, subject := range []struct{ typ, digest string }{{"delegation", hex.EncodeToString(rootHash[:])}, {"principal", rootPrincipal}, {"principal", ownPrincipal}} {
		payload := revocationRequestPayload(f, "delegation", "agent:a", subject.typ, subject.digest, digest)
		jws := revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
		_, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now})
		if err == nil || !strings.Contains(err.Error(), "outside the revoker") {
			t.Fatalf("ancestor/self target %s unexpectedly accepted: %v", subject.typ, err)
		}
	}
}

func mustPayload(t *testing.T, raw json.RawMessage) Payload {
	t.Helper()
	env, err := objectMembers(raw)
	if err != nil {
		t.Fatal(err)
	}
	m, err := objectMembers(env["payload"])
	if err != nil {
		t.Fatal(err)
	}
	p, err := decodePayload(m)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRevocationRequestTenantAuthorityAndTenantOnlySubjects(t *testing.T) {
	f := newRevocationRequestFixture(t)
	_, tenantPrivate, jwk := newRequestTestKey(t, "tenant-admin-key")
	jwkRaw, _ := json.Marshal(jwk)
	for _, typ := range []string{"workload", "executor", "certificate", "organization_key"} {
		payload := revocationRequestPayload(f, "tenant", "tenant:admin", typ, strings.Repeat("2", 64), "")
		jws := revocationTestJWS(t, tenantPrivate, "tenant-admin-key", payload)
		if _, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", TenantAuthorityKeys: map[string]json.RawMessage{"tenant-admin-key": jwkRaw}, TenantAuthoritySubjects: map[string]string{"tenant-admin-key": "tenant:admin"}, Now: f.now}); err != nil {
			t.Fatalf("tenant authority could not revoke %s: %v", typ, err)
		}
	}
}

func TestRevocationRequestRejectsWrongKeyScopeDigestAndCrossTenant(t *testing.T) {
	f := newRevocationRequestFixture(t)
	digest := revocationScopeDigest(t, f.chain)
	child := mustPayload(t, f.chain[2])
	childDigest := envelopeDigest(f.chain[2])
	payload := revocationRequestPayload(f, "delegation", "agent:a", "delegation", childDigest, digest)
	wrongKey := revocationTestJWS(t, f.issuers[1], "agent-b-key", payload)
	_, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: wrongKey, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now})
	if err == nil {
		t.Fatal("accepted request signed by the wrong hop key")
	}
	_ = child
	payload = revocationRequestPayload(f, "delegation", "agent:a", "delegation", childDigest, strings.Repeat("a", 64))
	wrongScope := revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
	_, err = VerifyRevocationRequest(RevocationRequestContext{CompactJWS: wrongScope, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now})
	if err == nil || !strings.Contains(err.Error(), "scope chain") {
		t.Fatalf("wrong scope digest accepted: %v", err)
	}
	payload = revocationRequestPayload(f, "delegation", "agent:a", "delegation", childDigest, digest)
	crossTenant := revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
	_, err = VerifyRevocationRequest(RevocationRequestContext{CompactJWS: crossTenant, TenantID: "tenant-other", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now})
	if err == nil || !strings.Contains(err.Error(), "tenant mismatch") {
		t.Fatalf("cross-tenant request accepted: %v", err)
	}
}

func TestRevocationRequestRejectsTenantOnlyDelegatedTargetsAndMalformedRequests(t *testing.T) {
	f := newRevocationRequestFixture(t)
	digest := revocationScopeDigest(t, f.chain)
	for _, subjectType := range []string{"workload", "executor", "executor_key", "certificate", "organization_key", "workload_identity_issuer_key", "trust_anchor_key", "issuer"} {
		payload := revocationRequestPayload(f, "delegation", "agent:a", subjectType, strings.Repeat("3", 64), digest)
		jws := revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
		_, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now})
		if err == nil || !strings.Contains(err.Error(), "only the tenant") {
			t.Fatalf("delegation authority accepted tenant-only subject %s: %v", subjectType, err)
		}
	}
	payload := revocationRequestPayload(f, "delegation", "agent:a", "delegation", envelopeDigest(f.chain[2]), digest)
	payload["jti"] = ""
	jws := revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
	if _, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now}); err == nil {
		t.Fatal("accepted empty request JTI")
	}
	payload = revocationRequestPayload(f, "delegation", "agent:a", "delegation", envelopeDigest(f.chain[2]), digest)
	payload["jti"] = strings.Repeat("x", 129)
	jws = revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
	if _, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now}); err == nil {
		t.Fatal("accepted an oversized request JTI")
	}
	payload = revocationRequestPayload(f, "delegation", "agent:a", "delegation", envelopeDigest(f.chain[2]), digest)
	payload["exp"] = payload["iat"].(int64) - 1
	jws = revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
	if _, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now}); err == nil {
		t.Fatal("accepted expiry before issuance")
	}
}

func TestRevocationRequestRejectsTamperedSignatureAndNonJCSHeader(t *testing.T) {
	f := newRevocationRequestFixture(t)
	_, tenantPrivate, tenantJWK := newRequestTestKey(t, "tenant-admin-key")
	jwkRaw, _ := json.Marshal(tenantJWK)
	payload := revocationRequestPayload(f, "tenant", "tenant:admin", "workload", strings.Repeat("4", 64), "")
	valid := revocationTestJWS(t, tenantPrivate, "tenant-admin-key", payload)
	parts := strings.Split(valid, ".")
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	forged := strings.Join(parts, ".")
	context := RevocationRequestContext{CompactJWS: forged, TenantID: "tenant-1", TenantAuthorityKeys: map[string]json.RawMessage{"tenant-admin-key": jwkRaw}, TenantAuthoritySubjects: map[string]string{"tenant-admin-key": "tenant:admin"}, Now: f.now}
	if _, err := VerifyRevocationRequest(context); err == nil {
		t.Fatal("accepted tampered request signature")
	}

	headerRaw := []byte(`{"typ":"adae-revocation-request+jws","kid":"tenant-admin-key","alg":"EdDSA"}`)
	payloadRaw, _ := json.Marshal(payload)
	canonicalPayload, _ := Canonicalize(payloadRaw)
	headerSegment := base64.RawURLEncoding.EncodeToString(headerRaw)
	payloadSegment := base64.RawURLEncoding.EncodeToString(canonicalPayload)
	signingInput := headerSegment + "." + payloadSegment
	nonJCS := signingInput + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(tenantPrivate, []byte(signingInput)))
	context.CompactJWS = nonJCS
	if _, err := VerifyRevocationRequest(context); err == nil || !strings.Contains(err.Error(), "JCS") {
		t.Fatalf("accepted non-JCS signed request: %v", err)
	}
}

func TestRevocationRequestRejectsTenantIssuerSubjectMismatch(t *testing.T) {
	f := newRevocationRequestFixture(t)
	_, tenantPrivate, tenantJWK := newRequestTestKey(t, "tenant-admin-key")
	jwkRaw, _ := json.Marshal(tenantJWK)
	payload := revocationRequestPayload(f, "tenant", "tenant:spoof", "workload", strings.Repeat("5", 64), "")
	jws := revocationTestJWS(t, tenantPrivate, "tenant-admin-key", payload)
	context := RevocationRequestContext{
		CompactJWS: jws, TenantID: "tenant-1",
		TenantAuthorityKeys:     map[string]json.RawMessage{"tenant-admin-key": jwkRaw},
		TenantAuthoritySubjects: map[string]string{"tenant-admin-key": "tenant:admin"}, Now: f.now,
	}
	if _, err := VerifyRevocationRequest(context); err == nil || !strings.Contains(err.Error(), "registered authority subject") {
		t.Fatalf("tenant authority issuer substitution was accepted: %v", err)
	}
}

func TestVerifiedRevocationRequestSealDetectsMutationAndSerialization(t *testing.T) {
	f := newRevocationRequestFixture(t)
	digest := revocationScopeDigest(t, f.chain)
	payload := revocationRequestPayload(f, "delegation", "agent:a", "delegation", envelopeDigest(f.chain[2]), digest)
	jws := revocationTestJWS(t, f.issuers[0], "agent-a-key", payload)
	verified, err := VerifyRevocationRequest(RevocationRequestContext{CompactJWS: jws, TenantID: "tenant-1", ScopeChain: f.chain, TrustedRootKeys: f.context.TrustedRootKeys, Now: f.now})
	if err != nil {
		t.Fatal(err)
	}
	if !verified.IsVerified() {
		t.Fatal("fresh verifier result did not carry a valid in-process seal")
	}
	verified.SubjectDigest = strings.Repeat("f", 64)
	if verified.IsVerified() {
		t.Fatal("mutated verifier result retained its verification seal")
	}
	raw, err := json.Marshal(verified)
	if err != nil {
		t.Fatal(err)
	}
	var decoded VerifiedRevocationRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.IsVerified() {
		t.Fatal("serialized verifier result was incorrectly restored as verified")
	}
}
