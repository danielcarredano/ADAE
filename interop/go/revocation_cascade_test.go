package verifier

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	cascadeTenant = "tenant-cascade"
	cascadeIssuer = "urn:adae:test:revocation-authority"
	cascadeKid    = "revocation-authority-test-1"
)

func cascadeAuthorityKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ADAE Go signed revocation event and cascade test authority"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func cascadeAuthorityJWK(key ed25519.PrivateKey) json.RawMessage {
	public := key.Public().(ed25519.PublicKey)
	jwk := map[string]any{
		"kty": "OKP", "crv": "Ed25519", "kid": cascadeKid,
		"alg": "EdDSA", "use": "sig", "x": base64.RawURLEncoding.EncodeToString(public),
	}
	raw, _ := json.Marshal(jwk)
	return raw
}

func signEventFixture(t *testing.T, key ed25519.PrivateKey, header, payload map[string]any) string {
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
	signingInput := encodedHeader + "." + encodedPayload
	signature := ed25519.Sign(key, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func eventFixture(t *testing.T, jti, subjectType, subjectDigest string, now time.Time) (string, RevocationEventContext) {
	t.Helper()
	key := cascadeAuthorityKey()
	payload := map[string]any{
		"ver":            revocationEventVersion,
		"iss":            cascadeIssuer,
		"aud":            revocationEventAudience,
		"tenant_id":      cascadeTenant,
		"subject_type":   subjectType,
		"subject_digest": subjectDigest,
		"reason_code":    "key_compromise",
		"effective_at":   now.Add(-time.Second).Unix(),
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"jti":            jti,
	}
	header := map[string]any{"alg": "EdDSA", "kid": cascadeKid, "typ": revocationEventJWS}
	compact := signEventFixture(t, key, header, payload)
	context := RevocationEventContext{
		CompactJWS:         compact,
		AuthorityPublicJWK: cascadeAuthorityJWK(key),
		AuthorityKeyID:     cascadeKid,
		AuthoritySubject:   cascadeIssuer,
		TenantID:           cascadeTenant,
		SubjectType:        subjectType,
		SubjectDigest:      subjectDigest,
		ReasonCode:         "key_compromise",
		EffectiveAt:        now.Add(-time.Second).Unix(),
		Now:                now,
	}
	return compact, context
}

func rawDigest(c byte) string { return strings.Repeat(string(c), 64) }

func makeVerifiedEvent(t *testing.T, jti, subjectType, target string, now time.Time) VerifiedRevocationEvent {
	t.Helper()
	_, context := eventFixture(t, jti, subjectType, "sha256:"+target, now)
	verified, err := VerifyRevocationJWS(context)
	if err != nil {
		t.Fatalf("verify signed revocation fixture: %v", err)
	}
	return verified
}

func TestVerifySignedRevocationEventJWS(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	digest := "sha256:" + rawDigest('a')
	compact, context := eventFixture(t, "revocation-event-0001", "delegation", digest, now)
	verified, err := VerifyRevocationJWS(context)
	if err != nil {
		t.Fatalf("valid signed event rejected: %v", err)
	}
	if verified.JTI != "revocation-event-0001" || verified.TenantID != cascadeTenant || verified.SubjectDigest != digest {
		t.Fatalf("verified claims do not match fixture: %+v", verified)
	}
	expected := sha256.Sum256([]byte(compact))
	if verified.SignedJWSHash != hex.EncodeToString(expected[:]) {
		t.Fatalf("event digest mismatch: %s", verified.SignedJWSHash)
	}
}

func TestRevocationEventJWSRejectsAuthorityAndClaimSubstitution(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	_, base := eventFixture(t, "revocation-event-0002", "trust_anchor_key", "sha256:"+rawDigest('b'), now)
	cases := []struct {
		name   string
		mutate func(*RevocationEventContext)
	}{
		{"tenant", func(c *RevocationEventContext) { c.TenantID = "tenant-other" }},
		{"issuer", func(c *RevocationEventContext) { c.AuthoritySubject = "urn:attacker" }},
		{"key-id", func(c *RevocationEventContext) { c.AuthorityKeyID = "untrusted-key" }},
		{"subject-type", func(c *RevocationEventContext) { c.SubjectType = "executor" }},
		{"subject-digest", func(c *RevocationEventContext) { c.SubjectDigest = "sha256:" + rawDigest('c') }},
		{"reason", func(c *RevocationEventContext) { c.ReasonCode = "policy_violation" }},
		{"effective-time", func(c *RevocationEventContext) { c.EffectiveAt-- }},
		{"private-jwk", func(c *RevocationEventContext) {
			var jwk map[string]any
			_ = json.Unmarshal(c.AuthorityPublicJWK, &jwk)
			jwk["d"] = "not-public"
			c.AuthorityPublicJWK, _ = json.Marshal(jwk)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mutate(&c)
			if _, err := VerifyRevocationJWS(c); err == nil {
				t.Fatal("substitution unexpectedly accepted")
			}
		})
	}
}

func TestRevocationEventJWSRejectsTimeAndSignatureFailures(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	_, base := eventFixture(t, "revocation-event-0003", "delegation", "sha256:"+rawDigest('d'), now)
	cases := []struct {
		name   string
		mutate func(*RevocationEventContext)
	}{
		{"tampered-signature", func(c *RevocationEventContext) {
			p := strings.Split(c.CompactJWS, ".")
			sig, _ := base64.RawURLEncoding.DecodeString(p[2])
			sig[0] ^= 1
			p[2] = base64.RawURLEncoding.EncodeToString(sig)
			c.CompactJWS = strings.Join(p, ".")
		}},
		{"expired", func(c *RevocationEventContext) { c.Now = c.Now.Add(10 * time.Minute) }},
		{"future-issued", func(c *RevocationEventContext) { c.Now = c.Now.Add(-time.Minute) }},
		{"future-effective", func(c *RevocationEventContext) { c.EffectiveAt = c.Now.Add(time.Minute).Unix() }},
		{"wrong-size", func(c *RevocationEventContext) {
			p := strings.Split(c.CompactJWS, ".")
			p[2] = "AA"
			c.CompactJWS = strings.Join(p, ".")
		}},
		{"oversized", func(c *RevocationEventContext) { c.CompactJWS = strings.Repeat("A", maxRevocationEventBytes+1) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mutate(&c)
			if _, err := VerifyRevocationJWS(c); err == nil {
				t.Fatal("invalid revocation JWS unexpectedly accepted")
			}
		})
	}
}

func TestRevocationCascadeFromRootAndChildDelegation(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	root, child, grandchild, sibling := rawDigest('a'), rawDigest('b'), rawDigest('c'), rawDigest('d')
	parents := map[string]*string{
		root:       nil,
		child:      &root,
		grandchild: &child,
		sibling:    &root,
	}
	rootEvent := makeVerifiedEvent(t, "cascade-root-001", "delegation", root, now)
	rootImpact, err := ComputeRevocationCascade(RevocationCascadeRequest{DelegationParents: parents, TenantID: cascadeTenant, NowEpoch: now.Unix(), Revocations: []VerifiedRevocationEvent{rootEvent}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rootImpact) != 4 || rootImpact[root][0].CascadeDepth != 0 || rootImpact[child][0].CascadeDepth != 1 || rootImpact[grandchild][0].CascadeDepth != 2 || rootImpact[sibling][0].CascadeDepth != 1 {
		t.Fatalf("root cascade incorrect: %+v", rootImpact)
	}
	childEvent := makeVerifiedEvent(t, "cascade-child-001", "delegation", child, now)
	childImpact, err := ComputeRevocationCascade(RevocationCascadeRequest{DelegationParents: parents, TenantID: cascadeTenant, NowEpoch: now.Unix(), Revocations: []VerifiedRevocationEvent{childEvent}})
	if err != nil {
		t.Fatal(err)
	}
	if len(childImpact) != 2 || childImpact[child][0].CascadeDepth != 0 || childImpact[grandchild][0].CascadeDepth != 1 {
		t.Fatalf("child cascade should preserve sibling and root: %+v", childImpact)
	}
}

func TestRevocationCascadeIdentityDependencyInvalidatesOnlyBranch(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	root, child, grandchild, sibling := rawDigest('a'), rawDigest('b'), rawDigest('c'), rawDigest('d')
	keyA, keyD := rawDigest('1'), rawDigest('2')
	parents := map[string]*string{root: nil, child: &root, grandchild: &child, sibling: &root}
	dependencies := map[string][]string{keyA: {child}, keyD: {sibling}}
	event := makeVerifiedEvent(t, "cascade-key-001", "executor_key", keyA, now)
	impact, err := ComputeRevocationCascade(RevocationCascadeRequest{DelegationParents: parents, DependencyIndex: dependencies, TenantID: cascadeTenant, NowEpoch: now.Unix(), Revocations: []VerifiedRevocationEvent{event}})
	if err != nil {
		t.Fatal(err)
	}
	if len(impact) != 2 || impact[child][0].CascadeDepth != 0 || impact[grandchild][0].CascadeDepth != 1 {
		t.Fatalf("key dependency cascade incorrect: %+v", impact)
	}
	if _, exists := impact[root]; exists {
		t.Fatal("dependency revocation incorrectly invalidated its ancestor")
	}
	if _, exists := impact[sibling]; exists {
		t.Fatal("dependency revocation incorrectly invalidated sibling branch")
	}
}

func TestRevocationCascadeRejectsMalformedGraphAndUnverifiedEvents(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	a, b, c := rawDigest('a'), rawDigest('b'), rawDigest('c')
	validParents := map[string]*string{a: nil, b: &a}
	cases := []struct {
		name    string
		request RevocationCascadeRequest
	}{
		{"empty-tenant", RevocationCascadeRequest{DelegationParents: validParents, NowEpoch: now.Unix()}},
		{"negative-clock", RevocationCascadeRequest{DelegationParents: validParents, TenantID: cascadeTenant, NowEpoch: -1}},
		{"empty-graph", RevocationCascadeRequest{TenantID: cascadeTenant, NowEpoch: now.Unix()}},
		{"bad-digest", RevocationCascadeRequest{DelegationParents: map[string]*string{"bad": nil}, TenantID: cascadeTenant, NowEpoch: now.Unix()}},
		{"missing-parent", RevocationCascadeRequest{DelegationParents: map[string]*string{a: &c}, TenantID: cascadeTenant, NowEpoch: now.Unix()}},
		{"cycle", RevocationCascadeRequest{DelegationParents: map[string]*string{a: &b, b: &a}, TenantID: cascadeTenant, NowEpoch: now.Unix()}},
		{"unknown-dependency-node", RevocationCascadeRequest{DelegationParents: validParents, DependencyIndex: map[string][]string{rawDigest('1'): {c}}, TenantID: cascadeTenant, NowEpoch: now.Unix()}},
		{"unverified-event", RevocationCascadeRequest{DelegationParents: validParents, TenantID: cascadeTenant, NowEpoch: now.Unix(), Revocations: []VerifiedRevocationEvent{{JTI: "forged", TenantID: cascadeTenant}}}},
		{"unmodified-claims-required", func() RevocationCascadeRequest {
			e := makeVerifiedEvent(t, "mutated-event", "delegation", a, now)
			e.TenantID = "tenant-other"
			return RevocationCascadeRequest{DelegationParents: validParents, TenantID: cascadeTenant, NowEpoch: now.Unix(), Revocations: []VerifiedRevocationEvent{e}}
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ComputeRevocationCascade(tc.request); err == nil {
				t.Fatal("invalid graph unexpectedly accepted")
			}
		})
	}
}

func TestRevocationCascadeRejectsCrossTenantAndDuplicateJTI(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	a := rawDigest('a')
	parents := map[string]*string{a: nil}
	other := makeVerifiedEvent(t, "cross-tenant-jti", "delegation", a, now)
	other.TenantID = "tenant-other"
	if _, err := ComputeRevocationCascade(RevocationCascadeRequest{DelegationParents: parents, TenantID: cascadeTenant, NowEpoch: now.Unix(), Revocations: []VerifiedRevocationEvent{other}}); err == nil {
		t.Fatal("cross-tenant event unexpectedly accepted")
	}
	first := makeVerifiedEvent(t, "duplicate-jti", "delegation", a, now)
	second := makeVerifiedEvent(t, "duplicate-jti", "delegation", a, now)
	if _, err := ComputeRevocationCascade(RevocationCascadeRequest{DelegationParents: parents, TenantID: cascadeTenant, NowEpoch: now.Unix(), Revocations: []VerifiedRevocationEvent{first, second}}); err == nil {
		t.Fatal("duplicate event JTI unexpectedly accepted")
	}
}

func TestRevocationEventHeaderCompatibilityAndDuplicateClaims(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	key := cascadeAuthorityKey()
	digest := "sha256:" + rawDigest('e')
	payload := map[string]any{"ver": revocationEventVersion, "iss": cascadeIssuer, "aud": revocationEventAudience, "tenant_id": cascadeTenant, "subject_type": "delegation", "subject_digest": digest, "reason_code": "key_compromise", "effective_at": now.Add(-time.Second).Unix(), "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "header-test-jti"}
	// A non-critical extension header is ignored by the legacy Python verifier;
	// critical extensions and unencoded payload mode are rejected.
	header := map[string]any{"alg": "EdDSA", "kid": cascadeKid, "typ": revocationEventJWS, "x-extension": "opaque"}
	compact := signEventFixture(t, key, header, payload)
	context := RevocationEventContext{CompactJWS: compact, AuthorityPublicJWK: cascadeAuthorityJWK(key), AuthorityKeyID: cascadeKid, AuthoritySubject: cascadeIssuer, TenantID: cascadeTenant, SubjectType: "delegation", SubjectDigest: digest, ReasonCode: "key_compromise", EffectiveAt: now.Add(-time.Second).Unix(), Now: now}
	if _, err := VerifyRevocationJWS(context); err != nil {
		t.Fatalf("non-critical header extension should remain compatible: %v", err)
	}
	header["crit"] = []string{"x-extension"}
	context.CompactJWS = signEventFixture(t, key, header, payload)
	if _, err := VerifyRevocationJWS(context); err == nil {
		t.Fatal("critical extension header unexpectedly accepted")
	}
	header = map[string]any{"alg": "EdDSA", "kid": cascadeKid, "typ": revocationEventJWS, "b64": false}
	context.CompactJWS = signEventFixture(t, key, header, payload)
	if _, err := VerifyRevocationJWS(context); err == nil {
		t.Fatal("b64=false header unexpectedly accepted")
	}

	// Inject a duplicate claim member directly into the protected payload.
	header = map[string]any{"alg": "EdDSA", "kid": cascadeKid, "typ": revocationEventJWS}
	compact = signEventFixture(t, key, header, payload)
	parts := strings.Split(compact, ".")
	payloadRaw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	dup := strings.Replace(string(payloadRaw), `"ver":"ada-revocation/1"`, `"ver":"ada-revocation/1","ver":"ada-revocation/1"`, 1)
	if dup == string(payloadRaw) {
		t.Fatal("duplicate claim test mutation failed")
	}
	context.CompactJWS = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(dup)) + "." + parts[2]
	if _, err := VerifyRevocationJWS(context); err == nil {
		t.Fatal("duplicate JWS payload member unexpectedly accepted")
	}
}

func ExampleComputeRevocationCascade() {
	root := rawDigest('a')
	_ = fmt.Sprintf("%s", root)
	// See TestRevocationCascadeFromRootAndChildDelegation for a signed fixture.
	fmt.Println("cascade evaluation requires a verified revocation event")
	// Output: cascade evaluation requires a verified revocation event
}

func TestRevocationCascadeNormalizesPrefixedDigestsAndSortsImpacts(t *testing.T) {
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	root, child := rawDigest('a'), rawDigest('b')
	prefixedRoot := "sha256:" + root
	parents := map[string]*string{
		prefixedRoot:      nil,
		"sha256:" + child: &prefixedRoot,
	}
	later := makeVerifiedEvent(t, "event-later-0001", "delegation", root, now.Add(-10*time.Second))
	earlier := makeVerifiedEvent(t, "event-earlier-01", "delegation", root, now.Add(-100*time.Second))
	impact, err := ComputeRevocationCascade(RevocationCascadeRequest{
		DelegationParents: parents,
		DependencyIndex:   map[string][]string{"sha256:" + rawDigest('1'): {"sha256:" + child}},
		TenantID:          cascadeTenant,
		NowEpoch:          now.Unix(),
		Revocations:       []VerifiedRevocationEvent{later, earlier},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{root, child} {
		items := impact[node]
		if len(items) != 2 {
			t.Fatalf("node %s has %d impacts, want 2", node, len(items))
		}
		if items[0].RevocationJTI != earlier.JTI || items[1].RevocationJTI != later.JTI {
			t.Fatalf("impact order for %s is not deterministic by effective_at: %+v", node, items)
		}
	}
}
