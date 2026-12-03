package verifier

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

type delegationInput struct {
	Chain           []json.RawMessage          `json:"chain"`
	Audience        string                     `json:"audience"`
	Action          string                     `json:"action"`
	Resource        string                     `json:"resource"`
	TrustedRootKeys map[string]json.RawMessage `json:"trusted_root_keys"`
}

type crossLayerJWTSVID struct {
	KeyID     string   `json:"key_id"`
	Algorithm string   `json:"algorithm"`
	Audience  []string `json:"audience"`
	ExpiresAt int64    `json:"expires_at"`
	JTI       string   `json:"jti"`
}

type crossLayerVector struct {
	Profile                string              `json:"profile"`
	ID                     string              `json:"id"`
	SourceDelegationVector string              `json:"source_delegation_vector"`
	Now                    int64               `json:"now"`
	TransportPeerSPIFFEID  string              `json:"transport_peer_spiffe_id"`
	TransportConnectionID  string              `json:"transport_connection_id"`
	JWTSVID                crossLayerJWTSVID   `json:"jwt_svid"`
	ApplicationPrincipal   string              `json:"application_principal"`
	ExpectedRootIssuer     string              `json:"expected_root_issuer"`
	ApplicationAudience    string              `json:"application_audience"`
	Action                 string              `json:"action"`
	Resource               string              `json:"resource"`
	RelayPolicy            map[string][]string `json:"relay_policy"`
	RelayPolicyID          string              `json:"relay_policy_id"`
	RelayPolicyVersion     string              `json:"relay_policy_version"`
	Expected               struct {
		Valid                 bool     `json:"valid"`
		DelegationIDs         []string `json:"delegation_ids"`
		DelegationChainDigest string   `json:"delegation_chain_digest"`
		BindingDigest         string   `json:"binding_digest"`
	} `json:"expected"`
}

func loadCrossLayerVector(t *testing.T) crossLayerVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "cross-layer-binding-v1.json"))
	if err != nil {
		t.Fatalf("read shared cross-layer vector: %v", err)
	}
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		t.Fatalf("invalid shared cross-layer vector: %v", err)
	}
	var vector crossLayerVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatalf("decode shared cross-layer vector: %v", err)
	}
	return vector
}

func loadDelegationInput(t *testing.T, vectorID string) delegationInput {
	t.Helper()
	for _, probe := range loadVectors(t, "delegation") {
		if probe.ID == vectorID {
			var input delegationInput
			if err := json.Unmarshal(probe.Input, &input); err != nil {
				t.Fatalf("decode source delegation vector: %v", err)
			}
			return input
		}
	}
	t.Fatalf("source delegation vector %q is missing", vectorID)
	return delegationInput{}
}

type testSPIFFECredentials struct {
	rootPool    *x509.CertPool
	clientCert  tls.Certificate
	serverCert  tls.Certificate
	jwtPrivate  *rsa.PrivateKey
	jwtBundles  *jwtbundle.Bundle
	x509Bundles *x509bundle.Bundle
}

func makeTestSPIFFECredentials(t *testing.T, trustDomain, peerID string) testSPIFFECredentials {
	t.Helper()
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "ADAE test SPIFFE root"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(2 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)

	makeLeaf := func(serial int64, subject string, dnsNames []string, uris []*url.URL, usage x509.ExtKeyUsage) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: subject},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(2 * 365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			DNSNames:     dnsNames,
			URIs:         uris,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, rootCert, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, rootDER}, PrivateKey: key, Leaf: cert}
	}
	peerURI, err := url.Parse(peerID)
	if err != nil {
		t.Fatal(err)
	}
	clientCert := makeLeaf(101, "ADAE test peer", nil, []*url.URL{peerURI}, x509.ExtKeyUsageClientAuth)
	serverCert := makeLeaf(102, "ADAE test TLS server", []string{"localhost"}, nil, x509.ExtKeyUsageServerAuth)

	jwtPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	return testSPIFFECredentials{
		rootPool:    rootPool,
		clientCert:  clientCert,
		serverCert:  serverCert,
		jwtPrivate:  jwtPrivate,
		jwtBundles:  jwtbundle.FromJWTAuthorities(td, map[string]crypto.PublicKey{"jwt-svid-key": &jwtPrivate.PublicKey}),
		x509Bundles: x509bundle.FromX509Authorities(td, []*x509.Certificate{rootCert}),
	}
}

func liveTLSPeerState(t *testing.T, credentials testSPIFFECredentials) tls.ConnectionState {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{credentials.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    credentials.rootPool,
		MinVersion:   tls.VersionTLS12,
	})
	defer server.Close()

	type handshakeResult struct {
		state tls.ConnectionState
		err   error
	}
	result := make(chan handshakeResult, 1)
	go func() {
		conn, acceptErr := server.Accept()
		if acceptErr != nil {
			result <- handshakeResult{err: acceptErr}
			return
		}
		defer conn.Close()
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			result <- handshakeResult{err: errors.New("accepted listener returned a non-TLS connection")}
			return
		}
		if handshakeErr := tlsConn.Handshake(); handshakeErr != nil {
			result <- handshakeResult{err: handshakeErr}
			return
		}
		result <- handshakeResult{state: tlsConn.ConnectionState()}
	}()

	client, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{credentials.clientCert},
		RootCAs:      credentials.rootPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("client mTLS handshake: %v", err)
	}
	_ = client.Close()
	handshake := <-result
	if handshake.err != nil {
		t.Fatalf("server mTLS handshake: %v", handshake.err)
	}
	if !handshake.state.HandshakeComplete || len(handshake.state.PeerCertificates) == 0 {
		t.Fatal("server did not capture an authenticated live client certificate")
	}
	return handshake.state
}

func signTestJWTSVID(t *testing.T, private *rsa.PrivateKey, subject string, audiences []string, jti string, expiresAt time.Time) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": "jwt-svid-key", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{
		"sub": subject,
		"aud": audiences,
		"iat": time.Now().UTC().Unix(),
		"exp": expiresAt.Unix(),
		"jti": jti,
	})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + encode(signature)
}

func buildCrossLayerRequest(t *testing.T, mismatchSVIDSubject string) (CrossLayerRequest, crossLayerVector, testSPIFFECredentials) {
	t.Helper()
	vector := loadCrossLayerVector(t)
	input := loadDelegationInput(t, vector.SourceDelegationVector)
	credentials := makeTestSPIFFECredentials(t, "example.org", vector.TransportPeerSPIFFEID)
	if mismatchSVIDSubject == "" {
		mismatchSVIDSubject = vector.TransportPeerSPIFFEID
	}
	now := time.Unix(vector.Now, 0).UTC()
	token := signTestJWTSVID(t, credentials.jwtPrivate, mismatchSVIDSubject, vector.JWTSVID.Audience, vector.JWTSVID.JTI, time.Unix(vector.JWTSVID.ExpiresAt, 0).UTC())
	return CrossLayerRequest{
		TLSState:             liveTLSPeerState(t, credentials),
		X509Bundles:          credentials.x509Bundles,
		JWTBundles:           credentials.jwtBundles,
		JWTToken:             token,
		ApplicationPrincipal: vector.ApplicationPrincipal,
		ConnectionID:         vector.TransportConnectionID,
		Chain:                input.Chain,
		TrustedRootKeys:      input.TrustedRootKeys,
		ExpectedRootIssuer:   vector.ExpectedRootIssuer,
		ExpectedSVIDAudience: vector.JWTSVID.Audience[0],
		ApplicationAudience:  vector.ApplicationAudience,
		Action:               vector.Action,
		Resource:             vector.Resource,
		RelayPolicy:          vector.RelayPolicy,
		RelayPolicyID:        vector.RelayPolicyID,
		RelayPolicyVersion:   vector.RelayPolicyVersion,
		Now:                  now,
	}, vector, credentials
}

func TestIndependentCrossLayerBindingWithLiveSPIFFEMTLSAndJWTsvid(t *testing.T) {
	request, vector, _ := buildCrossLayerRequest(t, "")
	binding, err := VerifyCrossLayerBinding(request)
	if err != nil {
		t.Fatalf("verify cross-layer binding: %v", err)
	}
	if binding.Profile != vector.Profile || binding.TransportPeerSPIFFEID != vector.TransportPeerSPIFFEID {
		t.Fatalf("unexpected profile or transport peer: %+v", binding)
	}
	if binding.RootPrincipal != "org:acme" || binding.ApplicationPrincipal != vector.ApplicationPrincipal {
		t.Fatalf("unexpected principals: root=%s application=%s", binding.RootPrincipal, binding.ApplicationPrincipal)
	}
	if binding.SVIDJTI == nil || *binding.SVIDJTI != vector.JWTSVID.JTI {
		t.Fatalf("unexpected JWT-SVID jti: %v", binding.SVIDJTI)
	}
	if !equalStringSlices(binding.DelegationIDs, vector.Expected.DelegationIDs) || binding.DelegationChainDigest != vector.Expected.DelegationChainDigest || binding.BindingDigest != vector.Expected.BindingDigest {
		t.Fatalf("Go result differs from shared Python/Go vector: ids=%v chain=%s binding=%s", binding.DelegationIDs, binding.DelegationChainDigest, binding.BindingDigest)
	}
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestCrossLayerRejectsJWTSubjectThatDiffersFromLiveTLSX509SVID(t *testing.T) {
	request, vector, _ := buildCrossLayerRequest(t, "spiffe://example.org/ns/prod/other")
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "identity_mismatch") {
		t.Fatalf("expected X.509/JWT SPIFFE ID mismatch, got %v", err)
	}
	_ = vector
}

func TestCrossLayerRejectsRelayPolicyThatDoesNotAuthorizeApplication(t *testing.T) {
	request, vector, _ := buildCrossLayerRequest(t, "")
	request.RelayPolicy[vector.TransportPeerSPIFFEID] = []string{"agent:other"}
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "relay_denied") {
		t.Fatalf("expected relay policy denial, got %v", err)
	}
}

func TestCrossLayerRejectsTerminalDelegationPrincipalMismatch(t *testing.T) {
	request, vector, _ := buildCrossLayerRequest(t, "")
	request.ApplicationPrincipal = "agent:other"
	request.RelayPolicy[vector.TransportPeerSPIFFEID] = []string{"agent:other"}
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "principal_mismatch") {
		t.Fatalf("expected terminal principal mismatch, got %v", err)
	}
}

func TestCrossLayerRejectsWrongJWTServiceAudience(t *testing.T) {
	request, vector, credentials := buildCrossLayerRequest(t, "")
	request.JWTToken = signTestJWTSVID(t, credentials.jwtPrivate, vector.TransportPeerSPIFFEID, []string{"another-service"}, vector.JWTSVID.JTI, request.Now.Add(30*time.Minute))
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "jwt_svid_untrusted") {
		t.Fatalf("expected JWT-SVID audience rejection, got %v", err)
	}
}

func TestCrossLayerAcceptsJWTServiceAmongMultipleAudiences(t *testing.T) {
	request, vector, credentials := buildCrossLayerRequest(t, "")
	request.JWTToken = signTestJWTSVID(t, credentials.jwtPrivate, vector.TransportPeerSPIFFEID, []string{"another-service", vector.JWTSVID.Audience[0]}, vector.JWTSVID.JTI, time.Unix(vector.JWTSVID.ExpiresAt, 0).UTC())
	binding, err := VerifyCrossLayerBinding(request)
	if err != nil {
		t.Fatalf("expected configured service audience to be accepted when present among multiple JWT audiences: %v", err)
	}
	if !contains(binding.SVIDAudience, vector.JWTSVID.Audience[0]) || len(binding.SVIDAudience) != 2 {
		t.Fatalf("unexpected JWT audience set: %v", binding.SVIDAudience)
	}
}

func TestCrossLayerRejectsJWTSignatureTampering(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	parts := strings.Split(request.JWTToken, ".")
	parts[2] = strings.Repeat("A", len(parts[2]))
	request.JWTToken = strings.Join(parts, ".")
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "jwt_svid_untrusted") {
		t.Fatalf("expected invalid JWT signature rejection, got %v", err)
	}
}

func TestCrossLayerRejectsOversizedJWTsvid(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.JWTToken = strings.Repeat("A", maxJWTSVIDBytes+1)
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "jwt_svid_too_large") {
		t.Fatalf("expected JWT-SVID size limit, got %v", err)
	}
}

func TestCrossLayerRejectsUntrustedX509Bundle(t *testing.T) {
	request, vector, _ := buildCrossLayerRequest(t, "")
	rogue := makeTestSPIFFECredentials(t, "example.org", vector.TransportPeerSPIFFEID)
	request.X509Bundles = rogue.x509Bundles
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "transport_identity_untrusted") {
		t.Fatalf("expected untrusted X.509-SVID rejection, got %v", err)
	}
}

func TestCrossLayerRejectsMissingLiveTransportCertificate(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.TLSState = tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "transport_identity_unverified") {
		t.Fatalf("expected incomplete TLS state to fail before identity parsing, got %v", err)
	}
}

func TestCrossLayerRejectsTLSStateWithoutVerifiedClientChain(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.TLSState.VerifiedChains = nil
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "transport_identity_unverified") {
		t.Fatalf("expected server TLS client-certificate verification evidence to be required, got %v", err)
	}
}

func TestCrossLayerRejectsRelayPolicyFromAnotherTrustDomain(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.RelayPolicy = map[string][]string{"spiffe://other.org/ns/prod/gateway": {"agent:c"}}
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "relay_policy_missing") {
		t.Fatalf("expected a policy for the exact authenticated peer to be required, got %v", err)
	}
}

func TestCrossLayerRejectsDuplicateRelayPrincipals(t *testing.T) {
	request, vector, _ := buildCrossLayerRequest(t, "")
	request.RelayPolicy[vector.TransportPeerSPIFFEID] = []string{"agent:c", "agent:c"}
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "relay_policy_invalid") {
		t.Fatalf("expected duplicate relay principal rejection, got %v", err)
	}
}

func TestCrossLayerRejectsTamperedDelegationChain(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(request.Chain[0], &envelope); err != nil {
		t.Fatal(err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(envelope["payload"], &payload); err != nil {
		t.Fatal(err)
	}
	payload["delegatee"], _ = json.Marshal("agent:attacker")
	envelope["payload"], _ = json.Marshal(payload)
	request.Chain[0], _ = json.Marshal(envelope)
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "delegation_invalid") {
		t.Fatalf("expected tampered delegation chain rejection, got %v", err)
	}
}

func TestCrossLayerRejectsUntrustedApplicationRootIssuer(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.ExpectedRootIssuer = "org:attacker"
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "delegation_invalid") {
		t.Fatalf("expected wrong delegation root issuer rejection, got %v", err)
	}
}

func TestCrossLayerPolicyAndRootConfigMustBeHostSupplied(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.TrustedRootKeys = nil
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "root_keys_missing") {
		t.Fatalf("expected missing root key configuration rejection, got %v", err)
	}
}

func TestCrossLayerRejectsActionOutsideDelegatedScope(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.Action = "payment:delete"
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "delegation_invalid") {
		t.Fatalf("expected action outside delegation scope to be rejected, got %v", err)
	}
}

func TestCrossLayerRejectsResourceOutsideDelegatedScope(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.Resource = "account:attacker"
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "delegation_invalid") {
		t.Fatalf("expected resource outside delegation scope to be rejected, got %v", err)
	}
}

func TestCrossLayerRejectsExpiredJWTAtVerificationTime(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	request.Now = request.Now.Add(31 * time.Minute)
	if _, err := VerifyCrossLayerBinding(request); err == nil || !strings.Contains(err.Error(), "jwt_svid_expired") {
		t.Fatalf("expected expired JWT-SVID rejection at the supplied verification time, got %v", err)
	}
}

func TestCrossLayerBindingDigestMatchesCanonicalEvidenceDocument(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	binding, err := VerifyCrossLayerBinding(request)
	if err != nil {
		t.Fatal(err)
	}
	document := map[string]any{
		"profile":                  binding.Profile,
		"transport_peer_spiffe_id": binding.TransportPeerSPIFFEID,
		"application_principal":    binding.ApplicationPrincipal,
		"root_principal":           binding.RootPrincipal,
		"delegation_ids":           binding.DelegationIDs,
		"delegation_chain_digest":  binding.DelegationChainDigest,
		"svid_jti":                 binding.SVIDJTI,
		"svid_audience":            binding.SVIDAudience,
		"transport_connection_id":  binding.TransportConnectionID,
		"relay_policy_id":          binding.RelayPolicyID,
		"relay_policy_version":     binding.RelayPolicyVersion,
		"audience":                 binding.Audience,
		"action":                   binding.Action,
		"resource":                 binding.Resource,
		"verified_at":              binding.VerifiedAt,
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if binding.BindingDigest != hex.EncodeToString(digest[:]) {
		t.Fatalf("binding digest does not match canonical evidence document: got %s", binding.BindingDigest)
	}
}

func TestCrossLayerBindingDigestIsReproducible(t *testing.T) {
	request, _, _ := buildCrossLayerRequest(t, "")
	first, err := VerifyCrossLayerBinding(request)
	if err != nil {
		t.Fatal(err)
	}
	second, err := VerifyCrossLayerBinding(request)
	if err != nil {
		t.Fatal(err)
	}
	if first.BindingDigest != second.BindingDigest || first.DelegationChainDigest != second.DelegationChainDigest {
		t.Fatal("same evidence inputs and verification time did not produce stable digests")
	}
}
