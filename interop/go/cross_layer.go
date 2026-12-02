package verifier

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// CrossLayerRequest contains trusted verifier configuration and evidence from
// the authenticated server-side request context. TLSState MUST be the state
// returned by the accepted server-side *tls.Conn; it must never be assembled
// from HTTP headers or caller-supplied certificate data. Bundle sources and
// relay/root policy MUST be provisioned by the host, not the request caller.
type CrossLayerRequest struct {
	TLSState             tls.ConnectionState
	X509Bundles          x509bundle.Source
	JWTBundles           jwtbundle.Source
	JWTToken             string
	ApplicationPrincipal string
	ConnectionID         string
	Chain                []json.RawMessage
	TrustedRootKeys      map[string]json.RawMessage
	ExpectedRootIssuer   string
	ExpectedSVIDAudience string
	ApplicationAudience  string
	Action               string
	Resource             string
	RelayPolicy          map[string][]string
	RelayPolicyID        string
	RelayPolicyVersion   string
	Now                  time.Time
	// DelegationNow is an optional server-selected evaluation timestamp for
	// deterministic signed-chain fixtures. Production adapters should leave it
	// zero so the delegation chain and SVID are checked at the same current time.
	DelegationNow int64
}

// VerifiedCrossLayerBinding is the independently produced network-to-app
// identity binding. It is an evidence result, not a self-authenticating token.
type VerifiedCrossLayerBinding struct {
	Profile               string   `json:"profile"`
	TransportPeerSPIFFEID string   `json:"transport_peer_spiffe_id"`
	ApplicationPrincipal  string   `json:"application_principal"`
	RootPrincipal         string   `json:"root_principal"`
	DelegationIDs         []string `json:"delegation_ids"`
	DelegationChainDigest string   `json:"delegation_chain_digest"`
	SVIDJTI               *string  `json:"svid_jti"`
	SVIDAudience          []string `json:"svid_audience"`
	TransportConnectionID string   `json:"transport_connection_id"`
	RelayPolicyID         string   `json:"relay_policy_id"`
	RelayPolicyVersion    string   `json:"relay_policy_version"`
	Audience              string   `json:"audience"`
	Action                string   `json:"action"`
	Resource              string   `json:"resource"`
	VerifiedAt            int64    `json:"verified_at"`
	BindingDigest         string   `json:"binding_digest"`
}

// VerifyCrossLayerBinding independently verifies the live X.509-SVID peer,
// JWT-SVID signature and audience, OAuth/application principal, relay policy,
// and full signed delegation chain. It uses the maintained SPIFFE Go SDK for
// X.509-SVID and JWT-SVID verification rather than implementing SPIFFE JWT or
// certificate validation locally.
//
// The returned binding proves these inputs agreed at Now. It does not consume
// replay identifiers, query live cascading-revocation state, or atomically
// enforce shared budgets. Those remain mandatory execution-path controls.
func VerifyCrossLayerBinding(request CrossLayerRequest) (VerifiedCrossLayerBinding, error) {
	var zero VerifiedCrossLayerBinding
	if request.X509Bundles == nil || request.JWTBundles == nil {
		return zero, errors.New("cross_layer_trust_unavailable: trusted SPIFFE bundle sources are required")
	}
	if request.JWTToken == "" {
		return zero, errors.New("cross_layer_jwt_svid_required: JWT-SVID token is required")
	}
	if len(request.JWTToken) > maxJWTSVIDBytes {
		return zero, fmt.Errorf("cross_layer_jwt_svid_too_large: JWT-SVID exceeds %d-byte limit", maxJWTSVIDBytes)
	}
	if request.ApplicationPrincipal == "" || len(request.ApplicationPrincipal) > 256 {
		return zero, errors.New("cross_layer_application_principal_invalid")
	}
	if request.ConnectionID == "" || len(request.ConnectionID) > 256 {
		return zero, errors.New("cross_layer_connection_id_invalid")
	}
	for name, value := range map[string]string{
		"expected_svid_audience": request.ExpectedSVIDAudience,
		"application_audience":   request.ApplicationAudience,
		"action":                 request.Action,
		"resource":               request.Resource,
		"relay_policy_id":        request.RelayPolicyID,
		"relay_policy_version":   request.RelayPolicyVersion,
		"expected_root_issuer":   request.ExpectedRootIssuer,
	} {
		if strings.TrimSpace(value) == "" {
			return zero, fmt.Errorf("cross_layer_configuration_invalid: %s must be non-empty", name)
		}
	}
	if request.Now.IsZero() {
		request.Now = time.Now().UTC()
	}
	request.Now = request.Now.UTC()

	if !request.TLSState.HandshakeComplete || request.TLSState.Version < tls.VersionTLS12 {
		return zero, errors.New("cross_layer_transport_identity_missing: completed authenticated TLS 1.2+ connection state is required")
	}
	if len(request.TLSState.VerifiedChains) == 0 {
		return zero, errors.New("cross_layer_transport_identity_unverified: server-side TLS state has no verified client certificate chain")
	}
	if len(request.TLSState.PeerCertificates) == 0 {
		return zero, errors.New("cross_layer_transport_identity_missing: live TLS peer certificate is absent")
	}
	rawPeerCertificates := make([][]byte, 0, len(request.TLSState.PeerCertificates))
	for _, certificate := range request.TLSState.PeerCertificates {
		if certificate == nil || len(certificate.Raw) == 0 {
			return zero, errors.New("cross_layer_transport_identity_invalid: TLS peer certificate is malformed")
		}
		rawPeerCertificates = append(rawPeerCertificates, certificate.Raw)
	}
	peerID, _, err := x509svid.ParseAndVerify(rawPeerCertificates, request.X509Bundles, x509svid.WithTime(request.Now))
	if err != nil {
		return zero, fmt.Errorf("cross_layer_transport_identity_untrusted: %w", err)
	}
	if peerID.IsZero() {
		return zero, errors.New("cross_layer_transport_identity_invalid: verified X.509-SVID has no SPIFFE ID")
	}

	verifiedSVID, err := jwtsvid.ParseAndValidate(request.JWTToken, request.JWTBundles, []string{request.ExpectedSVIDAudience})
	if err != nil {
		return zero, fmt.Errorf("cross_layer_jwt_svid_untrusted: %w", err)
	}
	if verifiedSVID.ID.String() != peerID.String() {
		return zero, errors.New("cross_layer_identity_mismatch: JWT-SVID subject differs from the live TLS peer SPIFFE ID")
	}
	if !contains(verifiedSVID.Audience, request.ExpectedSVIDAudience) {
		return zero, errors.New("cross_layer_svid_audience_mismatch: JWT-SVID must include the configured transport service audience")
	}
	if !request.Now.Before(verifiedSVID.Expiry) {
		return zero, errors.New("cross_layer_jwt_svid_expired")
	}

	normalizedPolicy := make(map[string][]string, len(request.RelayPolicy))
	for configuredPeer, principals := range request.RelayPolicy {
		policyPeerID, parseErr := spiffeid.FromString(configuredPeer)
		if parseErr != nil || policyPeerID.String() != configuredPeer {
			return zero, errors.New("cross_layer_relay_policy_invalid: policy keys must be canonical workload SPIFFE IDs")
		}
		if len(principals) == 0 {
			return zero, errors.New("cross_layer_relay_policy_invalid: each relay peer must allow at least one application principal")
		}
		seen := make(map[string]struct{}, len(principals))
		for _, principal := range principals {
			if principal == "" {
				return zero, errors.New("cross_layer_relay_policy_invalid: empty application principal")
			}
			if _, exists := seen[principal]; exists {
				return zero, errors.New("cross_layer_relay_policy_invalid: duplicate application principal")
			}
			seen[principal] = struct{}{}
		}
		if _, exists := normalizedPolicy[policyPeerID.String()]; exists {
			return zero, errors.New("cross_layer_relay_policy_invalid: duplicate normalized relay peer")
		}
		normalizedPolicy[policyPeerID.String()] = principals
	}
	permittedPrincipals, ok := normalizedPolicy[peerID.String()]
	if !ok {
		return zero, errors.New("cross_layer_relay_policy_missing: transport peer has no explicit application identity binding")
	}
	permitted := make(map[string]struct{}, len(permittedPrincipals))
	for _, principal := range permittedPrincipals {
		permitted[principal] = struct{}{}
	}
	if _, ok := permitted[request.ApplicationPrincipal]; !ok {
		return zero, errors.New("cross_layer_relay_denied: transport peer is not authorized to relay the authenticated application principal")
	}

	if len(request.Chain) == 0 {
		return zero, errors.New("cross_layer_delegation_invalid: a non-empty signed delegation chain is required")
	}
	if len(request.TrustedRootKeys) == 0 {
		return zero, errors.New("cross_layer_root_keys_missing: server-managed trusted root keys are required")
	}
	chainJSON, err := json.Marshal(request.Chain)
	if err != nil {
		return zero, fmt.Errorf("cross_layer_delegation_invalid: %w", err)
	}
	input, err := json.Marshal(struct {
		Chain              []json.RawMessage          `json:"chain"`
		ExpectedRootIssuer string                     `json:"expected_root_issuer"`
		Audience           string                     `json:"audience"`
		Action             string                     `json:"action"`
		Resource           string                     `json:"resource"`
		TrustedRootKeys    map[string]json.RawMessage `json:"trusted_root_keys"`
	}{
		Chain:              request.Chain,
		ExpectedRootIssuer: request.ExpectedRootIssuer,
		Audience:           request.ApplicationAudience,
		Action:             request.Action,
		Resource:           request.Resource,
		TrustedRootKeys:    request.TrustedRootKeys,
	})
	if err != nil {
		return zero, fmt.Errorf("cross_layer_delegation_invalid: %w", err)
	}
	if len(input) > maxRequestBytes {
		return zero, fmt.Errorf("cross_layer_delegation_too_large: signed delegation request exceeds %d-byte limit", maxRequestBytes)
	}
	delegationNow := request.Now.Unix()
	if request.DelegationNow != 0 {
		delegationNow = request.DelegationNow
	}
	delegationIDs, err := verifyInput(input, delegationNow, defaultMaxDepth)
	if err != nil {
		return zero, fmt.Errorf("cross_layer_delegation_invalid: %w", err)
	}
	var envelopes []Envelope
	if err := json.Unmarshal(chainJSON, &envelopes); err != nil || len(envelopes) == 0 {
		return zero, errors.New("cross_layer_delegation_invalid: malformed signed envelope chain")
	}
	rootPrincipal := envelopes[0].Payload.Issuer
	applicationPrincipal := envelopes[len(envelopes)-1].Payload.Delegatee
	if applicationPrincipal != request.ApplicationPrincipal {
		return zero, errors.New("cross_layer_principal_mismatch: terminal delegation principal differs from the authenticated application principal")
	}

	chainCanonical, err := Canonicalize(chainJSON)
	if err != nil {
		return zero, fmt.Errorf("cross_layer_delegation_digest_failed: %w", err)
	}
	chainHash := sha256.Sum256(chainCanonical)
	chainDigest := hex.EncodeToString(chainHash[:])

	var jwtID *string
	if value, ok := verifiedSVID.Claims["jti"].(string); ok && value != "" {
		jwtID = &value
	}
	binding := VerifiedCrossLayerBinding{
		Profile:               "adae-cross-layer-binding/1",
		TransportPeerSPIFFEID: peerID.String(),
		ApplicationPrincipal:  applicationPrincipal,
		RootPrincipal:         rootPrincipal,
		DelegationIDs:         delegationIDs,
		DelegationChainDigest: chainDigest,
		SVIDJTI:               jwtID,
		SVIDAudience:          append([]string(nil), verifiedSVID.Audience...),
		TransportConnectionID: request.ConnectionID,
		RelayPolicyID:         request.RelayPolicyID,
		RelayPolicyVersion:    request.RelayPolicyVersion,
		Audience:              request.ApplicationAudience,
		Action:                request.Action,
		Resource:              request.Resource,
		VerifiedAt:            request.Now.Unix(),
	}
	bindingDocument := map[string]any{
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
	bindingJSON, err := json.Marshal(bindingDocument)
	if err != nil {
		return zero, fmt.Errorf("cross_layer_binding_digest_failed: %w", err)
	}
	bindingCanonical, err := Canonicalize(bindingJSON)
	if err != nil {
		return zero, fmt.Errorf("cross_layer_binding_digest_failed: %w", err)
	}
	bindingHash := sha256.Sum256(bindingCanonical)
	binding.BindingDigest = hex.EncodeToString(bindingHash[:])
	return binding, nil
}

// SPIFFETrustDomain parses and validates a SPIFFE trust-domain identifier for
// callers constructing Workload API bundle sources.
func SPIFFETrustDomain(value string) (spiffeid.TrustDomain, error) {
	return spiffeid.TrustDomainFromString(value)
}
