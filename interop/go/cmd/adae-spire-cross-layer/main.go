package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	verifier "github.com/danielcarredano/ADAE/interop/go"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	defaultServerID          = "spiffe://example.org/ns/production/sa/adae-inbound-server"
	defaultClientID          = "spiffe://example.org/ns/production/sa/adae-outbound-client"
	testJWTServiceAudience   = "adae-gateway"
	testApplicationPrincipal = "agent:c"
	maxHTTPBodyBytes         = 1 << 20
)

type delegationVector struct {
	ID    string `json:"id"`
	Now   int64  `json:"now"`
	Input struct {
		Chain              []json.RawMessage          `json:"chain"`
		ExpectedRootIssuer string                     `json:"expected_root_issuer"`
		Audience           string                     `json:"audience"`
		Action             string                     `json:"action"`
		Resource           string                     `json:"resource"`
		TrustedRootKeys    map[string]json.RawMessage `json:"trusted_root_keys"`
	} `json:"input"`
}

type chainRequest struct {
	Chain []json.RawMessage `json:"chain"`
}

type bindingResponse struct {
	Accepted              bool     `json:"accepted"`
	Profile               string   `json:"profile"`
	TransportPeerSPIFFEID string   `json:"transport_peer_spiffe_id"`
	ApplicationPrincipal  string   `json:"application_principal"`
	RootPrincipal         string   `json:"root_principal"`
	DelegationIDs         []string `json:"delegation_ids"`
	DelegationChainDigest string   `json:"delegation_chain_digest"`
	BindingDigest         string   `json:"binding_digest"`
	VerifiedAt            int64    `json:"verified_at"`
}

type liveReport struct {
	Status                string   `json:"status"`
	Mode                  string   `json:"mode"`
	SPIFFEID              string   `json:"spiffe_id,omitempty"`
	PeerSPIFFEID          string   `json:"peer_spiffe_id,omitempty"`
	ApplicationPrincipal  string   `json:"application_principal,omitempty"`
	DelegationIDs         []string `json:"delegation_ids,omitempty"`
	DelegationChainDigest string   `json:"delegation_chain_digest,omitempty"`
	BindingDigest         string   `json:"binding_digest,omitempty"`
	HTTPStatus            int      `json:"http_status,omitempty"`
	JWTServiceAudience    string   `json:"jwt_service_audience,omitempty"`
	ForgedIdentityHeaders bool     `json:"forged_identity_headers_sent_and_ignored,omitempty"`
	Error                 string   `json:"error,omitempty"`
}

type options struct {
	mode, socket, repoRoot, serverID, clientID, serverName string
	bindHost, readyFile, reportFile                        string
	port                                                   int
}

func main() {
	var opts options
	flag.StringVar(&opts.mode, "mode", "", "server or client")
	flag.StringVar(&opts.socket, "socket", "", "absolute SPIFFE Workload API Unix socket path")
	flag.StringVar(&opts.repoRoot, "repo-root", ".", "ADAE repository root containing conformance vectors")
	flag.StringVar(&opts.serverID, "server-spiffe-id", defaultServerID, "expected inbound server SPIFFE ID")
	flag.StringVar(&opts.clientID, "client-spiffe-id", defaultClientID, "expected outbound client SPIFFE ID")
	flag.StringVar(&opts.serverName, "server-name", "localhost", "TLS DNS server name")
	flag.StringVar(&opts.bindHost, "bind-host", "127.0.0.1", "server bind address")
	flag.IntVar(&opts.port, "port", 0, "TCP port")
	flag.StringVar(&opts.readyFile, "ready-file", "", "server readiness JSON file")
	flag.StringVar(&opts.reportFile, "report-file", "", "result JSON file")
	flag.Parse()

	var err error
	switch opts.mode {
	case "server":
		err = runServer(opts)
	case "client":
		err = runClient(opts)
	default:
		err = errors.New("--mode must be server or client")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		if opts.reportFile != "" {
			_ = writeJSON(opts.reportFile, liveReport{Status: "failed", Mode: opts.mode, Error: err.Error()})
		}
		os.Exit(1)
	}
}

func openSources(ctx context.Context, socket string) (*workloadapi.X509Source, *workloadapi.JWTSource, error) {
	if !filepath.IsAbs(socket) {
		return nil, nil, errors.New("SPIFFE Workload API socket path must be absolute")
	}
	address := "unix://" + socket
	x509Source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(address)))
	if err != nil {
		return nil, nil, fmt.Errorf("connect to SPIFFE X.509 Workload API: %w", err)
	}
	jwtSource, err := workloadapi.NewJWTSource(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(address)))
	if err != nil {
		_ = x509Source.Close()
		return nil, nil, fmt.Errorf("connect to SPIFFE JWT Workload API: %w", err)
	}
	return x509Source, jwtSource, nil
}

func loadVector(repoRoot string) (delegationVector, error) {
	path := filepath.Join(repoRoot, "conformance", "vectors", "delegation.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return delegationVector{}, fmt.Errorf("read delegation vectors: %w", err)
	}
	var vectors []delegationVector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		return delegationVector{}, fmt.Errorf("decode delegation vectors: %w", err)
	}
	for _, vector := range vectors {
		if vector.ID == "delegation/valid/three-hop" {
			if vector.Now == 0 || len(vector.Input.Chain) != 3 {
				return delegationVector{}, errors.New("three-hop live SPIRE vector is malformed")
			}
			return vector, nil
		}
	}
	return delegationVector{}, errors.New("published three-hop delegation vector not found")
}

func trustRoots(source *workloadapi.X509Source, trustDomain string) (*x509.CertPool, error) {
	domain, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return nil, err
	}
	bundle, err := source.GetX509BundleForTrustDomain(domain)
	if err != nil {
		return nil, fmt.Errorf("get X.509 bundle for %s: %w", trustDomain, err)
	}
	roots := x509.NewCertPool()
	for _, authority := range bundle.X509Authorities() {
		roots.AddCert(authority)
	}
	if len(bundle.X509Authorities()) == 0 {
		return nil, fmt.Errorf("SPIFFE X.509 bundle for %s is empty", trustDomain)
	}
	return roots, nil
}

func serverSVIDCertificate(source *workloadapi.X509Source, expectedID, serverName string) (tls.Certificate, string, error) {
	svid, err := source.GetX509SVID()
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("fetch server X.509-SVID: %w", err)
	}
	if svid.ID.String() != expectedID {
		return tls.Certificate{}, "", fmt.Errorf("server Workload API returned %s, expected %s", svid.ID, expectedID)
	}
	if len(svid.Certificates) == 0 {
		return tls.Certificate{}, "", errors.New("server X.509-SVID has no leaf certificate")
	}
	hasDNSName := false
	for _, dnsName := range svid.Certificates[0].DNSNames {
		if dnsName == serverName {
			hasDNSName = true
		}
	}
	if !hasDNSName {
		return tls.Certificate{}, "", fmt.Errorf("server X.509-SVID does not contain DNS SAN %q", serverName)
	}
	certPEM, keyPEM, err := svid.Marshal()
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("marshal server X.509-SVID: %w", err)
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("load server X.509-SVID keypair: %w", err)
	}
	return certificate, svid.ID.String(), nil
}

func runServer(opts options) error {
	if opts.socket == "" || opts.port < 1 || opts.readyFile == "" || opts.reportFile == "" {
		return errors.New("server mode requires --socket, --port, --ready-file and --report-file")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	x509Source, jwtSource, err := openSources(ctx, opts.socket)
	if err != nil {
		return err
	}
	defer x509Source.Close()
	defer jwtSource.Close()

	certificate, serverID, err := serverSVIDCertificate(x509Source, opts.serverID, opts.serverName)
	if err != nil {
		return err
	}
	roots, err := trustRoots(x509Source, "example.org")
	if err != nil {
		return err
	}
	vector, err := loadVector(opts.repoRoot)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", opts.bindHost, opts.port))
	if err != nil {
		return fmt.Errorf("listen for live SPIRE client: %w", err)
	}
	defer listener.Close()

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots,
	}
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/cross-layer" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			if r.TLS == nil {
				http.Error(w, "TLS connection state is missing", http.StatusUnauthorized)
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes+1))
			if err != nil || len(body) > maxHTTPBodyBytes {
				http.Error(w, "request body invalid or too large", http.StatusBadRequest)
				return
			}
			var incoming chainRequest
			if err := json.Unmarshal(body, &incoming); err != nil || len(incoming.Chain) == 0 {
				http.Error(w, "delegation chain is malformed", http.StatusBadRequest)
				return
			}
			// This fixed principal is supplied by the lab's trusted application-auth
			// fixture, not by request headers. The real host substitutes its validated
			// OAuth AccessToken.subject here.
			authenticatedPrincipal := testApplicationPrincipal
			binding, err := verifier.VerifyCrossLayerBinding(verifier.CrossLayerRequest{
				TLSState:             *r.TLS,
				X509Bundles:          x509Source,
				JWTBundles:           jwtSource,
				JWTToken:             r.Header.Get("X-SPIFFE-JWT-SVID"),
				ApplicationPrincipal: authenticatedPrincipal,
				ConnectionID:         r.RemoteAddr,
				Chain:                incoming.Chain,
				TrustedRootKeys:      vector.Input.TrustedRootKeys,
				ExpectedRootIssuer:   vector.Input.ExpectedRootIssuer,
				ExpectedSVIDAudience: testJWTServiceAudience,
				ApplicationAudience:  vector.Input.Audience,
				Action:               vector.Input.Action,
				Resource:             vector.Input.Resource,
				RelayPolicy:          map[string][]string{opts.clientID: {authenticatedPrincipal}},
				RelayPolicyID:        "relay-policy-live-spire-ci",
				RelayPolicyVersion:   "2026-12-02.1",
				Now:                  time.Now().UTC(),
				DelegationNow:        vector.Now,
			})
			if err != nil {
				http.Error(w, "cross-layer verification rejected: "+err.Error(), http.StatusUnauthorized)
				return
			}
			result := bindingResponse{
				Accepted:              true,
				Profile:               binding.Profile,
				TransportPeerSPIFFEID: binding.TransportPeerSPIFFEID,
				ApplicationPrincipal:  binding.ApplicationPrincipal,
				RootPrincipal:         binding.RootPrincipal,
				DelegationIDs:         binding.DelegationIDs,
				DelegationChainDigest: binding.DelegationChainDigest,
				BindingDigest:         binding.BindingDigest,
				VerifiedAt:            binding.VerifiedAt,
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(result)
		}),
	}
	ready := map[string]any{"status": "ready", "server_spiffe_id": serverID, "port": opts.port, "client_auth": "RequireAndVerifyClientCert"}
	if err := writeJSON(opts.readyFile, ready); err != nil {
		return err
	}
	return server.Serve(tls.NewListener(listener, tlsConfig))
}

func runClient(opts options) error {
	if opts.socket == "" || opts.port < 1 || opts.reportFile == "" {
		return errors.New("client mode requires --socket, --port and --report-file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	x509Source, jwtSource, err := openSources(ctx, opts.socket)
	if err != nil {
		return err
	}
	defer x509Source.Close()
	defer jwtSource.Close()

	clientSVID, err := x509Source.GetX509SVID()
	if err != nil {
		return fmt.Errorf("fetch client X.509-SVID: %w", err)
	}
	if clientSVID.ID.String() != opts.clientID {
		return fmt.Errorf("client Workload API returned %s, expected %s", clientSVID.ID, opts.clientID)
	}
	certPEM, keyPEM, err := clientSVID.Marshal()
	if err != nil {
		return fmt.Errorf("marshal client X.509-SVID: %w", err)
	}
	clientCertificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("load client X.509-SVID keypair: %w", err)
	}
	roots, err := trustRoots(x509Source, "example.org")
	if err != nil {
		return err
	}

	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS12,
		ServerName:   opts.serverName,
		Certificates: []tls.Certificate{clientCertificate},
		RootCAs:      roots,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			peerID, _, err := x509svid.ParseAndVerify(rawCerts, x509Source)
			if err != nil {
				return fmt.Errorf("verify server SPIFFE X.509-SVID: %w", err)
			}
			if peerID.String() != opts.serverID {
				return fmt.Errorf("server SPIFFE identity mismatch: got %s, expected %s", peerID, opts.serverID)
			}
			return nil
		},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}

	jwtSVID, err := jwtSource.FetchJWTSVID(ctx, jwtsvid.Params{Audience: testJWTServiceAudience})
	if err != nil {
		return fmt.Errorf("fetch client JWT-SVID for audience %s: %w", testJWTServiceAudience, err)
	}
	vector, err := loadVector(opts.repoRoot)
	if err != nil {
		return err
	}
	body, err := json.Marshal(chainRequest{Chain: vector.Input.Chain})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d/v1/cross-layer", opts.port), strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-SPIFFE-JWT-SVID", jwtSVID.Marshal())
	// These deliberately forged headers must have no authority in the server.
	// The handler derives transport identity from Request.TLS and the application
	// principal from its trusted auth context, never from either header.
	request.Header.Set("X-SPIFFE-ID", "spiffe://example.org/ns/attacker/forged")
	request.Header.Set("X-ADAE-Principal", "agent:attacker")

	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("send live SPIRE cross-layer request: %w", err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("live SPIRE cross-layer request returned HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(responseBody)))
	}
	var binding bindingResponse
	if err := json.Unmarshal(responseBody, &binding); err != nil {
		return fmt.Errorf("decode live cross-layer response: %w", err)
	}
	if !binding.Accepted || binding.TransportPeerSPIFFEID != clientSVID.ID.String() || binding.ApplicationPrincipal != testApplicationPrincipal {
		return fmt.Errorf("server returned unexpected cross-layer binding: %+v", binding)
	}
	if !sameStrings(binding.DelegationIDs, []string{"node-0", "node-1", "node-2"}) {
		return fmt.Errorf("server returned unexpected delegation chain: %v", binding.DelegationIDs)
	}
	if len(binding.BindingDigest) != 64 || len(binding.DelegationChainDigest) != 64 {
		return errors.New("server did not return canonical cross-layer evidence digests")
	}
	return writeJSON(opts.reportFile, liveReport{
		Status:                "passed",
		Mode:                  "client",
		SPIFFEID:              clientSVID.ID.String(),
		PeerSPIFFEID:          binding.TransportPeerSPIFFEID,
		ApplicationPrincipal:  binding.ApplicationPrincipal,
		DelegationIDs:         binding.DelegationIDs,
		DelegationChainDigest: binding.DelegationChainDigest,
		BindingDigest:         binding.BindingDigest,
		HTTPStatus:            response.StatusCode,
		JWTServiceAudience:    testJWTServiceAudience,
		ForgedIdentityHeaders: true,
	})
}

func sameStrings(a, b []string) bool {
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

func writeJSON(path string, value any) error {
	if path == "" {
		return errors.New("report path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	encodeErr := encoder.Encode(value)
	closeErr := file.Close()
	if encodeErr != nil {
		return encodeErr
	}
	return closeErr
}
