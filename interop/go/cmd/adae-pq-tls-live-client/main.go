package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	clientSPIFFEID = "spiffe://example.org/ns/production/sa/adae-outbound-client"
	proxyAddress   = "https://localhost"
)

type successReport struct {
	Status          string `json:"status"`
	HTTPStatus      int    `json:"http_status"`
	TLSVersion      string `json:"tls_version"`
	NegotiatedGroup string `json:"negotiated_group"`
	CurveID         uint16 `json:"curve_id"`
	ServerName      string `json:"server_name"`
	Response        struct {
		Status                   string `json:"status"`
		PeerSPIFFEID             string `json:"peer_spiffe_id"`
		ProxySPIFFEID            string `json:"proxy_spiffe_id"`
		PolicyDigest             string `json:"policy_digest"`
		ObserverKID              string `json:"observer_kid"`
		ObserverTLSVersion       string `json:"observer_tls_version"`
		ObserverNegotiated       string `json:"observer_negotiated_group"`
		RequestDigest            string `json:"request_digest"`
		EdgeAuthorizationSeen    bool   `json:"edge_authorization_verified"`
		DurableNonceStore        string `json:"durable_nonce_store"`
		DurableNonceReplayDenied bool   `json:"durable_nonce_replay_denied"`
	} `json:"asgi_verification"`
	ClassicalFallbackDenied bool   `json:"classical_fallback_denied"`
	ClassicalFallbackError  string `json:"classical_fallback_error"`
}

func main() {
	if len(os.Args) != 3 {
		fatal("usage: adae-pq-tls-live-client WORKLOAD_API_SOCKET PORT")
	}
	socket := os.Args[1]
	port := os.Args[2]
	if socket == "" || port == "" {
		fatal("Workload API socket and proxy port are required")
	}
	groupName, groupID, err := configuredPQGroup()
	if err != nil {
		fatal("invalid ADAE_LIVE_PQ_TLS_GROUP: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(
		workloadapi.WithAddr("unix://"+socket),
	))
	if err != nil {
		fatal("connect to SPIRE Workload API: %v", err)
	}
	defer source.Close()

	svid, err := source.GetX509SVID()
	if err != nil {
		fatal("fetch client X.509-SVID: %v", err)
	}
	if svid.ID.String() != clientSPIFFEID {
		fatal("Workload API selected unexpected client SPIFFE ID %q", svid.ID.String())
	}
	certPEM, keyPEM, err := svid.Marshal()
	if err != nil {
		fatal("marshal client X.509-SVID: %v", err)
	}
	clientCertificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		fatal("load client SVID keypair: %v", err)
	}
	domain, err := spiffeid.TrustDomainFromString("example.org")
	if err != nil {
		fatal("parse trust domain: %v", err)
	}
	bundle, err := source.GetX509BundleForTrustDomain(domain)
	if err != nil {
		fatal("fetch SPIFFE trust bundle: %v", err)
	}
	roots := x509.NewCertPool()
	for _, authority := range bundle.X509Authorities() {
		roots.AddCert(authority)
	}
	if len(bundle.X509Authorities()) == 0 {
		fatal("SPIRE Workload API returned an empty trust bundle")
	}

	url := proxyAddress + ":" + port + "/pqc-live-check?stage=post-ca-rotation"
	body := []byte(`{"operation":"attest-live-transport","sequence":1}`)
	pqTLS := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		ServerName:       "localhost",
		RootCAs:          roots,
		Certificates:     []tls.Certificate{clientCertificate},
		CurvePreferences: []tls.CurveID{groupID},
		NextProtos:       []string{"http/1.1"},
	}
	transport := &http.Transport{TLSClientConfig: pqTLS, ForceAttemptHTTP2: false, DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytesReader(body))
	if err != nil {
		fatal("create PQ TLS request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		fatal("hybrid TLS 1.3 request failed: %v", err)
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	closeErr := response.Body.Close()
	transport.CloseIdleConnections()
	if readErr != nil || closeErr != nil {
		fatal("read response: read=%v close=%v", readErr, closeErr)
	}
	if response.StatusCode != http.StatusOK || response.TLS == nil {
		fatal("proxy did not return an authenticated response: status=%d body=%s", response.StatusCode, responseBody)
	}
	if response.TLS.Version != tls.VersionTLS13 || response.TLS.CurveID != groupID {
		fatal("TLS state did not use the required hybrid group: version=%s group=%s", tlsVersionName(response.TLS.Version), response.TLS.CurveID)
	}

	var report successReport
	if err := json.Unmarshal(responseBody, &report.Response); err != nil {
		fatal("ASGI response did not contain independently verified evidence: %v; body=%s", err, responseBody)
	}
	report.Status = "passed"
	report.HTTPStatus = response.StatusCode
	report.TLSVersion = tlsVersionName(response.TLS.Version)
	report.NegotiatedGroup = response.TLS.CurveID.String()
	report.CurveID = uint16(response.TLS.CurveID)
	report.ServerName = response.TLS.ServerName
	if report.Response.Status != "passed" || report.Response.PeerSPIFFEID != clientSPIFFEID ||
		report.Response.ObserverKID == "" || report.Response.ObserverNegotiated != groupName ||
		!report.Response.EdgeAuthorizationSeen || report.Response.DurableNonceStore != "postgresql" ||
		!report.Response.DurableNonceReplayDenied {
		fatal("ASGI did not independently verify the signed observer evidence: %s", responseBody)
	}

	// A second, explicitly classical-only client must not negotiate a fallback.
	classicalTLS := pqTLS.Clone()
	classicalTLS.CurvePreferences = []tls.CurveID{tls.X25519}
	classicalTransport := &http.Transport{TLSClientConfig: classicalTLS, ForceAttemptHTTP2: false, DisableKeepAlives: true}
	classicalClient := &http.Client{Transport: classicalTransport, Timeout: 5 * time.Second}
	classicalRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytesReader(body))
	if err != nil {
		fatal("create classical-only negative-test request: %v", err)
	}
	classicalRequest.Header.Set("Content-Type", "application/json")
	classicalResponse, classicalErr := classicalClient.Do(classicalRequest)
	if classicalErr == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(classicalResponse.Body, 4096))
		_ = classicalResponse.Body.Close()
		classicalTransport.CloseIdleConnections()
		fatal("classical-only client unexpectedly completed an HTTP request; a downgrade/fallback occurred")
	}
	classicalTransport.CloseIdleConnections()
	report.ClassicalFallbackDenied = true
	report.ClassicalFallbackError = classicalErr.Error()

	encoded, err := json.Marshal(report)
	if err != nil {
		fatal("serialize client report: %v", err)
	}
	fmt.Println(string(encoded))
}

func configuredPQGroup() (string, tls.CurveID, error) {
	name := os.Getenv("ADAE_LIVE_PQ_TLS_GROUP")
	if name == "" {
		name = "X25519MLKEM768"
	}
	switch name {
	case "X25519MLKEM768":
		return name, tls.X25519MLKEM768, nil
	case "SecP384r1MLKEM1024":
		return name, tls.SecP384r1MLKEM1024, nil
	default:
		return "", 0, fmt.Errorf("group %q is not in the live-test allowlist", name)
	}
}

func tlsVersionName(version uint16) string {
	if version == tls.VersionTLS13 {
		return "TLSv1.3"
	}
	return fmt.Sprintf("0x%04x", version)
}

func bytesReader(value []byte) *bytes.Reader { return bytes.NewReader(value) }

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
