package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func validConfig() proxyConfig {
	return proxyConfig{
		ListenAddress:               "127.0.0.1:8443",
		UpstreamUnixSocket:          "/run/adae/asgi.sock",
		SPIFFEWorkloadAPISocket:     "/run/spire/sockets/agent.sock",
		ServerSPIFFEID:              "spiffe://example.org/ns/prod/sa/adae-pq-proxy",
		ServerName:                  "adae-proxy.example.org",
		TrustDomain:                 "example.org",
		PolicyJWSFile:               "/etc/adae/policy.jws",
		PolicyPublicKeyFile:         "/etc/adae/policy.pub",
		PolicyKeyID:                 "policy-root",
		PolicyKeyAlgorithm:          "ML-DSA-65",
		PolicyKeyIssuer:             "security-root",
		PolicyKeyNotBefore:          "2026-01-01T00:00:00Z",
		PolicyKeyNotAfter:           "2027-01-01T00:00:00Z",
		PolicyKeyRevoked:            boolPointer(false),
		TenantID:                    "tenant-123",
		PeerSPIFFEID:                "spiffe://example.org/ns/prod/sa/agent",
		MinimumPolicyEpoch:          1,
		BridgeSecretFile:            "/etc/adae/bridge.secret",
		ObserverKeyID:               "adae-observer-2026",
		ObserverKeyAlgorithm:        "ML-DSA-65",
		ObserverSignerType:          fileSeedObserverSignerType,
		ObserverPrivateKeyFile:      "/etc/adae/observer.seed",
		EdgeAuthorizationSecretFile: "/etc/adae/edge.secret",
	}
}

func boolPointer(value bool) *bool { return &value }

func TestProxyTLSConfigRequiresFreshVerifiedClientCertificateHandshakes(t *testing.T) {
	config := newPQTLSConfig([]tls.CurveID{tls.X25519MLKEM768})
	if !config.SessionTicketsDisabled {
		t.Fatal("TLS session tickets must be disabled so each connection rechecks the client certificate and revocation state")
	}
	if config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("proxy must require TLS 1.3 only: min=%d max=%d", config.MinVersion, config.MaxVersion)
	}
	if config.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("proxy must require a verified client certificate: %v", config.ClientAuth)
	}
	if len(config.NextProtos) != 1 || config.NextProtos[0] != "http/1.1" {
		t.Fatalf("proxy ALPN must be constrained to HTTP/1.1: %v", config.NextProtos)
	}
}

func TestProxyConfigRequiresAllTrustedInputsAndAbsolutePaths(t *testing.T) {
	config := validConfig()
	if err := validateConfig(config); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	config.EdgeAuthorizationSecretFile = ""
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing edge secret path was accepted: %v", err)
	}
	config = validConfig()
	config.PolicyJWSFile = ""
	config.PolicyJWSFD = 3
	config.PolicyPublicKeyFile = ""
	config.PolicyPublicKeyFD = 4
	if err := validateConfig(config); err != nil {
		t.Fatalf("valid inherited policy input descriptors rejected: %v", err)
	}
	config.PolicyJWSFD = 0
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "crypto policy JWS is required") {
		t.Fatalf("missing policy JWS file/descriptor source was accepted: %v", err)
	}

	config = validConfig()
	config.PolicyKeyRevoked = nil
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "explicitly set") {
		t.Fatalf("missing signing-key revocation state was accepted: %v", err)
	}
	config = validConfig()
	config.MinimumPolicyEpoch = 0
	if err := validateConfig(config); err == nil {
		t.Fatal("policy epoch zero was accepted")
	}
	config = validConfig()
	config.UpstreamUnixSocket = "asgi.sock"
	if err := validateConfig(config); err == nil {
		t.Fatal("relative UDS path was accepted")
	}
}

func TestProxyConfigRequiresBothPeerCRLBundleAndDurableState(t *testing.T) {
	config := validConfig()
	config.RequirePeerCRL = true
	config.PeerCRLSource = "file"
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("CRL enforcement without bundle/state paths was accepted: %v", err)
	}
	config.PeerCRLFile = "/var/lib/adae/peer-crls.pem"
	config.PeerCRLStateFile = "/var/lib/adae/peer-crl-state/high-water.json"
	if err := validateConfig(config); err != nil {
		t.Fatalf("complete required CRL configuration rejected: %v", err)
	}
	config.PeerCRLStateFile = "relative/high-water.json"
	if err := validateConfig(config); err == nil {
		t.Fatal("relative CRL state path was accepted")
	}
	config.PeerCRLStateFile = "/var/lib/adae/peer-crl-state/high-water.json"
	config.PeerCRLSource = "workload_api"
	config.PeerCRLFile = ""
	config.SPIFFEWorkloadAPISocket = "/run/spire/sockets/agent.sock"
	if err := validateConfig(config); err != nil {
		t.Fatalf("native Workload API CRL source was rejected: %v", err)
	}
	config.PeerCRLFile = "/tmp/ignored.pem"
	if err := validateConfig(config); err == nil {
		t.Fatal("conflicting CRL file and Workload API source was accepted")
	}
}

func TestValidateSecretInputRequiresExactlyOneSource(t *testing.T) {
	if err := validateSecretInput("bridge secret", "", 0); err == nil {
		t.Fatal("missing secret source was accepted")
	}
	if err := validateSecretInput("bridge secret", "relative.secret", 0); err == nil {
		t.Fatal("relative secret path was accepted")
	}
	if err := validateSecretInput("bridge secret", "/etc/adae/bridge.secret", 3); err == nil {
		t.Fatal("simultaneous file and descriptor sources were accepted")
	}
	if err := validateSecretInput("bridge secret", "", 2); err == nil {
		t.Fatal("standard error descriptor was accepted as a secret source")
	}
	if err := validateSecretInput("bridge secret", "/etc/adae/bridge.secret", 0); err != nil {
		t.Fatalf("protected file source rejected: %v", err)
	}
	if err := validateSecretInput("bridge secret", "", 3); err != nil {
		t.Fatalf("inherited descriptor source rejected: %v", err)
	}
}

func TestReadSecretInputAcceptsServiceOwnedMode0400AnonymousPipe(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := syscall.Fchown(int(reader.Fd()), os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Fchmod(int(reader.Fd()), 0o400); err != nil {
		t.Fatal(err)
	}
	descriptor, err := syscall.Dup(int(reader.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("ephemeral-observer-secret")
	if _, err := writer.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	closeDescriptor := true
	defer func() {
		if closeDescriptor {
			_ = syscall.Close(descriptor)
		}
	}()
	got, err := readSecretInput("", descriptor, 64)
	closeDescriptor = false // readSecretInput owns and closes the inherited descriptor.
	if err != nil {
		t.Fatalf("valid inherited secret pipe was rejected: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("inherited secret mismatch: got %q want %q", got, want)
	}
}

func TestReadSecretInputRejectsWorldReadableAnonymousPipe(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := syscall.Fchown(int(reader.Fd()), os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Fchmod(int(reader.Fd()), 0o444); err != nil {
		t.Fatal(err)
	}
	descriptor, err := syscall.Dup(int(reader.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("not-accepted")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretInput("", descriptor, 64); err == nil || !strings.Contains(err.Error(), "0400") {
		t.Fatalf("world-readable inherited secret pipe was accepted: %v", err)
	}
}

func TestProxyConfigReadsOwnerOnlyAnonymousPipe(t *testing.T) {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	readFD, writeFD := fds[0], fds[1]
	if err := syscall.Fchown(readFD, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Fchmod(readFD, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Write(writeFD, []byte(`{"listen_address":"127.0.0.1:8443"}`)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Close(writeFD); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfigFD(readFD)
	if err != nil {
		t.Fatalf("load protected inherited config: %v", err)
	}
	if config.ListenAddress != "127.0.0.1:8443" {
		t.Fatalf("unexpected inherited config: %#v", config)
	}
}

func TestProxyConfigFDRejectsMalformedAndTrailingJSON(t *testing.T) {
	for _, input := range []string{`{"unknown":true}`, `{} {}`} {
		var fds [2]int
		if err := syscall.Pipe(fds[:]); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Fchown(fds[0], os.Getuid(), os.Getgid()); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Fchmod(fds[0], 0o400); err != nil {
			t.Fatal(err)
		}
		if _, err := syscall.Write(fds[1], []byte(input)); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Close(fds[1]); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfigFD(fds[0]); err == nil {
			_ = syscall.Close(fds[0])
			t.Fatalf("invalid inherited config was accepted: %s", input)
		}
	}
}

func TestProxyConfigRejectsUnknownPropertiesAndTrailingValues(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "proxy.json")
	if err := os.WriteFile(path, []byte(`{"listen_address":"127.0.0.1:8443","unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown configuration property was accepted")
	}
	if err := os.WriteFile(path, []byte(`{} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing JSON object was accepted: %v", err)
	}
}

func TestProxyConfigRejectsInsecureFilesAndSymlinks(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "proxy.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("group/world-writable config file was accepted: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "proxy-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := loadConfig(link); err == nil {
		t.Fatal("symlink config file was accepted")
	}
}

func TestSecretFilesRequireDocumentedOwnerOnlyModes(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "bridge.secret")
	content := []byte(strings.Repeat("s", 48))
	if err := os.WriteFile(path, content, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecureFile(path, 4096, true); err == nil || !strings.Contains(err.Error(), "0400 or 0600") {
		t.Fatalf("owner-executable secret file was accepted: %v", err)
	}
	for _, mode := range []os.FileMode{0o400, 0o600} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		got, err := readSecureFile(path, 4096, true)
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("documented secret mode %04o rejected: %v", mode, err)
		}
	}
}

func TestProxyOnlyEnablesNamedGroupsImplementedByGoTLS(t *testing.T) {
	curves, err := supportedPQGroups([]string{"X25519MLKEM768", "SecP384r1MLKEM1024"})
	if err != nil || len(curves) != 2 || curves[0] != tls.X25519MLKEM768 || curves[1] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("supported Go hybrid groups were not selected exactly: %v %v", curves, err)
	}
	for _, group := range []string{"X25519", "SecP256r1MLKEM768", ""} {
		if _, err := supportedPQGroups([]string{group}); err == nil {
			t.Fatalf("unsupported or classical group %q was accepted", group)
		}
	}
}

func TestProxyNegotiatesSecP384r1MLKEM1024AndRejectsClassicalOnlyPeer(t *testing.T) {
	curves, err := supportedPQGroups([]string{"SecP384r1MLKEM1024"})
	if err != nil {
		t.Fatal(err)
	}
	state, err := proxyTLSHandshake(t, curves, curves)
	if err != nil {
		t.Fatalf("expected hybrid ML-KEM-1024 handshake to succeed: %v", err)
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("expected negotiated TLS 1.3 SecP384r1MLKEM1024, got version=%x group=%s", state.Version, state.CurveID)
	}

	classical, err := proxyTLSHandshake(t, curves, []tls.CurveID{tls.X25519})
	if err == nil {
		t.Fatalf("classical-only peer unexpectedly negotiated group %s", classical.CurveID)
	}
}

func proxyTLSHandshake(t *testing.T, clientCurves, serverCurves []tls.CurveID) (tls.ConnectionState, error) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "ADAE PQ TLS test"},
		NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	serverRaw, clientRaw := net.Pipe()
	server := tls.Server(serverRaw, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: append([]tls.CurveID(nil), serverCurves...),
	})
	client := tls.Client(clientRaw, &tls.Config{
		InsecureSkipVerify: true, // Isolated synthetic-certificate handshake test only.
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: append([]tls.CurveID(nil), clientCurves...),
	})
	deadline := time.Now().Add(5 * time.Second)
	_ = server.SetDeadline(deadline)
	_ = client.SetDeadline(deadline)
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Handshake() }()
	clientErr := client.Handshake()
	if clientErr != nil {
		// Break the peer's blocked write/read immediately on a deliberately
		// non-overlapping group set; this keeps the negative test deterministic.
		_ = clientRaw.Close()
		_ = serverRaw.Close()
	}
	peerErr := <-serverErr
	state := client.ConnectionState()
	_ = client.Close()
	_ = server.Close()
	if clientErr != nil {
		return state, clientErr
	}
	if peerErr != nil {
		return state, peerErr
	}
	return state, nil
}

func TestTrustedPolicyKeyValidityTimesMustBeExplicitUTC(t *testing.T) {
	if _, err := parseTrustedKeyTime("2026-01-01T00:00:00+00:00"); err == nil {
		t.Fatal("non-Z UTC timestamp was accepted")
	}
	if _, err := parseTrustedKeyTime("not-a-time"); err == nil {
		t.Fatal("malformed timestamp was accepted")
	}
	if parsed, err := parseTrustedKeyTime("2026-01-01T00:00:00Z"); err != nil || parsed.Location() != time.UTC {
		t.Fatalf("valid UTC timestamp was rejected: %v %v", parsed, err)
	}
}

func TestValidateUpstreamSocketRequiresPrivateSameUserUnixSocket(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "asgi.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateUpstreamSocket(path); err != nil {
		t.Fatalf("valid private same-user UDS rejected: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := validateUpstreamSocket(path); err == nil {
		t.Fatal("group/world-accessible UDS was accepted")
	}
}

func TestValidateUpstreamSocketRejectsSymlinkedParent(t *testing.T) {
	directory := t.TempDir()
	realDirectory := filepath.Join(directory, "real")
	if err := os.Mkdir(realDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	linkedDirectory := filepath.Join(directory, "linked")
	if err := os.Symlink(realDirectory, linkedDirectory); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := validateUpstreamSocket(filepath.Join(linkedDirectory, "asgi.sock")); err == nil {
		t.Fatal("symlinked UDS parent directory was accepted")
	}
}

func TestProtectedFilesRejectWritableParentDirectories(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o777} {
		t.Run(fmt.Sprintf("mode-%04o", mode), func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "writable-parent")
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, "policy.jws")
			if err := os.WriteFile(path, []byte("signed-policy"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(directory, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := readSecureFile(path, 4096, false); err == nil || !strings.Contains(err.Error(), "parent directory") {
				t.Fatalf("file in writable parent directory was accepted: %v", err)
			}
		})
	}
}

func TestProtectedFilesRejectSymlinkedParentDirectories(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "protected")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(target, "policy.jws")
	if err := os.WriteFile(path, []byte("signed-policy"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "redirect")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := readSecureFile(filepath.Join(link, "policy.jws"), 4096, false); err == nil || !strings.Contains(err.Error(), "parent directory") {
		t.Fatalf("file reached through a parent-directory symlink was accepted: %v", err)
	}
}

func TestSecretFilesMustBeOwnedByTheProxyServiceUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing file ownership requires root")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "observer.seed")
	if err := os.WriteFile(path, bytes.Repeat([]byte{0x41}, 32), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Skipf("cannot create a foreign-owned test file: %v", err)
	}
	if _, err := readSecureFile(path, 4096, true); err == nil || !strings.Contains(err.Error(), "owned by the proxy service user") {
		t.Fatalf("foreign-owned secret file was accepted: %v", err)
	}
}

func TestProxyConfigRequiresExplicitObserverSignerAndPinsCloudflareWorkerKey(t *testing.T) {
	config := validConfig()
	config.ObserverSignerType = ""
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "observer_signer_type") {
		t.Fatalf("missing observer signer mode was accepted: %v", err)
	}

	config = validConfig()
	config.ObserverSignerType = cloudflareWorkerObserverSignerType
	config.ObserverPrivateKeyFile = ""
	config.ObserverCloudflareWorkerURL = "https://adae-observer-signer.example.workers.dev"
	config.ObserverCloudflareTokenFile = "/etc/adae/cloudflare-observer.token"
	config.ObserverCloudflareAccessClientIDFile = "/etc/adae/cloudflare-access-client-id"
	config.ObserverCloudflareAccessClientSecretFile = "/etc/adae/cloudflare-access-client-secret"
	config.ObserverPublicKeyFile = "/etc/adae/observer.pub"
	if err := validateConfig(config); err != nil {
		t.Fatalf("valid Cloudflare Worker signer configuration rejected: %v", err)
	}

	config.ObserverPrivateKeyFile = "/etc/adae/observer.seed"
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "must not configure") {
		t.Fatalf("Cloudflare Worker mode with a local private seed was accepted: %v", err)
	}

	config.ObserverPrivateKeyFile = ""
	config.ObserverCloudflareWorkerURL = "http://adae-observer-signer.example.workers.dev"
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("non-HTTPS Cloudflare Worker endpoint was accepted: %v", err)
	}

	config = validConfig()
	config.ObserverCloudflareWorkerURL = "https://adae-observer-signer.example.workers.dev"
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "Cloudflare signer settings must be empty") {
		t.Fatalf("file-seed mode with Cloudflare settings was accepted: %v", err)
	}

	config = validConfig()
	config.ObserverSignerType = cloudflareWorkerObserverSignerType
	config.ObserverPrivateKeyFile = ""
	config.ObserverCloudflareWorkerURL = "https://adae-observer-signer.example.workers.dev"
	config.ObserverCloudflareTokenFile = "/etc/adae/cloudflare-observer.token"
	config.ObserverCloudflareAccessClientIDFile = "/etc/adae/cloudflare-access-client-id"
	config.ObserverCloudflareAccessClientSecretFile = "/etc/adae/cloudflare-access-client-secret"
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "pinned observer public key is required") {
		t.Fatalf("Cloudflare Worker mode without a pinned public key was accepted: %v", err)
	}
}

func TestProxyConfigRequiresBothCloudflareAccessCredentials(t *testing.T) {
	config := validConfig()
	config.ObserverSignerType = cloudflareWorkerObserverSignerType
	config.ObserverPrivateKeyFile = ""
	config.ObserverCloudflareWorkerURL = "https://adae-observer-signer.example.workers.dev"
	config.ObserverCloudflareTokenFile = "/etc/adae/cloudflare-observer.token"
	config.ObserverCloudflareAccessClientIDFile = "/etc/adae/cloudflare-access-client-id"
	config.ObserverCloudflareAccessClientSecretFile = "/etc/adae/cloudflare-access-client-secret"
	config.ObserverPublicKeyFile = "/etc/adae/observer.pub"

	config.ObserverCloudflareAccessClientIDFile = ""
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "Cloudflare Access client ID is required") {
		t.Fatalf("Cloudflare Worker mode without an Access client ID was accepted: %v", err)
	}
	config.ObserverCloudflareAccessClientIDFile = "/etc/adae/cloudflare-access-client-id"
	config.ObserverCloudflareAccessClientSecretFile = ""
	if err := validateConfig(config); err == nil || !strings.Contains(err.Error(), "Cloudflare Access client secret is required") {
		t.Fatalf("Cloudflare Worker mode without an Access client secret was accepted: %v", err)
	}
}