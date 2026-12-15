package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type peerCRLFixture struct {
	now       time.Time
	issuer    *x509.Certificate
	issuerKey *rsa.PrivateKey
	leaf      *x509.Certificate
	leafKey   *rsa.PrivateKey
}

func newPeerCRLFixture(t *testing.T) peerCRLFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ADAE peer CRL test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:   big.NewInt(42),
		Subject:        pkix.Name{CommonName: "ADAE peer SVID"},
		NotBefore:      now.Add(-time.Minute),
		NotAfter:       now.Add(time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		AuthorityKeyId: append([]byte(nil), issuer.SubjectKeyId...),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return peerCRLFixture{now: now, issuer: issuer, issuerKey: issuerKey, leaf: leaf, leafKey: leafKey}
}

func (f peerCRLFixture) makeCRL(t *testing.T, number int64, revokedSerials ...int64) *x509.RevocationList {
	t.Helper()
	entries := make([]x509.RevocationListEntry, 0, len(revokedSerials))
	for _, serial := range revokedSerials {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   big.NewInt(serial),
			RevocationTime: f.now.Add(-time.Minute),
		})
	}
	template := &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                f.now.Add(-time.Minute),
		NextUpdate:                f.now.Add(time.Hour),
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, f.issuer, f.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

func writePeerCRLBundle(t *testing.T, crls ...*x509.RevocationList) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "peer-crls.pem")
	var content []byte
	for _, crl := range crls {
		content = append(content, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl.Raw})...)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadPeerCRLsRequiresOnlyBoundedX509CRLPem(t *testing.T) {
	fixture := newPeerCRLFixture(t)
	path := writePeerCRLBundle(t, fixture.makeCRL(t, 1))
	loaded, err := loadPeerCRLs(path)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("valid CRL bundle rejected: count=%d err=%v", len(loaded), err)
	}
	if err := os.WriteFile(path, []byte("not a CRL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPeerCRLs(path); err == nil || !strings.Contains(err.Error(), "PEM") {
		t.Fatalf("invalid CRL data accepted: %v", err)
	}
}

func TestPeerCRLVerificationRejectsMissingOrRevokedClientAndPersistsHighWater(t *testing.T) {
	fixture := newPeerCRLFixture(t)
	statePath := filepath.Join(t.TempDir(), "high-water.json")
	chain := []*x509.Certificate{fixture.leaf, fixture.issuer}
	if err := verifyPeerCertificateCRLs(chain, nil, fixture.now, statePath); err == nil {
		t.Fatal("missing required CRL set was accepted")
	}
	clean := fixture.makeCRL(t, 1)
	if err := verifyPeerCertificateCRLs(chain, []*x509.RevocationList{clean}, fixture.now, statePath); err != nil {
		t.Fatalf("current clean CRL rejected: %v", err)
	}
	revoked := fixture.makeCRL(t, 2, fixture.leaf.SerialNumber.Int64())
	if err := verifyPeerCertificateCRLs(chain, []*x509.RevocationList{revoked}, fixture.now, statePath); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked peer certificate was not rejected: %v", err)
	}
	// A denied revoked handshake must still advance the CRL high-water mark.
	if err := verifyPeerCertificateCRLs(chain, []*x509.RevocationList{clean}, fixture.now, statePath); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("older clean CRL was accepted after a denied newer CRL: %v", err)
	}
	info, err := os.Stat(statePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("CRL state file is missing or not owner-only: info=%v err=%v", info, err)
	}
}

func TestPeerCRLVerificationRejectsSameNumberEquivocation(t *testing.T) {
	fixture := newPeerCRLFixture(t)
	statePath := filepath.Join(t.TempDir(), "high-water.json")
	chain := []*x509.Certificate{fixture.leaf, fixture.issuer}
	first := fixture.makeCRL(t, 3)
	second := fixture.makeCRL(t, 3, 99)
	if err := verifyPeerCertificateCRLs(chain, []*x509.RevocationList{first, second}, fixture.now, statePath); err == nil || !strings.Contains(err.Error(), "equivocation") {
		t.Fatalf("same-number CRL equivocation was accepted: %v", err)
	}
}

func TestPeerCRLVerificationRejectsExpiredCRL(t *testing.T) {
	fixture := newPeerCRLFixture(t)
	statePath := filepath.Join(t.TempDir(), "high-water.json")
	expired := fixture.makeCRL(t, 1)
	if err := verifyPeerCertificateCRLs([]*x509.Certificate{fixture.leaf, fixture.issuer}, []*x509.RevocationList{expired}, fixture.now.Add(2*time.Hour), statePath); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired CRL was accepted: %v", err)
	}
}

func TestTLSHandshakeCRLCallbackRejectsRevokedPeerAndRollback(t *testing.T) {
	fixture := newPeerCRLFixture(t)
	crlPath := writePeerCRLBundle(t, fixture.makeCRL(t, 1))
	statePath := filepath.Join(t.TempDir(), "high-water.json")

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber:   big.NewInt(43),
		Subject:        pkix.Name{CommonName: "localhost"},
		DNSNames:       []string{"localhost"},
		NotBefore:      fixture.now.Add(-time.Minute),
		NotAfter:       fixture.now.Add(time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: append([]byte(nil), fixture.issuer.SubjectKeyId...),
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, fixture.issuer, &serverKey.PublicKey, fixture.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCertificate, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	serverPair := tls.Certificate{
		Certificate: [][]byte{serverDER, fixture.issuer.Raw},
		PrivateKey:  serverKey,
		Leaf:        serverCertificate,
	}
	clientPair := tls.Certificate{
		Certificate: [][]byte{fixture.leaf.Raw, fixture.issuer.Raw},
		PrivateKey:  fixture.leafKey,
		Leaf:        fixture.leaf,
	}
	roots := x509.NewCertPool()
	roots.AddCert(fixture.issuer)

	attempt := func() error {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		serverResult := make(chan error, 1)
		go func() {
			raw, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverResult <- acceptErr
				return
			}
			conn := tls.Server(raw, &tls.Config{
				MinVersion:             tls.VersionTLS13,
				MaxVersion:             tls.VersionTLS13,
				Certificates:           []tls.Certificate{serverPair},
				ClientAuth:             tls.RequireAndVerifyClientCert,
				ClientCAs:              roots,
				SessionTicketsDisabled: true,
				VerifyConnection:       newPeerCRLVerifyConnection(filePeerCRLSnapshot(crlPath), statePath),
			})
			handshakeErr := conn.Handshake()
			_ = conn.Close()
			serverResult <- handshakeErr
		}()
		client, dialErr := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			ServerName:   "localhost",
			RootCAs:      roots,
			Certificates: []tls.Certificate{clientPair},
		})
		if dialErr == nil {
			_ = client.Close()
		}
		select {
		case serverErr := <-serverResult:
			return serverErr
		case <-time.After(3 * time.Second):
			t.Fatal("TLS server handshake did not finish")
			return nil
		}
	}

	if err := attempt(); err != nil {
		t.Fatalf("TLS handshake with a current clean CRL failed: %v", err)
	}
	revokedCRL := fixture.makeCRL(t, 2, fixture.leaf.SerialNumber.Int64())
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: revokedCRL.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := attempt(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("TLS handshake did not fail for a revoked peer certificate: %v", err)
	}
	cleanCRL := fixture.makeCRL(t, 1)
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: cleanCRL.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := attempt(); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("TLS handshake accepted an older clean CRL after a newer revoked CRL: %v", err)
	}
}
