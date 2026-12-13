package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"filippo.io/mldsa"
)

const cloudflareTestKID = "adae-observer-cloudflare-test"
const cloudflareTestToken = "tttttttttttttttttttttttttttttttttttttttttttttttt"
const cloudflareTestAccessClientID = "adae-cloudflare-access-client-id"
const cloudflareTestAccessClientSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestCloudflareWorkerObserverSignerUsesRawMessageAndVerifiesSignature(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+cloudflareTestToken {
			t.Errorf("request auth header mismatch: %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("CF-Access-Client-Id") != cloudflareTestAccessClientID {
			t.Error("Cloudflare Access client ID header missing or incorrect")
		}
		if r.Header.Get("CF-Access-Client-Secret") != cloudflareTestAccessClientSecret {
			t.Error("Cloudflare Access client secret header missing or incorrect")
		}
		switch r.URL.Path {
		case "/v1/public-key":
			_ = json.NewEncoder(w).Encode(cloudflarePublicKeyResponse{
				KeyID: cloudflareTestKID, Algorithm: "ML-DSA-65",
				PublicKey: base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
			})
		case "/v1/sign":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/octet-stream" {
				t.Errorf("unexpected signing request: %s %q", r.Method, r.Header.Get("Content-Type"))
			}
			if r.Header.Get("X-ADAE-Observer-KID") != cloudflareTestKID || r.Header.Get("X-ADAE-Algorithm") != "ML-DSA-65" {
				t.Errorf("signing identity headers missing")
			}
			message, readErr := io.ReadAll(io.LimitReader(r.Body, cloudflareObserverMaxRawMessageSize+1))
			if readErr != nil {
				t.Errorf("read signing message: %v", readErr)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			signature, signErr := privateKey.Sign(rand.Reader, message, &mldsa.Options{})
			if signErr != nil {
				t.Errorf("test ML-DSA signing: %v", signErr)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(cloudflareSignatureResponse{
				KeyID: cloudflareTestKID, Algorithm: "ML-DSA-65",
				Signature: base64.RawURLEncoding.EncodeToString(signature),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	signer, err := newCloudflareWorkerObserverSigner(
		context.Background(), server.Client(), server.URL, cloudflareTestToken,
		cloudflareTestAccessClientID, cloudflareTestAccessClientSecret,
		cloudflareTestKID, "ML-DSA-65", privateKey.PublicKey(),
	)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("compact-jws-protected.payload")
	signature, err := signer.Sign(rand.Reader, message, &mldsa.Options{})
	if err != nil {
		t.Fatalf("Cloudflare Worker signer rejected a valid signature: %v", err)
	}
	if err := mldsa.Verify(privateKey.PublicKey(), message, signature, &mldsa.Options{}); err != nil {
		t.Fatalf("returned signature did not verify: %v", err)
	}
}

func TestCloudflareWorkerObserverSignerRejectsMismatchedPublicKeyAtBootstrap(t *testing.T) {
	expected, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(cloudflarePublicKeyResponse{
			KeyID: cloudflareTestKID, Algorithm: "ML-DSA-65",
			PublicKey: base64.RawURLEncoding.EncodeToString(other.PublicKey().Bytes()),
		})
	}))
	defer server.Close()
	_, err = newCloudflareWorkerObserverSigner(
		context.Background(), server.Client(), server.URL, cloudflareTestToken,
		cloudflareTestAccessClientID, cloudflareTestAccessClientSecret,
		cloudflareTestKID, "ML-DSA-65", expected.PublicKey(),
	)
	if err == nil || !strings.Contains(err.Error(), "differs from the independently pinned") {
		t.Fatalf("mismatched Worker public key was accepted: %v", err)
	}
}

func TestCloudflareWorkerObserverSignerRejectsKeyIDOrAlgorithmSubstitution(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range []cloudflarePublicKeyResponse{
		{KeyID: "different-kid", Algorithm: "ML-DSA-65", PublicKey: base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())},
		{KeyID: cloudflareTestKID, Algorithm: "ML-DSA-44", PublicKey: base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())},
	} {
		response := result
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(response)
		}))
		_, err := newCloudflareWorkerObserverSigner(
			context.Background(), server.Client(), server.URL, cloudflareTestToken,
			cloudflareTestAccessClientID, cloudflareTestAccessClientSecret,
			cloudflareTestKID, "ML-DSA-65", privateKey.PublicKey(),
		)
		server.Close()
		if err == nil {
			t.Fatalf("substituted Worker metadata was accepted: %+v", response)
		}
	}
}

func TestCloudflareWorkerObserverSignerRejectsBadSignatureAndMetadata(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range []cloudflareSignatureResponse{
		{KeyID: "wrong-kid", Algorithm: "ML-DSA-65", Signature: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, mldsa.MLDSA65SignatureSize))},
		{KeyID: cloudflareTestKID, Algorithm: "ML-DSA-44", Signature: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, mldsa.MLDSA65SignatureSize))},
		{KeyID: cloudflareTestKID, Algorithm: "ML-DSA-65", Signature: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, mldsa.MLDSA65SignatureSize))},
	} {
		response := result
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(response)
		}))
		baseURL, err := url.Parse(server.URL)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		signer := &cloudflareWorkerObserverSigner{
			ctx: context.Background(), client: server.Client(), baseURL: baseURL,
			token: cloudflareTestToken, keyID: cloudflareTestKID,
			algorithm: "ML-DSA-65", publicKey: privateKey.PublicKey(),
		}
		_, signErr := signer.Sign(rand.Reader, []byte("test message"), &mldsa.Options{})
		server.Close()
		if signErr == nil {
			t.Fatalf("invalid Worker signature response was accepted: %+v", response)
		}
	}
}

func TestCloudflareWorkerObserverSignerRejectsInvalidOptionsAndOversizeMessagesBeforeIO(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	signRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/public-key" {
			_ = json.NewEncoder(w).Encode(cloudflarePublicKeyResponse{
				KeyID: cloudflareTestKID, Algorithm: "ML-DSA-65",
				PublicKey: base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
			})
			return
		}
		signRequests++
	}))
	defer server.Close()
	signer, err := newCloudflareWorkerObserverSigner(
		context.Background(), server.Client(), server.URL, cloudflareTestToken,
		cloudflareTestAccessClientID, cloudflareTestAccessClientSecret,
		cloudflareTestKID, "ML-DSA-65", privateKey.PublicKey(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Sign(rand.Reader, []byte("test"), crypto.SHA256); err == nil {
		t.Fatal("non-ML-DSA signer options were accepted")
	}
	if _, err := signer.Sign(rand.Reader, bytes.Repeat([]byte{0x41}, cloudflareObserverMaxRawMessageSize+1), &mldsa.Options{}); err == nil {
		t.Fatal("oversized signing message was accepted")
	}
	if signRequests != 0 {
		t.Fatalf("invalid signing inputs made %d remote requests", signRequests)
	}
}

func TestValidateCloudflareWorkerURLRequiresSecureOrigin(t *testing.T) {
	for _, endpoint := range []string{
		"http://example.workers.dev",
		"https://user:pass@example.workers.dev",
		"https://example.workers.dev/path",
		"https://example.workers.dev/?debug=1",
		"https://example.workers.dev/#fragment",
	} {
		if err := validateCloudflareWorkerURL(endpoint); err == nil {
			t.Fatalf("invalid production Worker URL was accepted: %q", endpoint)
		}
	}
	if err := validateCloudflareWorkerURL("https://adae-observer-signer.example.workers.dev"); err != nil {
		t.Fatalf("valid HTTPS Worker origin rejected: %v", err)
	}
}

func TestCloudflareWorkerObserverSignerRejectsInvalidAccessCredentialsBeforeIO(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
	}))
	defer server.Close()

	for _, credentials := range []struct {
		name         string
		clientID     string
		clientSecret string
	}{
		{name: "missing client ID", clientSecret: cloudflareTestAccessClientSecret},
		{name: "missing client secret", clientID: cloudflareTestAccessClientID},
		{name: "short client secret", clientID: cloudflareTestAccessClientID, clientSecret: "too-short"},
		{name: "header injection in client ID", clientID: "bad\r\nheader", clientSecret: cloudflareTestAccessClientSecret},
		{name: "whitespace in client secret", clientID: cloudflareTestAccessClientID, clientSecret: "bad secret value"},
	} {
		t.Run(credentials.name, func(t *testing.T) {
			_, err := newCloudflareWorkerObserverSigner(
				context.Background(), server.Client(), server.URL, cloudflareTestToken,
				credentials.clientID, credentials.clientSecret,
				cloudflareTestKID, "ML-DSA-65", privateKey.PublicKey(),
			)
			if err == nil {
				t.Fatal("invalid Cloudflare Access credentials were accepted")
			}
		})
	}
	if requests != 0 {
		t.Fatalf("invalid Access credentials triggered %d network requests", requests)
	}
}
