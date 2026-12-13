package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"filippo.io/mldsa"
)

type workerdMLDSAInteropVector struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
	Message   string `json:"message"`
}

func TestCloudflareWorkerMLDSAInteropFromWorkerd(t *testing.T) {
	path := os.Getenv("ADAE_WORKER_INTEROP_VECTOR_PATH")
	if path == "" {
		t.Skip("set ADAE_WORKER_INTEROP_VECTOR_PATH to a public vector emitted by the workerd signer test")
	}

	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read workerd interop vector: %v", err)
	}
	var vector workerdMLDSAInteropVector
	if err := json.Unmarshal(encoded, &vector); err != nil {
		t.Fatalf("decode workerd interop vector: %v", err)
	}
	if vector.Algorithm != "ML-DSA-65" {
		t.Fatalf("unexpected workerd ML-DSA algorithm %q", vector.Algorithm)
	}
	publicKeyBytes, err := base64.RawURLEncoding.DecodeString(vector.PublicKey)
	if err != nil {
		t.Fatalf("decode workerd public key: %v", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(vector.Signature)
	if err != nil {
		t.Fatalf("decode workerd signature: %v", err)
	}
	message, err := base64.RawURLEncoding.DecodeString(vector.Message)
	if err != nil {
		t.Fatalf("decode workerd message: %v", err)
	}

	publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKeyBytes)
	if err != nil {
		t.Fatalf("parse workerd ML-DSA-65 public key: %v", err)
	}
	if err := mldsa.Verify(publicKey, message, signature, &mldsa.Options{Context: ""}); err != nil {
		t.Fatalf("Go verifier rejected the workerd ML-DSA-65 signature: %v", err)
	}
	tampered := append([]byte(nil), message...)
	tampered[len(tampered)-1] ^= 0x01
	if err := mldsa.Verify(publicKey, tampered, signature, &mldsa.Options{Context: ""}); err == nil {
		t.Fatal("Go verifier accepted a workerd ML-DSA-65 signature over a tampered message")
	}
}
