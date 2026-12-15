package main

import (
	"crypto/tls"
	"testing"
)

func TestConfiguredPQGroupDefaultsToInteroperableGroup(t *testing.T) {
	t.Setenv("ADAE_LIVE_PQ_TLS_GROUP", "")
	name, id, err := configuredPQGroup()
	if err != nil {
		t.Fatal(err)
	}
	if name != "X25519MLKEM768" || id != tls.X25519MLKEM768 {
		t.Fatalf("unexpected default live-test group: %q %v", name, id)
	}
}

func TestConfiguredPQGroupAllowsCNSA2MLKEM1024Candidate(t *testing.T) {
	t.Setenv("ADAE_LIVE_PQ_TLS_GROUP", "SecP384r1MLKEM1024")
	name, id, err := configuredPQGroup()
	if err != nil {
		t.Fatal(err)
	}
	if name != "SecP384r1MLKEM1024" || id != tls.SecP384r1MLKEM1024 {
		t.Fatalf("unexpected ML-KEM-1024 live-test group: %q %v", name, id)
	}
}

func TestConfiguredPQGroupRejectsUnknownGroup(t *testing.T) {
	t.Setenv("ADAE_LIVE_PQ_TLS_GROUP", "X25519")
	if name, id, err := configuredPQGroup(); err == nil {
		t.Fatalf("unsupported group was accepted: %q %v", name, id)
	}
}
