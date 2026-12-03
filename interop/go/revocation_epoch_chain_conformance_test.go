package verifier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type revocationEpochChainVectorFile struct {
	SuiteID  string `json:"suite_id"`
	Protocol string `json:"protocol"`
	Cases    []struct {
		ID               string                        `json:"id"`
		ExpectedDecision string                        `json:"expected_decision"`
		ExpectedResult   *VerifiedRevocationEpochChain `json:"expected_result"`
		Input            json.RawMessage               `json:"input"`
	} `json:"cases"`
}

func loadRevocationEpochChainVectors(t testing.TB) revocationEpochChainVectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "revocation_epoch_chain_v1.json"))
	if err != nil {
		t.Fatalf("read epoch-chain vectors: %v", err)
	}
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		t.Fatalf("invalid vector JSON: %v", err)
	}
	var vectors revocationEpochChainVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("decode epoch-chain vectors: %v", err)
	}
	return vectors
}

func TestPublishedRevocationEpochChainConformance(t *testing.T) {
	vectors := loadRevocationEpochChainVectors(t)
	if vectors.SuiteID != "adae.revocation-epoch-chain.v1" || vectors.Protocol != "adae-conformance/revocation-epoch-chain/1" {
		t.Fatal("unexpected epoch-chain suite identity")
	}
	for _, vector := range vectors.Cases {
		vector := vector
		t.Run(vector.ID, func(t *testing.T) {
			result, err := VerifyRevocationEpochChainJSON(vector.Input)
			actual := "accept"
			if err != nil {
				actual = "reject"
			}
			if actual != vector.ExpectedDecision {
				t.Fatalf("decision=%s want=%s error=%v", actual, vector.ExpectedDecision, err)
			}
			if err == nil && vector.ExpectedResult != nil && !reflect.DeepEqual(result, *vector.ExpectedResult) {
				t.Fatalf("verified result differs from Python reference: got=%+v want=%+v", result, *vector.ExpectedResult)
			}
		})
	}
	if len(vectors.Cases) != 16 {
		t.Fatalf("expected 16 published epoch-chain cases, got %d", len(vectors.Cases))
	}
}

func FuzzRevocationEpochChainJSONNeverPanics(f *testing.F) {
	raw, err := os.ReadFile(filepath.Join("testdata", "revocation_epoch_chain_v1.json"))
	if err == nil {
		var doc struct {
			Cases []struct {
				Input json.RawMessage `json:"input"`
			} `json:"cases"`
		}
		if json.Unmarshal(raw, &doc) == nil && len(doc.Cases) > 0 {
			f.Add([]byte(doc.Cases[2].Input))
		}
	}
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 64<<20 {
			t.Skip()
		}
		_, _ = VerifyRevocationEpochChainJSON(input)
	})
}

func TestRevocationEpochChainJSONRejectsDuplicateAndUnknownFields(t *testing.T) {
	valid := `{"tenant_id":"tenant-1","epochs":[],"events":[]}`
	duplicate := `{"tenant_id":"tenant-1","tenant_id":"tenant-2","epochs":[],"events":[]}`
	if _, err := VerifyRevocationEpochChainJSON([]byte(duplicate)); err == nil {
		t.Fatal("accepted duplicate tenant_id")
	}
	unknown := `{"tenant_id":"tenant-1","epochs":[{"tenant_id":"tenant-1","epoch":1,"event_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","previous_epoch_digest":null,"extra":true}],"events":[{"tenant_id":"tenant-1","epoch":1,"event_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}`
	if _, err := VerifyRevocationEpochChainJSON([]byte(unknown)); err == nil {
		t.Fatal("accepted unknown epoch-row field")
	}
	nullArrays := `{"tenant_id":"tenant-1","epochs":null,"events":[]}`
	if _, err := VerifyRevocationEpochChainJSON([]byte(nullArrays)); err == nil {
		t.Fatal("accepted null epoch array")
	}
	if _, err := VerifyRevocationEpochChainJSON([]byte(valid)); err != nil {
		t.Fatalf("rejected empty history: %v", err)
	}
}
