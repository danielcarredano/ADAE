package verifier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type revocationRequestVectorFile struct {
	SuiteID  string `json:"suite_id"`
	Protocol string `json:"protocol"`
	Cases    []struct {
		ID               string          `json:"id"`
		ExpectedDecision string          `json:"expected_decision"`
		Input            json.RawMessage `json:"input"`
	} `json:"cases"`
}

func loadRevocationRequestVectors(t testing.TB) revocationRequestVectorFile {
	t.Helper()
	path := filepath.Join("testdata", "revocation_request_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read revocation-request vectors: %v", err)
	}
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		t.Fatalf("invalid vector JSON: %v", err)
	}
	var vectors revocationRequestVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("decode vector JSON: %v", err)
	}
	return vectors
}

func TestPublishedRevocationRequestConformance(t *testing.T) {
	vectors := loadRevocationRequestVectors(t)
	if vectors.SuiteID != "adae.revocation-request.v1" || vectors.Protocol != "adae-conformance/revocation-request/1" {
		t.Fatal("unexpected revocation-request suite identity")
	}
	for _, vector := range vectors.Cases {
		vector := vector
		t.Run(vector.ID, func(t *testing.T) {
			_, err := VerifyRevocationRequestJSON(vector.Input)
			actual := "accept"
			if err != nil {
				actual = "reject"
			}
			if actual != vector.ExpectedDecision {
				t.Fatalf("decision=%s want=%s error=%v", actual, vector.ExpectedDecision, err)
			}
		})
	}
	if len(vectors.Cases) != 22 {
		t.Fatalf("expected 22 published revocation-request cases, got %d", len(vectors.Cases))
	}
}

func FuzzRevocationRequestJSONNeverPanics(f *testing.F) {
	vectors, err := os.ReadFile(filepath.Join("testdata", "revocation_request_v1.json"))
	if err == nil {
		var doc struct {
			Cases []struct {
				Input json.RawMessage `json:"input"`
			} `json:"cases"`
		}
		if json.Unmarshal(vectors, &doc) == nil && len(doc.Cases) > 0 {
			f.Add([]byte(doc.Cases[0].Input))
		}
	}
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		_, _ = VerifyRevocationRequestJSON(raw)
	})
}
