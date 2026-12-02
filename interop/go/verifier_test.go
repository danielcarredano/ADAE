package verifier

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vector struct {
	ID     string          `json:"id"`
	Suite  string          `json:"suite"`
	Input  json.RawMessage `json:"input"`
	Now    int64           `json:"now"`
	Expect struct {
		Valid bool `json:"valid"`
	} `json:"expect"`
}

func loadVectors(t testing.TB, name string) []vector {
	t.Helper()
	path := filepath.Join("..", "..", "conformance", "vectors", name+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vector file: %v", err)
	}
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		t.Fatalf("vector file has duplicate/invalid JSON: %v", err)
	}
	var vectors []vector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return vectors
}

func TestPublishedDelegationAndAttenuationVectors(t *testing.T) {
	count := 0
	for _, suite := range []string{"delegation", "attenuation"} {
		for _, probe := range loadVectors(t, suite) {
			probe := probe
			t.Run(probe.ID, func(t *testing.T) {
				if probe.Suite != suite {
					t.Fatalf("suite mismatch: file=%s vector=%s", suite, probe.Suite)
				}
				ids, err := verifyInput(probe.Input, probe.Now, defaultMaxDepth)
				actualValid := err == nil
				if actualValid != probe.Expect.Valid {
					t.Fatalf("valid=%t want %t; ids=%v; error=%v", actualValid, probe.Expect.Valid, ids, err)
				}
				if actualValid && len(ids) == 0 {
					t.Fatal("valid vector returned no verified delegation IDs")
				}
			})
			count++
		}
	}
	if count != 25 {
		t.Fatalf("expected 25 published delegation/attenuation vectors, found %d", count)
	}
}

func TestDuplicateObjectMembersRejectedAtAnyDepth(t *testing.T) {
	for _, raw := range []string{
		`{"x":1,"x":2}`,
		`{"outer":{"x":1,"x":2}}`,
		`[{"x":1},{"x":2,"x":3,"x":4}]`,
		`{"\u0061":1,"a":2}`,
	} {
		if err := validateJSONNoDuplicateMembers([]byte(raw)); err == nil {
			t.Errorf("accepted duplicate member JSON: %s", raw)
		}
	}
}

func TestTrailingJSONRejected(t *testing.T) {
	if err := validateJSONNoDuplicateMembers([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("accepted a second trailing JSON value")
	}
}

func TestExcessiveJSONNestingRejected(t *testing.T) {
	raw := []byte(strings.Repeat("[", maxJSONNesting+1) + "0" + strings.Repeat("]", maxJSONNesting+1))
	if err := validateJSONNoDuplicateMembers(raw); err == nil {
		t.Fatal("accepted JSON deeper than the implementation limit")
	}
}

func TestOversizedRequestRejectedBeforeParsing(t *testing.T) {
	raw := make([]byte, maxRequestBytes+1)
	if _, err := VerifyRequest(raw); err == nil || !strings.Contains(err.Error(), "request_too_large") {
		t.Fatalf("expected request size limit, got %v", err)
	}
}

func TestJCSCanonicalizationGoldenProbes(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"b":2,"a":1}`, `{"a":1,"b":2}`},
		{`{"a":"café"}`, `{"a":"café"}`},
		{`{"a":"\u2028"}`, "{\"a\":\"\u2028\"}"},
		{`{"n":1.0}`, `{"n":1}`},
	}
	for _, tc := range cases {
		got, err := Canonicalize([]byte(tc.in))
		if err != nil {
			t.Fatalf("canonicalize %s: %v", tc.in, err)
		}
		if !bytes.Equal(got, []byte(tc.want)) {
			t.Errorf("canonicalize %s = %s; want %s", tc.in, got, tc.want)
		}
	}
	for _, invalid := range []string{`{"a":"\ud800"}`, `{"a":"\udc00"}`} {
		if _, err := Canonicalize([]byte(invalid)); err == nil {
			t.Errorf("accepted unpaired UTF-16 surrogate: %s", invalid)
		}
	}
}

func TestPaddedBase64URLSignatureRejected(t *testing.T) {
	probe := loadVectors(t, "delegation")[0]
	var input map[string]json.RawMessage
	if err := json.Unmarshal(probe.Input, &input); err != nil {
		t.Fatal(err)
	}
	var chain []map[string]json.RawMessage
	if err := json.Unmarshal(input["chain"], &chain); err != nil {
		t.Fatal(err)
	}
	var sig string
	if err := json.Unmarshal(chain[0]["signature"], &sig); err != nil {
		t.Fatal(err)
	}
	chain[0]["signature"], _ = json.Marshal(sig + "=")
	input["chain"], _ = json.Marshal(chain)
	mutated, _ := json.Marshal(input)
	if _, err := verifyInput(mutated, probe.Now, defaultMaxDepth); err == nil || !strings.Contains(err.Error(), "signature_invalid") {
		t.Fatalf("expected canonical base64url rejection, got %v", err)
	}
}

func TestDuplicatePayloadFieldRejectedBeforeSignatureCheck(t *testing.T) {
	probe := loadVectors(t, "delegation")[0]
	var input map[string]json.RawMessage
	if err := json.Unmarshal(probe.Input, &input); err != nil {
		t.Fatal(err)
	}
	var chain []json.RawMessage
	if err := json.Unmarshal(input["chain"], &chain); err != nil {
		t.Fatal(err)
	}
	first := string(chain[0])
	first = strings.Replace(first, `"id": "node-0",`, `"id": "node-0", "id": "node-0",`, 1)
	chain[0] = json.RawMessage(first)
	input["chain"], _ = json.Marshal(chain)
	mutated, _ := json.Marshal(input)
	if err := validateJSONNoDuplicateMembers(mutated); err == nil {
		t.Fatal("accepted duplicate payload member")
	}
}

func TestTamperedSignatureRejected(t *testing.T) {
	probe := loadVectors(t, "delegation")[0]
	var input map[string]json.RawMessage
	if err := json.Unmarshal(probe.Input, &input); err != nil {
		t.Fatal(err)
	}
	var chain []map[string]json.RawMessage
	if err := json.Unmarshal(input["chain"], &chain); err != nil {
		t.Fatal(err)
	}
	var sig string
	if err := json.Unmarshal(chain[0]["signature"], &sig); err != nil {
		t.Fatal(err)
	}
	first := byte('A')
	if sig[0] == first {
		first = 'B'
	}
	chain[0]["signature"], _ = json.Marshal(string(first) + sig[1:])
	input["chain"], _ = json.Marshal(chain)
	mutated, _ := json.Marshal(input)
	if _, err := verifyInput(mutated, probe.Now, defaultMaxDepth); err == nil {
		t.Fatal("accepted tampered Ed25519 signature")
	}
}

func TestDecimalIntegerFieldRejected(t *testing.T) {
	probe := loadVectors(t, "delegation")[0]
	input := string(probe.Input)
	input = strings.Replace(input, `"max_calls": 10,`, `"max_calls": 10.0,`, 1)
	if _, err := verifyInput([]byte(input), probe.Now, defaultMaxDepth); err == nil {
		t.Fatal("accepted decimal syntax for an integer profile field")
	}
}

func TestNullIntegerFieldRejected(t *testing.T) {
	probe := loadVectors(t, "delegation")[0]
	input := strings.Replace(string(probe.Input), `"max_calls": 10,`, `"max_calls": null,`, 1)
	if _, err := verifyInput([]byte(input), probe.Now, defaultMaxDepth); err == nil {
		t.Fatal("accepted null for a required integer field")
	}
}

func FuzzJSONDuplicateDetector(f *testing.F) {
	for _, seed := range []string{`{}`, `{"a":1}`, `{"a":1,"a":2}`, `{"a":{"b":1,"b":2}}`, `[1,true,null]`, `{"a":"café"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) { _ = validateJSONNoDuplicateMembers(raw) })
}

func FuzzRequestParserNeverPanics(f *testing.F) {
	probe := loadVectors(f, "delegation")[0]
	f.Add([]byte(probe.Input))
	f.Add([]byte(`{"chain":[],"expected_root_issuer":"x","audience":"a","action":"x","resource":"r","trusted_root_keys":{},"now":1}`))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = VerifyRequest(raw) })
}

func TestRequestBoundaryRejectsExpectedVerdictField(t *testing.T) {
	request := []byte(`{"chain":[],"expected_root_issuer":"org:acme","audience":"a","action":"read","resource":"r","trusted_root_keys":{},"now":1,"expect":{"valid":true}}`)
	if _, err := VerifyRequest(request); err == nil {
		t.Fatal("request accepted an extra expected-verdict field")
	}
}
