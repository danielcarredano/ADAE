package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/shshhsdans-alt/ADAE/interop/go"
)

type response struct {
	Valid       bool     `json:"valid"`
	VerifiedIDs []string `json:"verified_delegation_ids,omitempty"`
	Reason      string   `json:"reason,omitempty"`
}

func main() {
	inputPath := flag.String("input", "-", "request JSON file, or - for stdin")
	flag.Parse()
	var input io.Reader = os.Stdin
	if *inputPath != "-" {
		file, err := os.Open(*inputPath)
		if err != nil {
			fatal(err)
		}
		defer file.Close()
		input = file
	}
	raw, err := io.ReadAll(io.LimitReader(input, 8<<20+1))
	if err != nil {
		fatal(err)
	}
	if len(raw) > 8<<20 {
		fatal(fmt.Errorf("input exceeds 8 MiB limit"))
	}
	ids, verifyErr := verifier.VerifyRequest(raw)
	result := response{Valid: verifyErr == nil, VerifiedIDs: ids}
	if verifyErr != nil {
		result.Reason = verifyErr.Error()
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		fatal(err)
	}
	if verifyErr != nil {
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
