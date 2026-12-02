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
	profile := flag.String("profile", "delegation", "verification profile: delegation, revocation-freshness or revocation-event")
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
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	switch *profile {
	case "delegation":
		ids, verifyErr := verifier.VerifyRequest(raw)
		result := response{Valid: verifyErr == nil, VerifiedIDs: ids}
		if verifyErr != nil {
			result.Reason = verifyErr.Error()
		}
		if err := encoder.Encode(result); err != nil {
			fatal(err)
		}
		if verifyErr != nil {
			os.Exit(2)
		}
	case "revocation-freshness":
		result := verifier.EvaluateRevocationFreshnessProbe(raw)
		if err := encoder.Encode(result); err != nil {
			fatal(err)
		}
		if result.Decision == "reject" {
			os.Exit(2)
		}
		if result.Decision != "accept" {
			os.Exit(1)
		}
	case "revocation-event":
		result := verifier.EvaluateRevocationEventProbe(raw)
		if err := encoder.Encode(result); err != nil {
			fatal(err)
		}
		if result.Decision == "reject" {
			os.Exit(2)
		}
		if result.Decision != "accept" {
			os.Exit(1)
		}
	default:
		fatal(fmt.Errorf("unsupported profile %q (use delegation, revocation-freshness or revocation-event)", *profile))
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
