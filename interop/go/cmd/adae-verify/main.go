package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/danielcarredano/ADAE/interop/go"
)

type response struct {
	Valid             *bool                                  `json:"valid,omitempty"`
	VerifiedIDs       []string                               `json:"verified_delegation_ids,omitempty"`
	Reason            string                                 `json:"reason,omitempty"`
	Decision          string                                 `json:"decision,omitempty"`
	RevocationRequest *verifier.VerifiedRevocationRequest    `json:"revocation_request,omitempty"`
	EpochChain        *verifier.VerifiedRevocationEpochChain `json:"epoch_chain,omitempty"`
}

func main() {
	inputPath := flag.String("input", "-", "request JSON file, or - for stdin")
	profile := flag.String("profile", "delegation", "verification profile: delegation, revocation-freshness, revocation-event, revocation-request or revocation-epoch-chain")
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
		valid := verifyErr == nil
		result := response{Valid: &valid, VerifiedIDs: ids}
		if verifyErr == nil {
			result.Decision = "accept"
		} else {
			result.Decision = "reject"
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
	case "revocation-request":
		result, verifyErr := verifier.VerifyRevocationRequestJSON(raw)
		if verifyErr != nil {
			if err := encoder.Encode(response{Decision: "reject", Reason: verifyErr.Error()}); err != nil {
				fatal(err)
			}
			os.Exit(2)
		}
		if err := encoder.Encode(response{Decision: "accept", RevocationRequest: &result}); err != nil {
			fatal(err)
		}
	case "revocation-epoch-chain":
		result, verifyErr := verifier.VerifyRevocationEpochChainJSON(raw)
		if verifyErr != nil {
			if err := encoder.Encode(response{Decision: "reject", Reason: verifyErr.Error()}); err != nil {
				fatal(err)
			}
			os.Exit(2)
		}
		if err := encoder.Encode(response{Decision: "accept", EpochChain: &result}); err != nil {
			fatal(err)
		}
	default:
		fatal(fmt.Errorf("unsupported profile %q (use delegation, revocation-freshness, revocation-event, revocation-request or revocation-epoch-chain)", *profile))
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
