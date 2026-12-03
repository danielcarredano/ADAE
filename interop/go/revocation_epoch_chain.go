package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

const maxRevocationEpochRecords = 1 << 20

var revocationEpochDigestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// RevocationEpochRecord is one append-only row from ada_revocation_epochs.
type RevocationEpochRecord struct {
	TenantID            string  `json:"tenant_id"`
	Epoch               int64   `json:"epoch"`
	EventDigest         string  `json:"event_digest"`
	PreviousEpochDigest *string `json:"previous_epoch_digest"`
}

// RevocationEpochEventRecord is the matching durable ada_revocation_events row.
type RevocationEpochEventRecord struct {
	TenantID    string `json:"tenant_id"`
	Epoch       int64  `json:"epoch"`
	EventDigest string `json:"event_digest"`
}

// VerifiedRevocationEpochChain is the result of checking a one-snapshot ledger export.
type VerifiedRevocationEpochChain struct {
	TenantID     string  `json:"tenant_id"`
	CurrentEpoch int64   `json:"current_epoch"`
	HeadDigest   *string `json:"head_digest"`
	ChainDigest  string  `json:"chain_digest"`
	EventCount   int     `json:"event_count"`
}

// VerifyRevocationEpochChain checks contiguous epochs, the genesis null link,
// every previous-event digest, unique event digests, and one-to-one parity with
// durable event rows. The inputs must come from one consistent trusted snapshot.
func VerifyRevocationEpochChain(tenantID string, epochs []RevocationEpochRecord, events []RevocationEpochEventRecord) (VerifiedRevocationEpochChain, error) {
	var result VerifiedRevocationEpochChain
	if tenantID == "" {
		return result, errors.New("epoch-chain tenant ID is required")
	}
	if len(epochs) > maxRevocationEpochRecords || len(events) > maxRevocationEpochRecords {
		return result, errors.New("epoch-chain snapshot exceeds record limit")
	}
	if len(epochs) != len(events) {
		return result, errors.New("epoch and event row counts differ")
	}
	projection := make([]map[string]any, 0, len(epochs))
	seen := make(map[string]struct{}, len(epochs))
	var previous string
	for index := range epochs {
		epoch := epochs[index]
		event := events[index]
		wantEpoch := int64(index + 1)
		if epoch.TenantID != tenantID || event.TenantID != tenantID {
			return result, errors.New("epoch-chain snapshot contains a cross-tenant row")
		}
		if epoch.Epoch != wantEpoch || event.Epoch != wantEpoch {
			return result, errors.New("epoch history is not contiguous from epoch one")
		}
		if !revocationEpochDigestPattern.MatchString(epoch.EventDigest) {
			return result, errors.New("epoch event digest is invalid")
		}
		if event.EventDigest != epoch.EventDigest {
			return result, errors.New("event table digest does not match epoch table digest")
		}
		if _, exists := seen[epoch.EventDigest]; exists {
			return result, errors.New("duplicate event digest appears in epoch history")
		}
		seen[epoch.EventDigest] = struct{}{}
		if index == 0 {
			if epoch.PreviousEpochDigest != nil {
				return result, errors.New("first epoch must not have a previous digest")
			}
		} else {
			if epoch.PreviousEpochDigest == nil || *epoch.PreviousEpochDigest != previous {
				return result, errors.New("epoch previous digest does not match the prior event")
			}
		}
		if epoch.PreviousEpochDigest != nil && !revocationEpochDigestPattern.MatchString(*epoch.PreviousEpochDigest) {
			return result, errors.New("previous epoch digest is invalid")
		}
		projection = append(projection, map[string]any{"epoch": epoch.Epoch, "event_digest": epoch.EventDigest, "previous_epoch_digest": epoch.PreviousEpochDigest})
		previous = epoch.EventDigest
	}
	canonical, err := Canonicalize(mustJSON(projection))
	if err != nil {
		return result, fmt.Errorf("canonicalize epoch chain: %w", err)
	}
	chainHash := sha256.Sum256(canonical)
	var headDigest *string
	if previous != "" {
		headDigest = &previous
	}
	result = VerifiedRevocationEpochChain{TenantID: tenantID, CurrentEpoch: int64(len(epochs)), HeadDigest: headDigest, ChainDigest: hex.EncodeToString(chainHash[:]), EventCount: len(events)}
	return result, nil
}

// VerifyRevocationEpochChainJSON accepts an expectation-free exported snapshot.
func VerifyRevocationEpochChainJSON(raw []byte) (VerifiedRevocationEpochChain, error) {
	var zero VerifiedRevocationEpochChain
	if len(raw) > 64<<20 {
		return zero, errors.New("epoch-chain snapshot exceeds 64 MiB")
	}
	if err := validateJSONNoDuplicateMembers(raw); err != nil {
		return zero, err
	}
	members, err := objectMembers(raw)
	if err != nil {
		return zero, err
	}
	if err := requireExactFields(members, []string{"tenant_id", "epochs", "events"}); err != nil {
		return zero, err
	}
	tenantID, err := readString(members["tenant_id"], "tenant_id")
	if err != nil {
		return zero, err
	}
	if string(members["epochs"]) == "null" || string(members["events"]) == "null" {
		return zero, errors.New("epochs and events must be arrays")
	}
	var epochItems []json.RawMessage
	if err := json.Unmarshal(members["epochs"], &epochItems); err != nil {
		return zero, err
	}
	epochs := make([]RevocationEpochRecord, 0, len(epochItems))
	for _, item := range epochItems {
		fields, err := objectMembers(item)
		if err != nil {
			return zero, err
		}
		if err := requireExactFields(fields, []string{"tenant_id", "epoch", "event_digest", "previous_epoch_digest"}); err != nil {
			return zero, err
		}
		var record RevocationEpochRecord
		if err := json.Unmarshal(item, &record); err != nil {
			return zero, err
		}
		epochs = append(epochs, record)
	}
	var eventItems []json.RawMessage
	if err := json.Unmarshal(members["events"], &eventItems); err != nil {
		return zero, err
	}
	events := make([]RevocationEpochEventRecord, 0, len(eventItems))
	for _, item := range eventItems {
		fields, err := objectMembers(item)
		if err != nil {
			return zero, err
		}
		if err := requireExactFields(fields, []string{"tenant_id", "epoch", "event_digest"}); err != nil {
			return zero, err
		}
		var record RevocationEpochEventRecord
		if err := json.Unmarshal(item, &record); err != nil {
			return zero, err
		}
		events = append(events, record)
	}
	if epochs == nil {
		epochs = []RevocationEpochRecord{}
	}
	if events == nil {
		events = []RevocationEpochEventRecord{}
	}
	return VerifyRevocationEpochChain(tenantID, epochs, events)
}

func mustJSON(value any) []byte { raw, _ := json.Marshal(value); return raw }
