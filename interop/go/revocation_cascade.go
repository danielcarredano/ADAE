package verifier

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	maxRevocationGraphNodes  = 100000
	maxRevocationGraphEvents = 50000
)

var rawSHA256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// RevocationCascadeRequest describes a delegation dependency graph. Map keys,
// parent digests, dependency digests and dependent node digests may use either
// raw lowercase SHA-256 hex or the `sha256:` prefix.
type RevocationCascadeRequest struct {
	DelegationParents map[string]*string
	DependencyIndex   map[string][]string
	Revocations       []VerifiedRevocationEvent
	TenantID          string
	NowEpoch          int64
}

// RevocationImpact records why a specific delegation node is affected. The
// cascade depth is zero for the directly affected node and increases once per
// child edge. Historical events are never deleted or rewritten by this view.
type RevocationImpact struct {
	RevocationJTI   string `json:"revocation_jti"`
	TenantID        string `json:"tenant_id"`
	AuthorityIssuer string `json:"authority_issuer"`
	SubjectType     string `json:"subject_type"`
	SubjectDigest   string `json:"subject_digest"`
	ReasonCode      string `json:"reason_code"`
	EffectiveAt     int64  `json:"effective_at"`
	CascadeDepth    int    `json:"cascade_depth"`
}

type cascadeNode struct {
	digest string
	depth  int
}

// ComputeRevocationCascade evaluates only events returned by VerifyRevocationJWS.
// Delegation revocation affects that node and descendants. Principal/key/etc.
// revocation affects the delegation nodes listed in DependencyIndex and their
// descendants. It does not deliver events or establish remote consumer receipt.
func ComputeRevocationCascade(request RevocationCascadeRequest) (map[string][]RevocationImpact, error) {
	if request.TenantID == "" {
		return nil, errors.New("tenant ID is required")
	}
	if request.NowEpoch < 0 {
		return nil, errors.New("now_epoch must be non-negative")
	}
	if len(request.DelegationParents) == 0 {
		return nil, errors.New("delegation parent graph must be non-empty")
	}
	if len(request.DelegationParents) > maxRevocationGraphNodes {
		return nil, errors.New("delegation graph exceeds configured node limit")
	}
	if len(request.Revocations) > maxRevocationGraphEvents {
		return nil, errors.New("revocation event list exceeds configured limit")
	}

	parents := make(map[string]*string, len(request.DelegationParents))
	for rawNode, rawParent := range request.DelegationParents {
		node, err := normalizeGraphDigest(rawNode, "delegation digest")
		if err != nil {
			return nil, err
		}
		if _, exists := parents[node]; exists {
			return nil, errors.New("duplicate delegation digest after normalization")
		}
		var parent *string
		if rawParent != nil {
			value, err := normalizeGraphDigest(*rawParent, "parent digest")
			if err != nil {
				return nil, err
			}
			if value == node {
				return nil, errors.New("delegation cannot be its own parent")
			}
			parent = &value
		}
		parents[node] = parent
	}

	children := make(map[string][]string, len(parents))
	for node, parent := range parents {
		if parent == nil {
			continue
		}
		if _, exists := parents[*parent]; !exists {
			return nil, fmt.Errorf("delegation parent %s is missing from graph", *parent)
		}
		children[*parent] = append(children[*parent], node)
	}
	for parent := range children {
		sort.Strings(children[parent])
	}
	if err := validateAcyclicParents(parents); err != nil {
		return nil, err
	}

	dependencies := make(map[string]map[string]struct{}, len(request.DependencyIndex))
	for rawDependency, rawNodes := range request.DependencyIndex {
		dependency, err := normalizeGraphDigest(rawDependency, "dependency digest")
		if err != nil {
			return nil, err
		}
		if _, exists := dependencies[dependency]; exists {
			return nil, errors.New("duplicate dependency digest after normalization")
		}
		nodes := make(map[string]struct{}, len(rawNodes))
		for _, rawNode := range rawNodes {
			node, err := normalizeGraphDigest(rawNode, "dependent delegation digest")
			if err != nil {
				return nil, err
			}
			if _, exists := parents[node]; !exists {
				return nil, errors.New("dependency index references an unknown delegation")
			}
			nodes[node] = struct{}{}
		}
		dependencies[dependency] = nodes
	}

	impacts := make(map[string][]RevocationImpact)
	seenJTIs := make(map[string]struct{}, len(request.Revocations))
	for _, event := range request.Revocations {
		if event.verificationSeal == ([32]byte{}) || event.verificationSeal != sealVerifiedRevocationEvent(event) {
			return nil, errors.New("revocation graph accepts only unmodified events verified by VerifyRevocationJWS")
		}
		if event.JTI == "" {
			return nil, errors.New("revocation jti must be non-empty")
		}
		if _, exists := seenJTIs[event.JTI]; exists {
			return nil, errors.New("revocation jti must be unique")
		}
		if event.Issuer == "" {
			return nil, errors.New("revocation issuer is invalid")
		}
		if event.TenantID != request.TenantID {
			return nil, errors.New("revocation event belongs to a different tenant")
		}
		if !isRevocableSubjectType(event.SubjectType) {
			return nil, errors.New("revocation subject type is invalid")
		}
		if event.ReasonCode == "" {
			return nil, errors.New("revocation reason code is invalid")
		}
		if event.EffectiveAt < 0 {
			return nil, errors.New("revocation effective_at must be non-negative")
		}
		if event.EffectiveAt > request.NowEpoch {
			return nil, errors.New("future-effective revocation must not be evaluated as active")
		}
		target, err := normalizeGraphDigest(event.SubjectDigest, "revocation subject digest")
		if err != nil {
			return nil, err
		}
		seenJTIs[event.JTI] = struct{}{}

		direct := make([]string, 0)
		if event.SubjectType == "delegation" {
			if _, exists := parents[target]; exists {
				direct = append(direct, target)
			}
		} else if indexed, exists := dependencies[target]; exists {
			for node := range indexed {
				direct = append(direct, node)
			}
			sort.Strings(direct)
		}
		queue := make([]cascadeNode, 0, len(direct))
		for _, node := range direct {
			queue = append(queue, cascadeNode{digest: node, depth: 0})
		}
		visited := make(map[string]struct{})
		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]
			if _, exists := visited[current.digest]; exists {
				continue
			}
			visited[current.digest] = struct{}{}
			impacts[current.digest] = append(impacts[current.digest], RevocationImpact{
				RevocationJTI:   event.JTI,
				TenantID:        event.TenantID,
				AuthorityIssuer: event.Issuer,
				SubjectType:     event.SubjectType,
				SubjectDigest:   "sha256:" + target,
				ReasonCode:      event.ReasonCode,
				EffectiveAt:     event.EffectiveAt,
				CascadeDepth:    current.depth,
			})
			for _, child := range children[current.digest] {
				queue = append(queue, cascadeNode{digest: child, depth: current.depth + 1})
			}
		}
	}

	for node := range impacts {
		sort.Slice(impacts[node], func(i, j int) bool {
			if impacts[node][i].EffectiveAt != impacts[node][j].EffectiveAt {
				return impacts[node][i].EffectiveAt < impacts[node][j].EffectiveAt
			}
			return impacts[node][i].RevocationJTI < impacts[node][j].RevocationJTI
		})
	}
	return impacts, nil
}

func normalizeGraphDigest(value, field string) (string, error) {
	raw := strings.TrimPrefix(value, "sha256:")
	if !rawSHA256Pattern.MatchString(raw) {
		return "", fmt.Errorf("%s must be a lowercase SHA-256 digest", field)
	}
	return raw, nil
}

func validateAcyclicParents(parents map[string]*string) error {
	resolved := make(map[string]struct{}, len(parents))
	for start := range parents {
		path := make([]string, 0)
		local := make(map[string]struct{})
		current := start
		for {
			if _, done := resolved[current]; done {
				break
			}
			if _, cycle := local[current]; cycle {
				return errors.New("delegation dependency graph contains a cycle")
			}
			local[current] = struct{}{}
			path = append(path, current)
			parent := parents[current]
			if parent == nil {
				break
			}
			current = *parent
		}
		for _, node := range path {
			resolved[node] = struct{}{}
		}
	}
	return nil
}
