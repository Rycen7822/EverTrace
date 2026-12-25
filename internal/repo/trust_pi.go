package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"evertrace/internal/model"
)

// PiTrustDecision classifies nearest-ancestor lookup in Pi's `trust.json`.
type PiTrustDecision uint8

const (
	PiExplicitTrue PiTrustDecision = iota + 1
	PiExplicitFalse
	PiExplicitNull
	PiAbsent
)

func (d PiTrustDecision) IsTrusted() bool {
	return d == PiExplicitTrue
}

// PiProjectTrustEvidence is the result of evaluating Pi's nearest-ancestor rules.
type PiProjectTrustEvidence struct {
	Decision    PiTrustDecision
	MatchedPath string
}

// PiTrustStore holds parsed `<agent_dir>/trust.json` entries.
type PiTrustStore struct {
	entries map[string]*bool // nil value represents JSON `null`
}

// ParsePiTrustStore parses `<agent_dir>/trust.json` (<=1 MiB, optional UTF-8 BOM,
// strict lexical absolute path keys, bool/null values only, rejecting conflicts).
func ParsePiTrustStore(raw []byte) (*PiTrustStore, error) {
	body, err := prepareTrustJSONBytes(raw, maxHostTrustJSONBytes)
	if err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalidEvidence
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, ErrInvalidEvidence
	}

	entries := make(map[string]*bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalidEvidence
		}
		rawKey, ok := keyTok.(string)
		if !ok {
			return nil, ErrInvalidEvidence
		}
		valTok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalidEvidence
		}
		var decision *bool
		switch v := valTok.(type) {
		case bool:
			b := v
			decision = &b
		case nil:
			decision = nil
		default:
			return nil, ErrInvalidEvidence
		}
		normKey, ok := normalizeLexicalAbsolute(rawKey)
		if !ok {
			return nil, ErrInvalidEvidence
		}
		if prev, exists := entries[normKey]; exists && !equalPtr(prev, decision) {
			return nil, ErrInvalidEvidence
		}
		entries[normKey] = decision
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalidEvidence
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, ErrInvalidEvidence
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidEvidence
	}
	return &PiTrustStore{entries: entries}, nil
}

// Lookup evaluates Pi's nearest-ancestor lookup:
// explicit true/false decides trust; explicit null defers to parent ancestors
// and returns PiExplicitNull (untrusted) when no ancestor has true/false.
func (s *PiTrustStore) Lookup(cwd string) (PiProjectTrustEvidence, error) {
	var (
		decided     *PiProjectTrustEvidence
		nearestNull string
	)
	if err := walkPathAncestors(cwd, func(cur string) bool {
		entry, exists := s.entries[cur]
		if !exists {
			return false
		}
		if entry != nil {
			decision := PiExplicitFalse
			if *entry {
				decision = PiExplicitTrue
			}
			decided = &PiProjectTrustEvidence{Decision: decision, MatchedPath: cur}
			return true
		}
		if nearestNull == "" {
			nearestNull = cur
		}
		return false
	}); err != nil {
		return PiProjectTrustEvidence{}, err
	}
	if decided != nil {
		return *decided, nil
	}
	if nearestNull != "" {
		return PiProjectTrustEvidence{Decision: PiExplicitNull, MatchedPath: nearestNull}, nil
	}
	return PiProjectTrustEvidence{Decision: PiAbsent}, nil
}

// ReadPiRepositoryTrustAt reads `<piAgentDir>/trust.json` via confined
// stamp-cached access and maps Pi decisions to TrustEvidence.
func ReadPiRepositoryTrustAt(ctx context.Context, piAgentDir, repoPath string) model.TrustEvidence {
	return readConfinedHostTrust(ctx, piAgentDir, "trust.json", repoPath, "pi", "pi_trust", func(raw []byte) (model.TrustState, error) {
		store, err := ParsePiTrustStore(raw)
		if err != nil {
			return model.TrustUnknown, err
		}
		ev, err := store.Lookup(repoPath)
		if err != nil {
			return model.TrustUnknown, err
		}
		switch ev.Decision {
		case PiExplicitTrue:
			return model.TrustTrusted, nil
		case PiExplicitFalse:
			return model.TrustUntrusted, nil
		default:
			// ExplicitNull and Absent map to Unknown at RepositoryReadAuthority level
			// (matching session_catalog.rs:536-540).
			return model.TrustUnknown, nil
		}
	})
}
