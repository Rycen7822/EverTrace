package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"evertrace/core/model"
	"evertrace/core/security"
)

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

type PiProjectTrustEvidence struct {
	Decision    PiTrustDecision
	MatchedPath string
}

type PiTrustStore struct {
	entries map[string]*bool // nil value represents JSON `null`
}

func (s *PiTrustStore) IsEmpty() bool {
	return s == nil || len(s.entries) == 0
}

func ParsePiTrustStore(raw []byte) (*PiTrustStore, error) {
	body, err := prepareTrustJSONBytes(raw, maxHostTrustJSONBytes)
	if err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrTrustInvalidFormat
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, ErrTrustInvalidFormat
	}

	entries := make(map[string]*bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, ErrTrustInvalidFormat
		}
		rawKey, ok := keyTok.(string)
		if !ok {
			return nil, ErrTrustInvalidFormat
		}
		valTok, err := dec.Token()
		if err != nil {
			return nil, ErrTrustInvalidFormat
		}
		var decision *bool
		switch v := valTok.(type) {
		case bool:
			b := v
			decision = &b
		case nil:
			decision = nil
		default:
			return nil, ErrTrustInvalidFormat
		}
		normKey, ok := normalizeLexicalAbsolute(rawKey)
		if !ok {
			return nil, ErrTrustInvalidFormat
		}
		if prev, exists := entries[normKey]; exists && !equalPtr(prev, decision) {
			return nil, ErrTrustInvalidFormat
		}
		entries[normKey] = decision
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, ErrTrustInvalidFormat
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, ErrTrustInvalidFormat
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrTrustInvalidFormat
	}
	return &PiTrustStore{entries: entries}, nil
}

func ReadPiTrustStore(agentDir string) (*PiTrustStore, *security.FileIdentity, []byte, error) {
	norm, ok := normalizeLexicalAbsolute(agentDir)
	if !ok {
		return nil, nil, nil, ErrTrustUnsafePath
	}
	data, id, exists, err := ReadSafeOptionalOwnedFile(norm, "trust.json", maxHostTrustJSONBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	if !exists {
		return &PiTrustStore{}, nil, nil, nil
	}
	store, err := ParsePiTrustStore(data)
	if err != nil {
		return nil, nil, nil, err
	}
	return store, &id, data, nil
}

// Lookup implements Pi's nearest-ancestor trust.json semantics: explicit true/false
// decides; explicit null defers upward and returns PiExplicitNull if no ancestor decides.
func (s *PiTrustStore) Lookup(cwd string) (PiProjectTrustEvidence, error) {
	var (
		decided     *PiProjectTrustEvidence
		nearestNull string
	)
	if err := walkPathAncestors(cwd, func(cur string) bool {
		if s == nil {
			return true
		}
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
			return model.TrustUnknown, nil
		}
	})
}
