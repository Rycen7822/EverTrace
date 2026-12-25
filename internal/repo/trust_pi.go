package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"unicode/utf8"

	"evertrace/internal/model"
)

const maxPiTrustFileBytes = 1024 * 1024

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
	if len(raw) > maxPiTrustFileBytes {
		return nil, ErrInvalidEvidence
	}
	if !utf8.Valid(raw) {
		return nil, ErrInvalidEvidence
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalidEvidence
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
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
		var valRaw json.RawMessage
		if err := dec.Decode(&valRaw); err != nil {
			return nil, ErrInvalidEvidence
		}
		trimmed := bytes.TrimSpace(valRaw)
		var decision *bool
		switch string(trimmed) {
		case "true":
			v := true
			decision = &v
		case "false":
			v := false
			decision = &v
		case "null":
			decision = nil
		default:
			return nil, ErrInvalidEvidence
		}
		normKey, ok := normalizeLexicalAbsolute(rawKey)
		if !ok {
			return nil, ErrInvalidEvidence
		}
		if prev, exists := entries[normKey]; exists && !equalOptBool(prev, decision) {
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
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrInvalidEvidence
	}
	return &PiTrustStore{entries: entries}, nil
}

// Lookup evaluates Pi's nearest-ancestor lookup:
// explicit true/false decides trust; explicit null defers to parent ancestors
// and returns PiExplicitNull (untrusted) when no ancestor has true/false.
func (s *PiTrustStore) Lookup(cwd string) (PiProjectTrustEvidence, error) {
	norm, ok := normalizeLexicalAbsolute(cwd)
	if !ok {
		return PiProjectTrustEvidence{}, ErrInvalidInput
	}
	nearestNull := ""
	cur := norm
	for {
		if entry, exists := s.entries[cur]; exists {
			if entry != nil {
				if *entry {
					return PiProjectTrustEvidence{Decision: PiExplicitTrue, MatchedPath: cur}, nil
				}
				return PiProjectTrustEvidence{Decision: PiExplicitFalse, MatchedPath: cur}, nil
			}
			if nearestNull == "" {
				nearestNull = cur
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if nearestNull != "" {
		return PiProjectTrustEvidence{Decision: PiExplicitNull, MatchedPath: nearestNull}, nil
	}
	return PiProjectTrustEvidence{Decision: PiAbsent}, nil
}

// ReadPiRepositoryTrustAt reads `<piAgentDir>/trust.json` via confined
// stamp-cached access and maps Pi decisions to TrustEvidence.
func ReadPiRepositoryTrustAt(ctx context.Context, piAgentDir, repoPath string) model.TrustEvidence {
	if repoPath == "" {
		return unknownTrustEvidence()
	}
	file, ok := readConfinedOwnerFile(ctx, piAgentDir, "trust.json")
	if !ok {
		return unknownTrustEvidence()
	}
	store, err := ParsePiTrustStore(file.bytes)
	if err != nil {
		return unknownTrustEvidence()
	}
	ev, err := store.Lookup(repoPath)
	if err != nil {
		return unknownTrustEvidence()
	}
	var state model.TrustState
	switch ev.Decision {
	case PiExplicitTrue:
		state = model.TrustTrusted
	case PiExplicitFalse:
		state = model.TrustUntrusted
	default:
		// ExplicitNull and Absent map to Unknown at RepositoryReadAuthority level
		// (matching session_catalog.rs:536-540).
		state = model.TrustUnknown
	}
	return model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: repoPath,
		HostKind:                "pi",
		EvidenceRefs:            []string{fmt.Sprintf("pi_trust:%d:%d", file.identity.Dev, file.identity.Ino)},
	}
}

func equalOptBool(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
