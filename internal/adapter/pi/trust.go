package pi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
)

var (
	ErrTrustInvalidFormat = repo.ErrTrustInvalidFormat
	ErrTrustUnsafePath    = repo.ErrTrustUnsafePath
	ErrTrustOversize      = repo.ErrTrustOversize
	ErrTrustIO            = repo.ErrTrustIO
)

// TrustDecision aliases repo.PiTrustDecision (Pi's `findNearestTrustEntry` outcomes).
type TrustDecision = repo.PiTrustDecision

const (
	TrustExplicitTrue  = repo.PiExplicitTrue
	TrustExplicitFalse = repo.PiExplicitFalse
	TrustExplicitNull  = repo.PiExplicitNull
	TrustAbsent        = repo.PiAbsent
)

// ProjectTrustEvidence aliases repo.PiProjectTrustEvidence.
type ProjectTrustEvidence = repo.PiProjectTrustEvidence

// TrustStore aliases repo.PiTrustStore.
type TrustStore = repo.PiTrustStore

// ParseTrustStore delegates to canonical repo.ParsePiTrustStore.
func ParseTrustStore(data []byte) (*TrustStore, error) {
	return repo.ParsePiTrustStore(data)
}

// ReadTrustStore delegates to canonical repo.ReadPiTrustStore.
func ReadTrustStore(agentDir string) (*TrustStore, *security.FileIdentity, []byte, error) {
	return repo.ReadPiTrustStore(agentDir)
}

// ReadTrust implements adapter.TrustInventoryAdapter by delegating to
// internal/repo's canonical Pi trust store reader.
// TODO(wave2b/3): remove after testkit_test migrates to internal/repo.
func (*Adapter) ReadTrust(_ context.Context, roots adapter.TrustRoots) (model.TrustEvidence, error) {
	if roots.WorkspacePath == "" {
		return model.TrustEvidence{
			State:            model.TrustUnknown,
			HostKind:         string(adapter.HostPi),
			PolicySourceKind: "pi_trust_json",
		}, nil
	}
	normWorkspace, ok := hwcodex.NormalizeLexicalAbsolute(roots.WorkspacePath)
	if !ok {
		return model.TrustEvidence{}, ErrTrustUnsafePath
	}

	agentDir := roots.HostConfigDir
	if agentDir == "" && roots.HomeDir != "" {
		resolved, err := DefaultAgentDir(roots.HomeDir, "")
		if err != nil {
			return model.TrustEvidence{}, ErrTrustUnsafePath
		}
		agentDir = resolved
	}
	if agentDir == "" {
		return model.TrustEvidence{
			State:                   model.TrustUnknown,
			CanonicalRepositoryPath: normWorkspace,
			HostKind:                string(adapter.HostPi),
			PolicySourceKind:        "pi_trust_json",
		}, nil
	}

	store, fileID, rawBytes, err := repo.ReadPiTrustStore(agentDir)
	if err != nil {
		return model.TrustEvidence{}, err
	}
	ev, err := store.Lookup(normWorkspace)
	if err != nil {
		return model.TrustEvidence{}, err
	}

	state := model.TrustUnknown
	switch ev.Decision {
	case TrustExplicitTrue:
		state = model.TrustTrusted
	case TrustExplicitFalse:
		state = model.TrustUntrusted
	}

	out := model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: normWorkspace,
		HostKind:                string(adapter.HostPi),
		PolicySourceKind:        "pi_trust_json",
	}
	if fileID != nil {
		sum := sha256.Sum256(rawBytes)
		out.ContentDigest = hex.EncodeToString(sum[:])
		out.SourceRevision = fmt.Sprintf("%d:%d", fileID.Dev, fileID.Ino)
		out.EvidenceRefs = []string{fmt.Sprintf("pi_trust:%d:%d", fileID.Dev, fileID.Ino)}
	}
	return out, nil
}
