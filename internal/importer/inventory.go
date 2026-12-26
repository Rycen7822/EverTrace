package importer

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

// InventoryScanReq configures one finite capability inventory scan.
type InventoryScanReq struct {
	JobID              string
	HostKind           adapter.HostKind
	RepositoryID       string
	RepositoryRevision int64
	WorktreeID         string
	WorktreeRoot       string
	Cwd                string
	HomeDir            string
	HostConfigDir      string
	TrustEvidence      model.TrustEvidence
	DynamicCLIFlag     bool
}

// InventoryPathIdentity captures exact stat metadata for non-marker proofs.
type InventoryPathIdentity struct {
	Device    uint64 `json:"device"`
	Inode     uint64 `json:"inode"`
	Size      int64  `json:"size"`
	MtimeSec  int64  `json:"mtime_sec"`
	MtimeNsec int64  `json:"mtime_nsec"`
	CtimeSec  int64  `json:"ctime_sec"`
	CtimeNsec int64  `json:"ctime_nsec"`
}

func pathIdentityFromSecurity(id security.FileIdentity) InventoryPathIdentity {
	return InventoryPathIdentity{
		Device:    id.Dev,
		Inode:     id.Ino,
		Size:      id.Size,
		MtimeSec:  id.MtimeSec,
		MtimeNsec: id.MtimeNsec,
		CtimeSec:  id.CtimeSec,
		CtimeNsec: id.CtimeNsec,
	}
}

// InventoryPathProof records an inspected file, directory, or selection-only
// marker proof (e.g. `.git`, where SelectionOnly=true compares ONLY (directory, dev, ino)!).
type InventoryPathProof struct {
	Path          string                 `json:"path"`
	Directory     bool                   `json:"directory"`
	SelectionOnly bool                   `json:"selection_only"`
	Identity      *InventoryPathIdentity `json:"identity,omitempty"`
}

// CapabilitySignature describes one scanned host customization asset after
// mandatory secret redaction (redaction-before-parse invariant!).
type CapabilitySignature struct {
	AssetKind           adapter.AssetKind `json:"asset_kind"`
	SourcePath          string            `json:"source_path"`
	Scope               string            `json:"scope"`
	ContentCasRef       string            `json:"content_cas_ref"`
	AuthoredName        string            `json:"authored_name,omitempty"`
	AuthoredDescription string            `json:"authored_description,omitempty"`
	RedactedSpans       int               `json:"redacted_spans,omitempty"`
}

// CapabilityInventorySnapshot is stored directly in SQLite `capability_inventories.payload_json`.
type CapabilityInventorySnapshot struct {
	SchemaVersion      int                   `json:"schema_version"`
	JobID              string                `json:"job_id"`
	HostKind           adapter.HostKind      `json:"host_kind"`
	RepositoryID       string                `json:"repository_id"`
	WorktreeID         string                `json:"worktree_id"`
	Cwd                string                `json:"cwd"`
	SelectionsObserved bool                  `json:"selections_observed"`
	Signatures         []CapabilitySignature `json:"signatures"`
	Proofs             []InventoryPathProof  `json:"proofs"`
	RecordedAtUS       int64                 `json:"recorded_at_us"`
}

// InventoryScanResult reports the completed snapshot metadata.
type InventoryScanResult struct {
	SnapshotID         string
	SnapshotCasRef     string
	SelectionsObserved bool
	Signatures         []CapabilitySignature
	Proofs             []InventoryPathProof
}

// InventoryService implements InventoryScanner with cooperative quantum slicing,
// strict protect-before-parse frontmatter extraction, and `.git` `(dev, ino)`
// freshness proofs immune to Git commit mtime churn.
type InventoryService struct {
	deps *Dependencies
}

var _ InventoryScanner = (*InventoryService)(nil)

// NewInventoryService constructs an InventoryService backed by deps.
func NewInventoryService(deps *Dependencies) *InventoryService {
	return &InventoryService{deps: deps}
}

// ScanQuantum executes a bounded finite capability inventory scan, redacting
// secrets BEFORE parsing skill frontmatter and persisting the snapshot + proofs
// atomically into SQLite `capability_inventories`.
func (s *InventoryService) ScanQuantum(ctx context.Context, req InventoryScanReq) (InventoryScanResult, error) {
	if s == nil || s.deps == nil || s.deps.Store == nil {
		return InventoryScanResult{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hostAdapter := s.deps.adapterForKind(req.HostKind)
	if hostAdapter == nil {
		return InventoryScanResult{}, ErrUnavailable
	}
	if req.RepositoryID != "" {
		var purged bool
		if err := s.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			purged, err = rx.IsRepositoryPurged(req.RepositoryID)
			return err
		}); err != nil {
			return InventoryScanResult{}, err
		}
		if purged {
			return InventoryScanResult{}, ErrUnavailable
		}
	}

	deadline := time.Now().Add(InventoryMaxWallTime)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	budget := &adapter.PlanBudget{
		MaxItems: InventoryMaxItems,
		MaxBytes: InventoryMaxBytes,
		Deadline: deadline,
	}
	plan, err := hostAdapter.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:       req.HostKind,
		HomeDir:        req.HomeDir,
		HostConfigDir:  req.HostConfigDir,
		WorktreeRoot:   req.WorktreeRoot,
		Cwd:            req.Cwd,
		TrustEvidence:  req.TrustEvidence,
		DynamicCLIFlag: req.DynamicCLIFlag,
	}, budget)
	if err != nil {
		return InventoryScanResult{}, fmtInventoryErr(err)
	}

	// Ensure a `.git` marker proof is always captured when WorktreeRoot is provided.
	markerSpecs := append([]adapter.MarkerProofSpec(nil), plan.MarkerProofs...)
	if req.WorktreeRoot != "" {
		gitMarker := filepath.Join(req.WorktreeRoot, ".git")
		hasGitMarker := false
		for _, m := range markerSpecs {
			if m.Path == gitMarker {
				hasGitMarker = true
				break
			}
		}
		if !hasGitMarker {
			markerSpecs = append(markerSpecs, adapter.MarkerProofSpec{
				Path:       gitMarker,
				DevInoOnly: true,
			})
		}
	}

	var (
		proofs          []InventoryPathProof
		signatures      []CapabilitySignature
		remainingItems  = InventoryMaxItems
		remainingBytes  = int64(InventoryMaxBytes)
		seenProofPaths  = make(map[string]struct{})
		quantumItems    = 0
		quantumDeadline = time.Now().Add(InventoryQuantumDuration)
	)

	// Capture marker proofs (e.g. `.git` with SelectionOnly = true -> (dev, ino) only).
	for _, spec := range markerSpecs {
		if ctx.Err() != nil || !time.Now().Before(deadline) || remainingItems <= 0 {
			return InventoryScanResult{}, ErrBudget
		}
		remainingItems--
		proof, err := captureMarkerProof(ctx, spec.Path)
		if err != nil {
			return InventoryScanResult{}, err
		}
		if _, dup := seenProofPaths[proof.Path]; !dup {
			seenProofPaths[proof.Path] = struct{}{}
			proofs = append(proofs, proof)
		}
	}

	// Inspect each planned asset via ConfinedRoot with strict protect-before-parse.
	for _, asset := range plan.Assets {
		if ctx.Err() != nil || !time.Now().Before(deadline) || remainingItems <= 0 || remainingBytes <= 0 {
			return InventoryScanResult{}, ErrBudget
		}
		// Cooperative quantum pacing check.
		quantumItems++
		if quantumItems >= InventoryQuantumItems || !time.Now().Before(quantumDeadline) {
			if ctx.Err() != nil {
				return InventoryScanResult{}, ctx.Err()
			}
			quantumItems = 0
			quantumDeadline = time.Now().Add(InventoryQuantumDuration)
		}
		remainingItems--

		absPath := filepath.Join(asset.RootDir, asset.RelPath)
		root, err := security.OpenExternalSource(asset.RootDir)
		if err != nil {
			if asset.Optional {
				continue
			}
			return InventoryScanResult{}, ErrUnavailable
		}

		rawBytes, fileID, readErr := root.ReadFile(ctx, asset.RelPath, security.ReadLimits{
			SingleFileRemaining:     remainingBytes,
			UntrackedTotalRemaining: remainingBytes,
			BundleRemaining:         remainingBytes,
		})
		_ = root.Close()
		if readErr != nil {
			if asset.Optional {
				// Record absence proof if confirmed missing.
				if p, pErr := captureFilePresenceProof(ctx, absPath); pErr == nil && p.Identity == nil {
					if _, dup := seenProofPaths[absPath]; !dup {
						seenProofPaths[absPath] = struct{}{}
						proofs = append(proofs, p)
					}
				}
				continue
			}
			return InventoryScanResult{}, mapConfinedErr(readErr)
		}
		remainingBytes -= int64(len(rawBytes))

		pi := pathIdentityFromSecurity(fileID)
		if _, dup := seenProofPaths[absPath]; !dup {
			seenProofPaths[absPath] = struct{}{}
			proofs = append(proofs, InventoryPathProof{
				Path:          absPath,
				Directory:     false,
				SelectionOnly: false,
				Identity:      &pi,
			})
		}

		sig, keep, err := buildCapabilitySignature(hostAdapter, asset, absPath, rawBytes, s.deps.DeviceKey)
		if err != nil {
			return InventoryScanResult{}, err
		}
		if keep {
			signatures = append(signatures, sig)
		}
	}

	sort.Slice(signatures, func(i, j int) bool {
		if signatures[i].SourcePath != signatures[j].SourcePath {
			return signatures[i].SourcePath < signatures[j].SourcePath
		}
		return signatures[i].AssetKind < signatures[j].AssetKind
	})
	sort.Slice(proofs, func(i, j int) bool {
		return proofs[i].Path < proofs[j].Path
	})

	jobID := req.JobID
	if jobID == "" {
		u, err := uuid.NewV7()
		if err != nil {
			return InventoryScanResult{}, err
		}
		jobID = u.String()
	}

	recordedAtUS := s.deps.nowUS()
	snap := CapabilityInventorySnapshot{
		SchemaVersion:      1,
		JobID:              jobID,
		HostKind:           req.HostKind,
		RepositoryID:       req.RepositoryID,
		WorktreeID:         req.WorktreeID,
		Cwd:                req.Cwd,
		SelectionsObserved: plan.SelectionsObserved,
		Signatures:         signatures,
		Proofs:             proofs,
		RecordedAtUS:       recordedAtUS,
	}
	payloadBytes, err := json.Marshal(snap)
	if err != nil {
		return InventoryScanResult{}, err
	}
	snapCasRef := ingest.CasDigestForProtectedBytes(payloadBytes)

	repoRev := req.RepositoryRevision
	if repoRev <= 0 {
		repoRev = 1
	}
	if err := s.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if req.RepositoryID != "" {
			purged, err := tx.IsRepositoryPurged(req.RepositoryID)
			if err != nil {
				return err
			}
			if purged {
				return ErrUnavailable
			}
		}
		return tx.UpsertCapabilityInventory(store.CapabilityInventory{
			JobID:              jobID,
			RepositoryID:       req.RepositoryID,
			WorktreeID:         req.WorktreeID,
			Cwd:                req.Cwd,
			RepositoryRevision: repoRev,
			SnapshotCasRef:     snapCasRef,
			RecordedAtUS:       recordedAtUS,
			UpdatedSeq:         tx.Seq(),
			PayloadJSON:        string(payloadBytes),
		})
	}); err != nil {
		return InventoryScanResult{}, err
	}

	return InventoryScanResult{
		SnapshotID:         jobID,
		SnapshotCasRef:     snapCasRef,
		SelectionsObserved: plan.SelectionsObserved,
		Signatures:         signatures,
		Proofs:             proofs,
	}, nil
}

// buildCapabilitySignature enforces the mandatory REDACTION-BEFORE-PARSE rule
// (inventory/scan.rs:1609-1623):
//  1. Verify raw skill eligibility (without retaining raw values).
//  2. Redact raw bytes via security.Protect + VerifyRedactionIntegrity.
//  3. Parse authored_name and authored_description STRICTLY from prot.Protected!
func buildCapabilitySignature(
	hostAdapter adapter.TrustInventoryAdapter,
	asset adapter.PlannedAsset,
	absPath string,
	rawBytes []byte,
	deviceKey *security.DeviceKey,
) (CapabilitySignature, bool, error) {
	fallbackName := filepath.Base(filepath.Dir(absPath))

	// Step 1: Check raw eligibility for skills without retaining raw strings.
	if asset.Kind == adapter.AssetKindSkill {
		if _, _, err := hostAdapter.ParseSkillFrontmatter(rawBytes, fallbackName); err != nil {
			if errors.Is(err, adapter.ErrInventoryInvalid) {
				return CapabilitySignature{}, false, nil
			}
			return CapabilitySignature{}, false, ErrUnavailable
		}
	}

	// Step 2: Secret-redact BEFORE extracting any persisted metadata!
	prot := security.Protect(rawBytes, deviceKey)
	if err := security.VerifyRedactionIntegrity(prot.Protected, prot.Spans); err != nil {
		return CapabilitySignature{}, false, ErrUnavailable
	}
	casRef := ingest.CasDigestForProtectedBytes(prot.Protected)

	// Step 3: Extract authored_name & authored_description strictly from REDACTED bytes!
	var authoredName, authoredDesc string
	if asset.Kind == adapter.AssetKindSkill {
		if name, desc, err := hostAdapter.ParseSkillFrontmatter(prot.Protected, fallbackName); err == nil {
			authoredName = name
			if len(desc) <= InventoryMaxDescBytes {
				authoredDesc = desc
			}
		}
	}

	return CapabilitySignature{
		AssetKind:           asset.Kind,
		SourcePath:          absPath,
		Scope:               asset.Scope,
		ContentCasRef:       casRef,
		AuthoredName:        authoredName,
		AuthoredDescription: authoredDesc,
		RedactedSpans:       len(prot.Spans),
	}, true, nil
}

// IsSnapshotCurrent verifies that every recorded proof in snapshotID still
// matches disk state. For `.git` marker proofs (`SelectionOnly == true`), ONLY
// `(Directory, Device, Inode)` is compared so Git commits updating `.git`
// mtime/ctime do NOT invalidate the inventory snapshot!
func (s *InventoryService) IsSnapshotCurrent(ctx context.Context, snapshotID string) (bool, error) {
	if s == nil || s.deps == nil || s.deps.Store == nil || snapshotID == "" {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		inv    *store.CapabilityInventory
		purged bool
	)
	err := s.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		inv, err = loadCapabilityInventoryByJobID(rx.Conn(), snapshotID)
		if err != nil {
			return err
		}
		if inv.RepositoryID != "" {
			purged, err = rx.IsRepositoryPurged(inv.RepositoryID)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if purged {
		return false, nil
	}

	var snap CapabilityInventorySnapshot
	if err := json.Unmarshal([]byte(inv.PayloadJSON), &snap); err != nil {
		return false, nil
	}
	if len(snap.Proofs) == 0 {
		return false, nil
	}

	for i, proof := range snap.Proofs {
		if i >= InventoryMaxItems || ctx.Err() != nil {
			return false, nil
		}
		if proof.SelectionOnly {
			cur, err := captureMarkerProof(ctx, proof.Path)
			if err != nil || !sameMarkerIdentity(proof, cur) {
				return false, nil
			}
			continue
		}
		if proof.Directory {
			root, err := security.OpenExternalSource(proof.Path)
			if err != nil {
				return false, nil
			}
			id := pathIdentityFromSecurity(root.Identity())
			revErr := root.RevalidateStable()
			_ = root.Close()
			if revErr != nil || proof.Identity == nil || *proof.Identity != id {
				return false, nil
			}
			continue
		}
		cur, err := captureFilePresenceProof(ctx, proof.Path)
		if err != nil {
			return false, nil
		}
		if !equalOptPathIdentity(proof.Identity, cur.Identity) {
			return false, nil
		}
	}
	return true, nil
}

// sameMarkerIdentity compares ONLY (Directory, Device, Inode) for `.git` proofs
// (matching Rust inventory/scan.rs:1787-1792).
func sameMarkerIdentity(left, right InventoryPathProof) bool {
	if left.Directory != right.Directory {
		return false
	}
	if left.Identity == nil && right.Identity == nil {
		return true
	}
	if left.Identity == nil || right.Identity == nil {
		return false
	}
	return left.Identity.Device == right.Identity.Device &&
		left.Identity.Inode == right.Identity.Inode
}

func equalOptPathIdentity(a, b *InventoryPathIdentity) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func captureMarkerProof(ctx context.Context, path string) (InventoryPathProof, error) {
	if ctx != nil && ctx.Err() != nil {
		return InventoryPathProof{}, ErrBudget
	}
	parentDir := filepath.Dir(path)
	base := filepath.Base(path)
	parentRoot, err := security.OpenExternalSource(parentDir)
	if err != nil {
		return InventoryPathProof{}, ErrUnavailable
	}
	defer parentRoot.Close()

	var st unix.Stat_t
	err = unix.Fstatat(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			// Confirm missing through ConfinedRoot.
			id, probeErr := parentRoot.ProbeRegularFile(ctx, base)
			if probeErr != nil || id != nil {
				return InventoryPathProof{}, ErrChanged
			}
			return InventoryPathProof{
				Path:          path,
				Directory:     false,
				SelectionOnly: true,
			}, nil
		}
		return InventoryPathProof{}, ErrUnavailable
	}

	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		dirRoot, err := security.OpenExternalSource(path)
		if err != nil {
			return InventoryPathProof{}, ErrUnavailable
		}
		id := pathIdentityFromSecurity(dirRoot.Identity())
		revErr := dirRoot.RevalidateStable()
		_ = dirRoot.Close()
		if revErr != nil {
			return InventoryPathProof{}, ErrChanged
		}
		if err := parentRoot.RevalidateStable(); err != nil {
			return InventoryPathProof{}, ErrChanged
		}
		return InventoryPathProof{
			Path:          path,
			Directory:     true,
			SelectionOnly: true,
			Identity:      &id,
		}, nil

	case unix.S_IFREG:
		id, err := parentRoot.ProbeRegularFile(ctx, base)
		if err != nil || id == nil {
			return InventoryPathProof{}, ErrChanged
		}
		pi := pathIdentityFromSecurity(*id)
		return InventoryPathProof{
			Path:          path,
			Directory:     false,
			SelectionOnly: true,
			Identity:      &pi,
		}, nil

	default:
		// Reject symlinks / FIFOs / devices fail-closed.
		return InventoryPathProof{}, ErrUnavailable
	}
}

func captureFilePresenceProof(ctx context.Context, path string) (InventoryPathProof, error) {
	parentDir := filepath.Dir(path)
	base := filepath.Base(path)
	parentRoot, err := security.OpenExternalSource(parentDir)
	if err != nil {
		return InventoryPathProof{}, ErrUnavailable
	}
	defer parentRoot.Close()

	id, err := parentRoot.ProbeRegularFile(ctx, base)
	if err != nil {
		return InventoryPathProof{}, ErrUnavailable
	}
	var pi *InventoryPathIdentity
	if id != nil {
		v := pathIdentityFromSecurity(*id)
		pi = &v
	}
	return InventoryPathProof{
		Path:          path,
		Directory:     false,
		SelectionOnly: false,
		Identity:      pi,
	}, nil
}

func fmtInventoryErr(err error) error {
	switch {
	case errors.Is(err, adapter.ErrInventoryBudget),
		errors.Is(err, security.ErrLimitExceeded),
		errors.Is(err, security.ErrDeadline),
		errors.Is(err, context.DeadlineExceeded):
		return ErrBudget
	case errors.Is(err, adapter.ErrInventoryInvalid),
		errors.Is(err, adapter.ErrInventoryUnsupported):
		return ErrUnavailable
	default:
		return ErrUnavailable
	}
}
