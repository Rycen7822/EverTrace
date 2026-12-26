package importer

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"

	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

var (
	// ErrInventoryStale indicates a capability_inventory_v1 job target is no longer
	// eligible (purged, disabled/revoked on non-enable scan, revision/worktree/git
	// mismatch, or unavailable/unknown host trust).
	ErrInventoryStale = errors.New("importer: capability inventory target is stale or ineligible")
	// ErrInventoryRevoked indicates live host trust reported Untrusted and
	// trust_revoked has been durably persisted for the repository.
	ErrInventoryRevoked = errors.New("importer: capability inventory repository trust revoked")
	// ErrInventoryLeaseLost indicates the job lease no longer matches in SQLite
	// (reclaimed, expired, or concurrently cancelled/revoked).
	ErrInventoryLeaseLost = errors.New("importer: capability inventory job lease lost")
)

// InventoryJobRunner executes a durable capability_inventory_v1 job end-to-end,
// resolving repository/worktree/host context, enforcing purge/disable/trust
// gates, performing a finite scan, and atomically committing the snapshot.
type InventoryJobRunner interface {
	RunInventoryJob(ctx context.Context, job store.Job) (InventoryJobResult, error)
}

// InventoryJobResult reports the committed outcome of one capability_inventory_v1 job.
type InventoryJobResult struct {
	SnapshotID         string
	SnapshotCasRef     string
	RepositoryRevision int64
	HostKind           adapter.HostKind
	WorktreeID         string
	Cwd                string
	Revalidated        bool
}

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

var (
	_ InventoryScanner   = (*InventoryService)(nil)
	_ InventoryJobRunner = (*InventoryService)(nil)
)

// NewInventoryService constructs an InventoryService backed by deps.
func NewInventoryService(deps *Dependencies) *InventoryService {
	return &InventoryService{deps: deps}
}

type preparedInventoryScan struct {
	jobID        string
	recordedAtUS int64
	snapCasRef   string
	payloadBytes []byte
	snapshot     CapabilityInventorySnapshot
	result       InventoryScanResult
}

// ScanQuantum executes a bounded finite capability inventory scan, redacting
// secrets BEFORE parsing skill frontmatter and persisting the snapshot + proofs
// atomically into SQLite `capability_inventories`.
func (s *InventoryService) ScanQuantum(ctx context.Context, req InventoryScanReq) (InventoryScanResult, error) {
	prepared, err := s.scanAssets(ctx, req)
	if err != nil {
		return InventoryScanResult{}, err
	}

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
			JobID:              prepared.jobID,
			RepositoryID:       req.RepositoryID,
			WorktreeID:         req.WorktreeID,
			Cwd:                req.Cwd,
			RepositoryRevision: repoRev,
			SnapshotCasRef:     prepared.snapCasRef,
			RecordedAtUS:       prepared.recordedAtUS,
			UpdatedSeq:         tx.Seq(),
			PayloadJSON:        string(prepared.payloadBytes),
		})
	}); err != nil {
		return InventoryScanResult{}, err
	}

	return prepared.result, nil
}

func (s *InventoryService) scanAssets(ctx context.Context, req InventoryScanReq) (preparedInventoryScan, error) {
	if s == nil || s.deps == nil || s.deps.Store == nil {
		return preparedInventoryScan{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hostAdapter := s.deps.adapterForKind(req.HostKind)
	if hostAdapter == nil {
		return preparedInventoryScan{}, ErrUnavailable
	}
	if req.RepositoryID != "" {
		var purged bool
		if err := s.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			purged, err = rx.IsRepositoryPurged(req.RepositoryID)
			return err
		}); err != nil {
			return preparedInventoryScan{}, err
		}
		if purged {
			return preparedInventoryScan{}, ErrUnavailable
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
		return preparedInventoryScan{}, fmtInventoryErr(err)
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
			return preparedInventoryScan{}, ErrBudget
		}
		remainingItems--
		proof, err := captureMarkerProof(ctx, spec.Path)
		if err != nil {
			return preparedInventoryScan{}, err
		}
		if _, dup := seenProofPaths[proof.Path]; !dup {
			seenProofPaths[proof.Path] = struct{}{}
			proofs = append(proofs, proof)
		}
	}

	// Inspect each planned asset via ConfinedRoot with strict protect-before-parse.
	for _, asset := range plan.Assets {
		if ctx.Err() != nil || !time.Now().Before(deadline) || remainingItems <= 0 || remainingBytes <= 0 {
			return preparedInventoryScan{}, ErrBudget
		}
		// Cooperative quantum pacing check.
		quantumItems++
		if quantumItems >= InventoryQuantumItems || !time.Now().Before(quantumDeadline) {
			if ctx.Err() != nil {
				return preparedInventoryScan{}, ctx.Err()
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
			return preparedInventoryScan{}, ErrUnavailable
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
			return preparedInventoryScan{}, mapConfinedErr(readErr)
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
			return preparedInventoryScan{}, err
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
			return preparedInventoryScan{}, err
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
		return preparedInventoryScan{}, err
	}
	snapCasRef := ingest.CasDigestForProtectedBytes(payloadBytes)

	return preparedInventoryScan{
		jobID:        jobID,
		recordedAtUS: recordedAtUS,
		snapCasRef:   snapCasRef,
		payloadBytes: payloadBytes,
		snapshot:     snap,
		result: InventoryScanResult{
			SnapshotID:         jobID,
			SnapshotCasRef:     snapCasRef,
			SelectionsObserved: plan.SelectionsObserved,
			Signatures:         signatures,
			Proofs:             proofs,
		},
	}, nil
}

type inventoryJobSpec struct {
	repoID      string
	expectedRev int64
	hasRev      bool
	worktreeID  string
	contextRef  string
	enable      bool
}

// RunInventoryJob executes one durable capability_inventory_v1 job end-to-end,
// enforcing purge/disable/revocation/revision/worktree/trust gates and
// committing the snapshot (and repository revalidation when required) atomically
// under SQLite job lease fencing.
func (s *InventoryService) RunInventoryJob(ctx context.Context, job store.Job) (InventoryJobResult, error) {
	if s == nil || s.deps == nil || s.deps.Store == nil {
		return InventoryJobResult{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return InventoryJobResult{}, err
	}

	spec, err := parseInventoryJobSpec(job)
	if err != nil {
		return InventoryJobResult{}, err
	}

	var (
		repoRow           *store.Repository
		wt                *store.Worktree
		worktreeRoot      string
		cwd               string
		preferredHostKind adapter.HostKind
	)
	if err := s.deps.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if job.JobID != "" && job.State == "leased" {
			live, lErr := rx.GetJob(job.JobID)
			if errors.Is(lErr, store.ErrNotFound) {
				return ErrInventoryLeaseLost
			}
			if lErr != nil {
				return lErr
			}
			if !inventoryJobLeaseMatches(live, job) {
				return ErrInventoryLeaseLost
			}
		}

		purged, err := rx.IsRepositoryPurged(spec.repoID)
		if err != nil {
			return err
		}
		if purged {
			return ErrInventoryStale
		}

		r, err := rx.GetRepository(spec.repoID)
		if errors.Is(err, store.ErrNotFound) {
			return ErrUnavailable
		}
		if err != nil {
			return err
		}
		if spec.hasRev && r.RepositoryRevision != spec.expectedRev {
			return ErrInventoryStale
		}
		if !spec.enable && (r.UserDisabled || r.TrustRevoked) {
			return ErrInventoryStale
		}
		repoRow = r

		resolvedWT, err := resolveInventoryWorktreeTx(rx, spec.repoID, spec.worktreeID)
		if err != nil {
			return err
		}
		wt = resolvedWT
		worktreeRoot = filepath.Clean(*wt.CurrentPath)
		cwd = worktreeRoot

		if spec.contextRef != "root" && spec.contextRef != "new" {
			prevInv, err := rx.GetCapabilityInventory(spec.contextRef)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return ErrInventoryStale
				}
				return err
			}
			if prevInv.RepositoryID != spec.repoID || prevInv.WorktreeID != wt.WorktreeID {
				return ErrInventoryStale
			}
			var prevSnap CapabilityInventorySnapshot
			if json.Unmarshal([]byte(prevInv.PayloadJSON), &prevSnap) == nil {
				if prevSnap.Cwd != "" {
					cwd = filepath.Clean(prevSnap.Cwd)
				} else if prevInv.Cwd != "" {
					cwd = filepath.Clean(prevInv.Cwd)
				}
				if prevSnap.HostKind.Valid() {
					preferredHostKind = prevSnap.HostKind
				}
			} else if prevInv.Cwd != "" {
				cwd = filepath.Clean(prevInv.Cwd)
			}
		}

		if preferredHostKind == "" {
			preferredHostKind = s.resolvePreferredHostTx(rx, spec.repoID, wt.WorktreeID)
		}
		return nil
	}); err != nil {
		return InventoryJobResult{}, err
	}

	if _, err := security.ValidateLexicalAbsolutePath(worktreeRoot); err != nil {
		return InventoryJobResult{}, ErrInventoryStale
	}
	if _, err := security.ValidateLexicalAbsolutePath(cwd); err != nil || !inventoryPathWithin(cwd, worktreeRoot) {
		return InventoryJobResult{}, ErrInventoryStale
	}

	if err := s.verifyInventoryWorktreeOnDisk(ctx, repoRow, wt, worktreeRoot, cwd); err != nil {
		return InventoryJobResult{}, err
	}

	trustEv, err := s.verifyInventoryTrust(ctx, spec.repoID, worktreeRoot, ErrInventoryStale)
	if err != nil {
		return InventoryJobResult{}, err
	}

	hostKind, homeDir, hostConfigDir, ok := s.resolveInventoryHost(preferredHostKind)
	if !ok {
		return InventoryJobResult{}, ErrUnavailable
	}

	prepared, err := s.scanAssets(ctx, InventoryScanReq{
		JobID:              job.JobID,
		HostKind:           hostKind,
		RepositoryID:       spec.repoID,
		RepositoryRevision: repoRow.RepositoryRevision,
		WorktreeID:         wt.WorktreeID,
		WorktreeRoot:       worktreeRoot,
		Cwd:                cwd,
		HomeDir:            homeDir,
		HostConfigDir:      hostConfigDir,
		TrustEvidence:      trustEv,
	})
	if err != nil {
		return InventoryJobResult{}, err
	}

	// Revalidate snapshot freshness and live host trust before committing.
	if !snapshotProofsCurrent(ctx, prepared.snapshot.Proofs) {
		return InventoryJobResult{}, ErrChanged
	}
	if _, err := s.verifyInventoryTrust(ctx, spec.repoID, worktreeRoot, ErrChanged); err != nil {
		return InventoryJobResult{}, err
	}

	var (
		commitRev   = repoRow.RepositoryRevision
		revalidated bool
	)
	if err := s.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if job.JobID != "" {
			leaseOK, err := tx.JobLeaseMatches(job, false)
			if err != nil {
				return err
			}
			if !leaseOK {
				return ErrInventoryLeaseLost
			}
		}

		purged, err := tx.IsRepositoryPurged(spec.repoID)
		if err != nil {
			return err
		}
		if purged {
			return ErrInventoryStale
		}

		liveRepo, err := tx.GetRepository(spec.repoID)
		if errors.Is(err, store.ErrNotFound) {
			return ErrUnavailable
		}
		if err != nil {
			return err
		}
		if liveRepo.RepositoryRevision != repoRow.RepositoryRevision {
			return ErrInventoryStale
		}
		if !spec.enable && (liveRepo.UserDisabled || liveRepo.TrustRevoked) {
			return ErrInventoryStale
		}

		liveWT, err := tx.GetCurrentWorktree(wt.WorktreeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrInventoryStale
			}
			return err
		}
		if liveWT.RepositoryID != spec.repoID || liveWT.Lifecycle != "active" ||
			liveWT.CurrentPath == nil || filepath.Clean(*liveWT.CurrentPath) != worktreeRoot {
			return ErrInventoryStale
		}

		commitRev = liveRepo.RepositoryRevision
		if spec.enable || liveRepo.RevalidatedInventoryID == nil {
			prevRev := liveRepo.RepositoryRevision
			liveRepo.PredecessorRevision = &prevRev
			liveRepo.RepositoryRevision = prevRev + 1
			liveRepo.UserDisabled = false
			liveRepo.TrustRevoked = false
			revalID := prepared.jobID
			liveRepo.RevalidatedInventoryID = &revalID
			liveRepo.RecordedAtUS = prepared.recordedAtUS
			liveRepo.UpdatedSeq = tx.Seq()
			liveRepo.PayloadJSON = revalidatedRepoPayloadJSON(
				liveRepo.PayloadJSON,
				liveRepo.RepositoryRevision,
				prevRev,
				liveRepo.RecordedAtUS,
				revalID,
			)
			if err := tx.UpsertRepository(*liveRepo); err != nil {
				return err
			}
			commitRev = liveRepo.RepositoryRevision
			revalidated = true
		}

		return tx.UpsertCapabilityInventory(store.CapabilityInventory{
			JobID:              prepared.jobID,
			RepositoryID:       spec.repoID,
			WorktreeID:         wt.WorktreeID,
			Cwd:                cwd,
			RepositoryRevision: commitRev,
			SnapshotCasRef:     prepared.snapCasRef,
			RecordedAtUS:       prepared.recordedAtUS,
			UpdatedSeq:         tx.Seq(),
			PayloadJSON:        string(prepared.payloadBytes),
		})
	}); err != nil {
		return InventoryJobResult{}, err
	}

	return InventoryJobResult{
		SnapshotID:         prepared.jobID,
		SnapshotCasRef:     prepared.snapCasRef,
		RepositoryRevision: commitRev,
		HostKind:           hostKind,
		WorktreeID:         wt.WorktreeID,
		Cwd:                cwd,
		Revalidated:        revalidated,
	}, nil
}

func parseInventoryJobSpec(job store.Job) (inventoryJobSpec, error) {
	if job.Kind != "" && job.Kind != JobKindInventory {
		return inventoryJobSpec{}, ErrInvalidCommand
	}
	repoID, expectedRev, hasRev, ok := parseInventoryTargetRevision(job.TargetRevision)
	if !ok {
		return inventoryJobSpec{}, ErrInvalidCommand
	}
	spec := inventoryJobSpec{
		repoID:      repoID,
		expectedRev: expectedRev,
		hasRev:      hasRev,
		contextRef:  "root",
	}
	if strings.HasPrefix(job.IdempotencyKey, "capability_inventory:") {
		parts := strings.Split(job.IdempotencyKey, "|")
		if len(parts) != 3 {
			return inventoryJobSpec{}, ErrInvalidCommand
		}
		intent, wtID, ctxRef := parts[0], parts[1], parts[2]
		switch {
		case strings.HasPrefix(intent, "capability_inventory:scan:") && len(intent) > len("capability_inventory:scan:"):
			spec.enable = false
		case strings.HasPrefix(intent, "capability_inventory:enable:") && len(intent) > len("capability_inventory:enable:"):
			spec.enable = true
		default:
			return inventoryJobSpec{}, ErrInvalidCommand
		}
		if _, err := model.ParseWorktreeID(wtID); err != nil {
			return inventoryJobSpec{}, ErrInvalidCommand
		}
		if ctxRef != "root" && ctxRef != "new" {
			if _, err := model.ParseJobID(ctxRef); err != nil {
				return inventoryJobSpec{}, ErrInvalidCommand
			}
		}
		spec.worktreeID = wtID
		spec.contextRef = ctxRef
	}
	return spec, nil
}

func parseInventoryTargetRevision(target string) (repoID string, rev int64, hasRev bool, ok bool) {
	if target == "" {
		return "", 0, false, false
	}
	if idx := strings.LastIndexByte(target, '@'); idx >= 0 {
		rawRepo := target[:idx]
		rawRev := target[idx+1:]
		if _, err := model.ParseRepositoryID(rawRepo); err != nil {
			return "", 0, false, false
		}
		parsedRev, err := strconv.ParseInt(rawRev, 10, 64)
		if err != nil || parsedRev <= 0 || strconv.FormatInt(parsedRev, 10) != rawRev {
			return "", 0, false, false
		}
		return rawRepo, parsedRev, true, true
	}
	if _, err := model.ParseRepositoryID(target); err != nil {
		return "", 0, false, false
	}
	return target, 0, false, true
}

func inventoryJobLeaseMatches(live *store.Job, expected store.Job) bool {
	if live == nil || live.State != "leased" {
		return false
	}
	if expected.Attempt > 0 && live.Attempt != expected.Attempt {
		return false
	}
	if expected.TargetGeneration > 0 && live.TargetGeneration != expected.TargetGeneration {
		return false
	}
	if expected.LeaseUntilUS != nil &&
		(live.LeaseUntilUS == nil || *live.LeaseUntilUS != *expected.LeaseUntilUS) {
		return false
	}
	return true
}

func resolveInventoryWorktreeTx(rx *store.ReadTx, repoID, worktreeID string) (*store.Worktree, error) {
	if worktreeID != "" {
		wt, err := rx.GetCurrentWorktree(worktreeID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrInventoryStale
		}
		if err != nil {
			return nil, err
		}
		if wt.RepositoryID != repoID || wt.Lifecycle != "active" || wt.CurrentPath == nil || *wt.CurrentPath == "" {
			return nil, ErrInventoryStale
		}
		return wt, nil
	}

	wts, _, err := rx.ListWorktrees(repoID, "", 64)
	if err != nil {
		return nil, err
	}
	var candidates []store.Worktree
	for _, wt := range wts {
		if wt.Lifecycle == "active" && wt.CurrentPath != nil && *wt.CurrentPath != "" {
			candidates = append(candidates, wt)
		}
	}
	if len(candidates) == 0 {
		return nil, ErrInventoryStale
	}
	slices.SortFunc(candidates, func(a, b store.Worktree) int {
		aMain := a.Kind == "main"
		bMain := b.Kind == "main"
		if aMain != bMain {
			if aMain {
				return -1
			}
			return 1
		}
		return strings.Compare(a.WorktreeID, b.WorktreeID)
	})
	chosen := candidates[0]
	return &chosen, nil
}

func (s *InventoryService) resolvePreferredHostTx(rx *store.ReadTx, repoID, worktreeID string) adapter.HostKind {
	type sessHost struct {
		format string
		host   *string
	}
	rows, err := sqliteutil.QueryAll(rx.Conn(), `
		SELECT source_format, host
		FROM sessions
		WHERE source_missing = 0
		  AND (
		    resolved_worktree_id = ?
		    OR prospective_worktree_id = ?
		    OR resolved_repository_id = ?
		    OR prospective_repository_id = ?
		  )
		ORDER BY
		  CASE WHEN resolved_worktree_id = ? OR prospective_worktree_id = ? THEN 0 ELSE 1 END ASC,
		  updated_at_us DESC,
		  source_key ASC
		LIMIT 8
	`, func(stmt *sqlite3.Stmt) (sessHost, error) {
		return sessHost{
			format: stmt.ColumnText(0),
			host:   sqliteutil.ScanNullText(stmt, 1),
		}, nil
	}, worktreeID, worktreeID, repoID, repoID, worktreeID, worktreeID)
	if err == nil {
		for _, row := range rows {
			if kind, ok := s.deps.hostKindForFormat(row.format); ok && s.deps.adapterForKind(kind) != nil {
				return kind
			}
			if row.host != nil {
				kind := adapter.HostKind(*row.host)
				if kind.Valid() && s.deps.adapterForKind(kind) != nil {
					return kind
				}
			}
		}
	}

	invs, err := rx.ListCapabilityInventories(repoID, worktreeID, "", 4)
	if err == nil {
		for _, inv := range invs {
			var snap CapabilityInventorySnapshot
			if json.Unmarshal([]byte(inv.PayloadJSON), &snap) == nil &&
				snap.HostKind.Valid() && s.deps.adapterForKind(snap.HostKind) != nil {
				return snap.HostKind
			}
		}
	}
	return ""
}

func (s *InventoryService) verifyInventoryWorktreeOnDisk(
	ctx context.Context,
	repoRow *store.Repository,
	wt *store.Worktree,
	worktreeRoot, cwd string,
) error {
	wtRoot, err := security.OpenExternalSource(worktreeRoot)
	if err != nil {
		return ErrInventoryStale
	}
	_ = wtRoot.Close()

	if cwd != worktreeRoot {
		cwdRoot, err := security.OpenExternalSource(cwd)
		if err != nil {
			return ErrInventoryStale
		}
		_ = cwdRoot.Close()
	}

	loc, err := s.deps.gitProbe().LocateWorkspace(ctx, cwd)
	if err != nil || filepath.Clean(loc.WorktreePath) != worktreeRoot {
		return ErrInventoryStale
	}
	if repoRow.CommonDirDev != 0 || repoRow.CommonDirIno != 0 {
		if int64(loc.CommonDirFilesystem.Device) != repoRow.CommonDirDev ||
			int64(loc.CommonDirFilesystem.Inode) != repoRow.CommonDirIno {
			return ErrInventoryStale
		}
		if wt.PayloadJSON != "" {
			var wtInst repo.WorktreeInstance
			if json.Unmarshal([]byte(wt.PayloadJSON), &wtInst) == nil && len(wtInst.GitAdminPathHistory) > 0 {
				lastAdmin := filepath.Clean(wtInst.GitAdminPathHistory[len(wtInst.GitAdminPathHistory)-1].Path)
				if lastAdmin != "" && lastAdmin != filepath.Clean(loc.GitDir) {
					return ErrInventoryStale
				}
			}
		}
	}
	return nil
}

func (s *InventoryService) verifyInventoryTrust(
	ctx context.Context,
	repoID, worktreeRoot string,
	unknownErr error,
) (model.TrustEvidence, error) {
	if s.deps.Authority == nil || !s.deps.Authority.Available() {
		return model.TrustEvidence{}, unknownErr
	}
	ev := s.deps.Authority.EvaluateTrustEvidence(ctx, worktreeRoot)
	if ev.State == model.TrustUntrusted {
		_ = s.deps.Store.WithWriteTx(ctx, func(tx *store.Tx) error {
			_, err := tx.MarkRepositoryTrustRevoked(repoID, s.deps.nowUS())
			return err
		})
		return model.TrustEvidence{}, ErrInventoryRevoked
	}
	if ev.State != model.TrustTrusted {
		return model.TrustEvidence{}, unknownErr
	}
	return ev, nil
}

func (s *InventoryService) resolveInventoryHost(
	preferred adapter.HostKind,
) (hostKind adapter.HostKind, homeDir string, hostConfigDir string, ok bool) {
	readyConfigDirs := make(map[adapter.HostKind]string, 3)
	if s.deps.RootsProvider != nil {
		for _, root := range s.deps.RootsProvider() {
			if root.State != RootStateReady || root.RootPath == "" {
				continue
			}
			if _, exists := readyConfigDirs[root.HostKind]; exists {
				continue
			}
			if cfgDir := deriveHostConfigDirFromSessionRoot(root.HostKind, root.RootPath); cfgDir != "" {
				readyConfigDirs[root.HostKind] = cfgDir
			}
		}
	}

	homeDir = strings.TrimSpace(s.deps.HomeDir)
	if homeDir != "" {
		homeDir = filepath.Clean(homeDir)
		if _, err := security.ValidateLexicalAbsolutePath(homeDir); err != nil {
			homeDir = ""
		}
	}

	fallbackConfigDirs := make(map[adapter.HostKind]string, 3)
	if homeDir != "" {
		fallbackConfigDirs[adapter.HostCodex] = filepath.Join(homeDir, ".codex")
		fallbackConfigDirs[adapter.HostPi] = filepath.Join(homeDir, ".pi", "agent")
		fallbackConfigDirs[adapter.HostAgy] = filepath.Join(homeDir, ".gemini", "config")
	} else {
		homes := adapter.ResolveHostHomes(os.LookupEnv)
		if homes.CodexHome != "" {
			fallbackConfigDirs[adapter.HostCodex] = homes.CodexHome
		}
		if homes.PiAgentDir != "" {
			fallbackConfigDirs[adapter.HostPi] = homes.PiAgentDir
		}
		if homes.GeminiConfigDir != "" {
			fallbackConfigDirs[adapter.HostAgy] = homes.GeminiConfigDir
		}
		if homes.HomeDir != "" {
			homeDir = homes.HomeDir
		}
	}

	configDirFor := func(kind adapter.HostKind) string {
		if dir := readyConfigDirs[kind]; dir != "" {
			return dir
		}
		return fallbackConfigDirs[kind]
	}

	orderedKinds := [3]adapter.HostKind{adapter.HostCodex, adapter.HostPi, adapter.HostAgy}
	pick := func(kind adapter.HostKind) (adapter.HostKind, string, string, bool) {
		if s.deps.adapterForKind(kind) == nil {
			return "", "", "", false
		}
		cfgDir := configDirFor(kind)
		if cfgDir == "" {
			return "", "", "", false
		}
		resolvedHome := homeDir
		if resolvedHome == "" {
			resolvedHome = inferHomeDirFromHostConfigDir(kind, cfgDir)
		}
		if resolvedHome == "" {
			return "", "", "", false
		}
		return kind, resolvedHome, cfgDir, true
	}

	if preferred.Valid() {
		if k, h, c, good := pick(preferred); good {
			return k, h, c, true
		}
	}
	for _, kind := range orderedKinds {
		if readyConfigDirs[kind] == "" {
			continue
		}
		if k, h, c, good := pick(kind); good {
			return k, h, c, true
		}
	}
	for _, kind := range orderedKinds {
		cfgDir := configDirFor(kind)
		if cfgDir == "" {
			continue
		}
		if st, err := os.Stat(cfgDir); err == nil && st.IsDir() {
			if k, h, c, good := pick(kind); good {
				return k, h, c, true
			}
		}
	}
	for _, kind := range orderedKinds {
		if k, h, c, good := pick(kind); good {
			return k, h, c, true
		}
	}
	return "", "", "", false
}

func deriveHostConfigDirFromSessionRoot(kind adapter.HostKind, rootPath string) string {
	clean := filepath.Clean(rootPath)
	if _, err := security.ValidateLexicalAbsolutePath(clean); err != nil {
		return ""
	}
	switch kind {
	case adapter.HostCodex, adapter.HostPi:
		if filepath.Base(clean) == "sessions" {
			return filepath.Dir(clean)
		}
	case adapter.HostAgy:
		if filepath.Base(clean) == "brain" && filepath.Base(filepath.Dir(clean)) == "antigravity" {
			return filepath.Join(filepath.Dir(filepath.Dir(clean)), "config")
		}
	}
	return ""
}

func inferHomeDirFromHostConfigDir(kind adapter.HostKind, cfgDir string) string {
	clean := filepath.Clean(cfgDir)
	switch kind {
	case adapter.HostCodex:
		if filepath.Base(clean) == ".codex" {
			return filepath.Dir(clean)
		}
	case adapter.HostPi:
		if filepath.Base(clean) == "agent" && filepath.Base(filepath.Dir(clean)) == ".pi" {
			return filepath.Dir(filepath.Dir(clean))
		}
	case adapter.HostAgy:
		if filepath.Base(clean) == "config" && filepath.Base(filepath.Dir(clean)) == ".gemini" {
			return filepath.Dir(filepath.Dir(clean))
		}
	}
	return ""
}

func inventoryPathWithin(path, root string) bool {
	p := filepath.Clean(path)
	r := filepath.Clean(root)
	if p == r {
		return true
	}
	if r == "/" {
		return strings.HasPrefix(p, "/")
	}
	return strings.HasPrefix(p, r+"/")
}

func revalidatedRepoPayloadJSON(raw string, rev, prevRev, recordedAtUS int64, revalID string) string {
	if raw == "" {
		return raw
	}
	var parsed map[string]any
	if json.Unmarshal([]byte(raw), &parsed) != nil || parsed == nil {
		return raw
	}
	parsed["repository_revision"] = rev
	parsed["predecessor_revision"] = prevRev
	parsed["user_disabled"] = false
	parsed["trust_revoked"] = false
	if recordedAtUS > 0 {
		parsed["recorded_at_us"] = recordedAtUS
	}
	cs, _ := parsed["capability_state"].(map[string]any)
	if cs == nil {
		cs = make(map[string]any, 2)
	}
	cs["trust_revoked"] = false
	cs["revalidated_inventory_ref"] = revalID
	parsed["capability_state"] = cs
	out, err := json.Marshal(parsed)
	if err != nil {
		return raw
	}
	return string(out)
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
		inv, err = rx.GetCapabilityInventory(snapshotID)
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
	return snapshotProofsCurrent(ctx, snap.Proofs), nil
}

func snapshotProofsCurrent(ctx context.Context, proofs []InventoryPathProof) bool {
	if len(proofs) == 0 {
		return false
	}

	for i, proof := range proofs {
		if i >= InventoryMaxItems || ctx.Err() != nil {
			return false
		}
		if proof.SelectionOnly {
			cur, err := captureMarkerProof(ctx, proof.Path)
			if err != nil || !sameMarkerIdentity(proof, cur) {
				return false
			}
			continue
		}
		if proof.Directory {
			root, err := security.OpenExternalSource(proof.Path)
			if err != nil {
				return false
			}
			id := pathIdentityFromSecurity(root.Identity())
			revErr := root.RevalidateStable()
			_ = root.Close()
			if revErr != nil || proof.Identity == nil || *proof.Identity != id {
				return false
			}
			continue
		}
		cur, err := captureFilePresenceProof(ctx, proof.Path)
		if err != nil {
			return false
		}
		if !equalOptPathIdentity(proof.Identity, cur.Identity) {
			return false
		}
	}
	return true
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
