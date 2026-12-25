package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
)

// RecoveryMutationFence enforces exclusive per-worktree pre-mutation barriers.
type RecoveryMutationFence struct {
	mu     sync.Mutex
	fenced map[model.WorktreeID]struct{}
}

// NewRecoveryMutationFence creates an empty per-worktree mutation fence.
func NewRecoveryMutationFence() *RecoveryMutationFence {
	return &RecoveryMutationFence{
		fenced: make(map[model.WorktreeID]struct{}),
	}
}

// TryAcquire claims exclusive custody of worktreeID, returning a release func
// or ErrFenceBusy if another barrier or patch apply is already running on it.
func (f *RecoveryMutationFence) TryAcquire(worktreeID model.WorktreeID) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fenced == nil {
		f.fenced = make(map[model.WorktreeID]struct{})
	}
	if _, busy := f.fenced[worktreeID]; busy {
		return nil, ErrFenceBusy
	}
	f.fenced[worktreeID] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			f.mu.Lock()
			delete(f.fenced, worktreeID)
			f.mu.Unlock()
		})
	}, nil
}

// BarrierService is the Layer 3 recovery barrier and supervised patch interface.
type BarrierService interface {
	EvaluateAndCapture(ctx context.Context, req RecoveryBarrierReq) (RecoveryBarrierResp, error)
	ReconcilePendingOnStartup(ctx context.Context) (int, error)
	ApplySupervisedPatch(ctx context.Context, req ApplyPatchReq) (ApplyPatchResult, error)
}

// RecoveryBarrierReq describes one pre-mutation capture request.
type RecoveryBarrierReq struct {
	RequestID          model.RecoveryCaptureRequestID
	RepositoryID       model.RepositoryID
	WorktreeID         model.WorktreeID
	WorktreeRoot       string
	AdapterManifestID  string
	DestructiveClass   codex.DestructiveClass
	CommandDigest      string
	UntrackedScope     repo.UntrackedCaptureScope
	ProtectedTargets   []string
	AllowAbsentTargets bool // true for write_file creating new files
	NowUs              int64
}

// RecoveryBarrierResp is the terminal result of EvaluateAndCapture.
type RecoveryBarrierResp struct {
	RequestID        model.RecoveryCaptureRequestID
	BundleID         model.RecoveryBundleID
	Status           BundleStatus
	Ordering         OrderingIntegrity
	FenceFingerprint string
	CapturedBytes    int64
	Omissions        []BundleOmission
}

// RecoveryBarrierService coordinates pre-mutation capture, zstd redacted bundle
// storage, startup timeout reconciliation, and supervised single-file patching.
type RecoveryBarrierService struct {
	store    BundleStore
	key      *security.DeviceKey
	fence    *RecoveryMutationFence
	budgetMu sync.RWMutex
	budget   CaptureBudget
	// testBeforeVerifyHook is invoked between capture and post-verification in tests.
	testBeforeVerifyHook func()
}

// NewRecoveryBarrierService constructs a RecoveryBarrierService.
func NewRecoveryBarrierService(store BundleStore, key *security.DeviceKey, budget CaptureBudget) (*RecoveryBarrierService, error) {
	if store == nil || key == nil {
		return nil, ErrInvalidInput
	}
	if err := budget.Validate(); err != nil {
		return nil, err
	}
	return &RecoveryBarrierService{
		store:  store,
		key:    key,
		fence:  NewRecoveryMutationFence(),
		budget: budget,
	}, nil
}

// Budget returns a copy of the service's current capture budget.
func (s *RecoveryBarrierService) Budget() CaptureBudget {
	s.budgetMu.RLock()
	defer s.budgetMu.RUnlock()
	return s.budget
}

// SetBudget validates and atomically updates the live capture budget for
// subsequent recovery captures and supervised patch operations.
func (s *RecoveryBarrierService) SetBudget(budget CaptureBudget) error {
	if err := budget.Validate(); err != nil {
		return err
	}
	s.budgetMu.Lock()
	s.budget = budget
	s.budgetMu.Unlock()
	return nil
}

// Fence returns the service's per-worktree RecoveryMutationFence.
func (s *RecoveryBarrierService) Fence() *RecoveryMutationFence {
	return s.fence
}

// ReconcilePendingOnStartup transitions any orphaned `pending` recovery rows
// left by a prior crash to `timed_out`.
func (s *RecoveryBarrierService) ReconcilePendingOnStartup(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	n, err := s.store.ReconcilePendingToTimedOut(ctx, time.Now().UnixMicro())
	if err != nil {
		return 0, errors.Join(ErrStoreFailed, err)
	}
	return n, nil
}

// EvaluateAndCapture pins the target worktree, records a pending row, captures
// tracked/index diffs and confined untracked files, verifies pre/post mutation
// fence fingerprints, redacts every byte and path, compresses with zstd, and
// commits the terminal BundleRecord to BundleStore.
func (s *RecoveryBarrierService) EvaluateAndCapture(
	ctx context.Context,
	req RecoveryBarrierReq,
) (RecoveryBarrierResp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req.RepositoryID.Validate() != nil || req.WorktreeID.Validate() != nil || req.WorktreeRoot == "" {
		return RecoveryBarrierResp{}, ErrInvalidInput
	}
	if req.RequestID == "" {
		req.RequestID = model.NewRecoveryCaptureRequestID()
	} else if req.RequestID.Validate() != nil {
		return RecoveryBarrierResp{}, ErrInvalidInput
	}
	if req.NowUs <= 0 {
		req.NowUs = time.Now().UnixMicro()
	}
	if req.UntrackedScope == "" {
		if req.DestructiveClass == codex.ClassGitWorktreeRemove {
			req.UntrackedScope = repo.UntrackedStandardAndIgnored
		} else {
			req.UntrackedScope = repo.UntrackedStandard
		}
	}

	release, err := s.fence.TryAcquire(req.WorktreeID)
	if err != nil {
		return RecoveryBarrierResp{}, err
	}
	defer release()

	budget := s.Budget()
	runCtx, cancel := context.WithTimeout(ctx, budget.Timeout)
	defer cancel()

	bundleID := model.NewRecoveryBundleID()
	pendingMeta, _ := json.Marshal(BundleMetadata{
		AdapterManifestID: req.AdapterManifestID,
		DestructiveClass:  string(req.DestructiveClass),
		CommandDigest:     req.CommandDigest,
		OrderingIntegrity: OrderingBestEffort,
		Omissions:         []BundleOmission{},
	})
	pendingRec := BundleRecord{
		BundleID:     bundleID,
		RequestID:    req.RequestID,
		RepositoryID: req.RepositoryID,
		WorktreeID:   req.WorktreeID,
		Status:       StatusPending,
		CreatedAtUs:  req.NowUs,
		MetadataJSON: string(pendingMeta),
	}
	if err := s.store.InsertPending(runCtx, pendingRec); err != nil {
		return RecoveryBarrierResp{}, errors.Join(ErrStoreFailed, err)
	}

	commitTerminal := func(status BundleStatus, ordering OrderingIntegrity, fp string, capturedBytes int64, omissions []BundleOmission, payloadZstd []byte, itemCount int) (RecoveryBarrierResp, error) {
		if omissions == nil {
			omissions = []BundleOmission{}
		}
		metaBytes, _ := json.Marshal(BundleMetadata{
			AdapterManifestID: req.AdapterManifestID,
			DestructiveClass:  string(req.DestructiveClass),
			CommandDigest:     req.CommandDigest,
			OrderingIntegrity: ordering,
			CapturedBytes:     capturedBytes,
			ItemCount:         itemCount,
			Omissions:         omissions,
		})
		rec := pendingRec
		rec.Status = status
		rec.FenceFingerprint = fp
		rec.MetadataJSON = string(metaBytes)
		rec.PayloadZstd = payloadZstd
		if err := s.store.CompleteBundle(context.Background(), rec); err != nil {
			return RecoveryBarrierResp{}, errors.Join(ErrStoreFailed, err)
		}
		return RecoveryBarrierResp{
			RequestID:        req.RequestID,
			BundleID:         bundleID,
			Status:           status,
			Ordering:         ordering,
			FenceFingerprint: fp,
			CapturedBytes:    capturedBytes,
			Omissions:        omissions,
		}, nil
	}

	pinnedRoot, err := security.OpenOwnedPrivate(req.WorktreeRoot)
	if err != nil {
		_, _ = commitTerminal(StatusFailed, OrderingBestEffort, "", 0, nil, nil, 0)
		return RecoveryBarrierResp{}, ErrNotAdmitted
	}
	defer pinnedRoot.Close()

	rootFS := repo.FilesystemIdentity{
		Device: pinnedRoot.Identity().Dev,
		Inode:  pinnedRoot.Identity().Ino,
	}
	pinnedDir, err := repo.OpenPinnedDir(req.WorktreeRoot, rootFS)
	if err != nil {
		_, _ = commitTerminal(StatusFailed, OrderingBestEffort, "", 0, nil, nil, 0)
		return RecoveryBarrierResp{}, ErrProbeFailed
	}
	defer pinnedDir.Close()

	// Canonicalize target paths (deepest existing ancestor for write_file).
	resolvedTargets := make([]string, 0, len(req.ProtectedTargets))
	for _, rawTarget := range req.ProtectedTargets {
		canon, ok := ResolveCanonicalTargetPath(rawTarget)
		if !ok {
			_, _ = commitTerminal(StatusFailed, OrderingBestEffort, "", 0, nil, nil, 0)
			return RecoveryBarrierResp{}, ErrNotAdmitted
		}
		resolvedTargets = append(resolvedTargets, canon)
	}
	capturedTargets, err := validateProtectedTargets(runCtx, pinnedRoot, req.WorktreeRoot, resolvedTargets, req.AllowAbsentTargets, s.key)
	if err != nil {
		_, _ = commitTerminal(StatusFailed, OrderingBestEffort, "", 0, nil, nil, 0)
		return RecoveryBarrierResp{}, err
	}

	limits := repo.DefaultProbeLimits()
	limits.MaxDiffBytes = int(budget.MaxBundleBytes)
	limits.MaxStdoutBytes = int(budget.MaxBundleBytes)
	limits.MaxDuration = budget.Timeout

	gitBefore, err := repo.ProbeRecoveryCapturePinned(runCtx, pinnedDir, limits, req.UntrackedScope)
	if err != nil {
		if runCtx.Err() != nil {
			return commitTerminal(StatusTimedOut, OrderingBestEffort, "", 0, []BundleOmission{{ItemRef: "recovery_barrier_deadline", Reason: OmitTimeBudgetExceeded}}, nil, 0)
		}
		_, _ = commitTerminal(StatusFailed, OrderingBestEffort, "", 0, nil, nil, 0)
		return RecoveryBarrierResp{}, ErrProbeFailed
	}
	if runCtx.Err() != nil && gitBefore.Fingerprint == "" {
		return commitTerminal(StatusTimedOut, OrderingBestEffort, "", 0, []BundleOmission{{ItemRef: "recovery_barrier_deadline", Reason: OmitTimeBudgetExceeded}}, nil, 0)
	}

	var rawItems []rawCaptureItem
	if gitBefore.HasTrackedDiff && len(gitBefore.TrackedDiff) > 0 {
		rawItems = append(rawItems, rawCaptureItem{
			itemRef:  "git:tracked_diff",
			kind:     ItemTrackedDiff,
			bytes:    gitBefore.TrackedDiff,
			critical: true,
		})
	}
	if gitBefore.HasIndexDiff && len(gitBefore.IndexDiff) > 0 {
		rawItems = append(rawItems, rawCaptureItem{
			itemRef:  "git:index_diff",
			kind:     ItemIndexDiff,
			bytes:    gitBefore.IndexDiff,
			critical: true,
		})
	}
	var trackedBytes int64
	for _, it := range rawItems {
		trackedBytes += int64(len(it.bytes))
	}

	omissions := mapGitCaptureOmissions(gitBefore.Omissions)
	untrackedItems, untrackedOms, capturedUntracked := captureUntrackedItems(
		runCtx, pinnedRoot, gitBefore.UntrackedPaths, s.key, budget, trackedBytes,
	)
	rawItems = append(rawItems, untrackedItems...)
	omissions = append(omissions, untrackedOms...)

	beforeFP, err := computeFenceFingerprint(gitBefore.Fingerprint, capturedUntracked, capturedTargets)
	if err != nil {
		_, _ = commitTerminal(StatusFailed, OrderingBestEffort, "", 0, omissions, nil, 0)
		return RecoveryBarrierResp{}, err
	}

	if s.testBeforeVerifyHook != nil {
		s.testBeforeVerifyHook()
	}

	// Post-capture verification against concurrent worktree mutations.
	var (
		afterFP      string
		rootDirRaced bool
	)
	if runCtx.Err() == nil && pinnedRoot.RevalidateStable() == nil {
		gitAfter, gErr := repo.ProbeRecoveryCapturePinned(runCtx, pinnedDir, limits, req.UntrackedScope)
		afterUntracked, uErr := verifyUntrackedItems(runCtx, pinnedRoot, capturedUntracked, s.key, budget)
		afterTargets, tErr := verifyProtectedTargets(runCtx, pinnedRoot, capturedTargets)
		if gErr == nil && uErr == nil && tErr == nil && pinnedRoot.RevalidateStable() == nil {
			afterFP, _ = computeFenceFingerprint(gitAfter.Fingerprint, afterUntracked, afterTargets)
			if beforeFP != "" && beforeFP == afterFP && pinnedRoot.Revalidate() != nil {
				rootDirRaced = true
			}
		}
		if tErr != nil && len(capturedTargets) > 0 {
			for _, t := range capturedTargets {
				omissions = append(omissions, BundleOmission{ItemRef: t.itemRef, Reason: OmitConcurrentChange})
			}
		}
	}

	ordering := OrderingComplete
	if beforeFP == "" || afterFP == "" {
		ordering = OrderingBestEffort
		omissions = append(omissions, BundleOmission{ItemRef: "worktree_mutation_fence", Reason: OmitUnreadable})
	} else if beforeFP != afterFP || rootDirRaced {
		ordering = OrderingRaced
		omissions = append(omissions, BundleOmission{ItemRef: "worktree_mutation_fence", Reason: OmitConcurrentChange})
	}

	// If worktree is clean and no omissions/races occurred, mark skipped without blob.
	if len(rawItems) == 0 && len(omissions) == 0 && ordering == OrderingComplete {
		return commitTerminal(StatusSkipped, OrderingComplete, beforeFP, 0, nil, nil, 0)
	}

	// Redact every item and relative path BEFORE serialization & zstd compression.
	payload := BundlePayload{Version: 1, Items: make([]BundleItem, 0, len(rawItems))}
	var capturedBytes int64
	for _, raw := range rawItems {
		if runCtx.Err() != nil {
			omissions = append(omissions, BundleOmission{ItemRef: "recovery_barrier_deadline", Reason: OmitTimeBudgetExceeded})
			ordering = OrderingBestEffort
			break
		}
		itemLimit := budget.MaxBundleBytes
		if raw.kind == ItemUntrackedFile {
			itemLimit = budget.MaxUntrackedFileBytes
		}
		if int64(len(raw.bytes)) > itemLimit {
			omissions = append(omissions, BundleOmission{ItemRef: raw.itemRef, Reason: OmitFileTooLarge})
			continue
		}
		item, redacted, err := redactItem(raw.itemRef, raw.kind, raw.bytes, raw.rawRelPath, s.key)
		if err != nil {
			_, _ = commitTerminal(StatusFailed, OrderingBestEffort, beforeFP, capturedBytes, omissions, nil, len(payload.Items))
			return RecoveryBarrierResp{}, err
		}
		totalLen := item.ProtectedLength + int64(len(item.ProtectedRelPath))
		if capturedBytes+totalLen > budget.MaxBundleBytes {
			omissions = append(omissions, BundleOmission{ItemRef: raw.itemRef, Reason: OmitBundleBudgetExceeded})
			continue
		}
		if redacted {
			omissions = append(omissions, BundleOmission{
				ItemRef:     raw.itemRef,
				Reason:      OmitSecretRedacted,
				MetadataRef: "protected_secret_digest",
			})
		}
		capturedBytes += totalLen
		payload.Items = append(payload.Items, item)
	}

	zstdBytes, err := EncodePayloadZstd(&payload)
	if err != nil {
		_, _ = commitTerminal(StatusFailed, OrderingBestEffort, beforeFP, capturedBytes, omissions, nil, len(payload.Items))
		return RecoveryBarrierResp{}, err
	}

	status := StatusComplete
	switch {
	case runCtx.Err() != nil:
		status = StatusTimedOut
	case ordering == OrderingRaced:
		status = StatusRaced
	case len(omissions) > 0 || ordering != OrderingComplete:
		status = StatusPartial
	}
	return commitTerminal(status, ordering, beforeFP, capturedBytes, omissions, zstdBytes, len(payload.Items))
}
