package recall

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

const (
	// NeedPresentationTTLUS is the 30-second presentation validity window on a RecallNeed.
	NeedPresentationTTLUS int64 = 30_000_000
	// CueSnapshotTTLUS is the 5-second TTL ceiling for published cues in ETRUN001 v4 hook-runtime-v1.json.
	CueSnapshotTTLUS int64 = 5_000_000
	// MaxPublishedCues is the maximum number of cues published in RuntimeSnapshot.RecallCues.
	MaxPublishedCues = 32
	// MaxStateAdvancesPerBatch bounds state-advancing commits per detector worker batch.
	MaxStateAdvancesPerBatch uint8 = 2
)

// EnsureStateAdvanceAllowed rejects a 3rd state advance within one worker batch.
func EnsureStateAdvanceAllowed(advances uint8) error {
	if advances >= MaxStateAdvancesPerBatch {
		return ErrStateAdvanceExceeded
	}
	return nil
}

// LedgerAction represents one atomic mutation produced by the recall detector.
type LedgerAction struct {
	NeedRecorded        *model.RecallNeed
	PresentationAttempt *PresentationAttemptEvent
	RetirementReason    *string
}

// DetectCurrentContext evaluates the 3 trigger families in strict priority order:
//  1. ProspectiveObligation (match==True && suppress==False && resolve==False, scope match, readable)
//  2. RuntimeAnomaly (previous Passed -> current Failed)
//  3. ExplicitOrRecovery (Compact && continuation_candidate && (open_loops || active_attempts))
func DetectCurrentContext(
	ctx context.Context,
	r *store.ReadTx,
	cur CurrentContext,
	index *TriggerIndex,
	checker SourceReadabilityChecker,
	nowUS int64,
) (*LedgerAction, error) {
	cp := cur.Checkpoint
	if nowUS < 0 ||
		cp.Validate() != nil ||
		len(cp.CaptureGapRefs) > 0 ||
		len(cp.CaptureOutageRefs) > 0 ||
		cp.VerifierState == model.VerifierInconclusive {
		return nil, nil
	}

	boundaryRef := cp.StableKey()
	var existing []*model.RecallNeed
	for i := range cur.Needs {
		if cur.Needs[i].EpisodeRevisionID == cur.Episode.RevisionID &&
			cur.Needs[i].BoundaryEventRef == boundaryRef {
			existing = append(existing, &cur.Needs[i])
		}
	}
	if len(existing) > 1 {
		return nil, ErrStoreCorrupt
	}

	anchor := cur.Anchor()
	conditions := index.Evaluate(cp.ConstraintState(), nil)

	// Check if an existing ProspectiveObligation need has resolved or been suppressed.
	if len(existing) == 1 && existing[0].TriggerFamily == model.TriggerProspectiveObligation {
		var terminal *model.RecallObligationState
		for _, cond := range conditions {
			if !containsHash32(existing[0].MatchedContractIDs, cond.FutureCueContractID) {
				continue
			}
			if cond.ResolveTruth == model.TruthTrue {
				st := model.RecallObligationResolved
				terminal = &st
			} else if cond.SuppressTruth == model.TruthTrue && (terminal == nil || *terminal != model.RecallObligationResolved) {
				st := model.RecallObligationCanceled
				terminal = &st
			}
		}
		if terminal != nil {
			succ, err := TerminalNeedSuccessor(*existing[0], *terminal)
			if err != nil {
				return nil, err
			}
			reason := string(*terminal)
			return &LedgerAction{NeedRecorded: &succ, RetirementReason: &reason}, nil
		}
	}

	// Family 1: ProspectiveObligation
	var matchedContracts []model.FutureCueContract
	for _, cond := range conditions {
		if cond.MatchTruth == model.TruthTrue &&
			cond.SuppressTruth == model.TruthFalse &&
			cond.ResolveTruth == model.TruthFalse {
			entry, ok := index.Entry(cond.FutureCueContractID)
			if ok && ScopeMatches(entry.Scope, anchor) && entry.SourceCurrentlyReadable(ctx, r, checker, nowUS) {
				matchedContracts = append(matchedContracts, entry.Contract)
			}
		}
	}
	slices.SortFunc(matchedContracts, func(a, b model.FutureCueContract) int {
		return bytes.Compare(a.FutureCueContractID[:], b.FutureCueContractID[:])
	})

	// Family 2: RuntimeAnomaly
	isAnomaly := RuntimeAnomaly(cur.PreviousCheckpoint, cp)

	// Family 3: ExplicitOrRecovery
	isExplicit := cp.CreatedReason == model.CheckpointCompact &&
		cp.ContinuationCandidate &&
		(len(cp.OpenLoops) > 0 || len(cp.ActiveAttemptIDs) > 0)

	var family model.TriggerFamily
	switch {
	case len(matchedContracts) > 0:
		family = model.TriggerProspectiveObligation
	case isAnomaly:
		family = model.TriggerRuntimeAnomaly
	case isExplicit:
		family = model.TriggerExplicitOrRecovery
	default:
		return nil, nil
	}

	sourceRevs := make([]model.RevisionID, 0, len(matchedContracts)+1)
	normRefs := make([]string, 0, len(matchedContracts))
	contractIDs := make([][32]byte, 0, len(matchedContracts))
	for _, c := range matchedContracts {
		sourceRevs = append(sourceRevs, c.SourceRevisionID)
		normRefs = append(normRefs, c.SourceRevisionID.String())
		contractIDs = append(contractIDs, c.FutureCueContractID)
	}
	sourceRevs = append(sourceRevs, cur.Episode.RevisionID)
	slices.Sort(sourceRevs)
	sourceRevs = slices.Compact(sourceRevs)
	slices.Sort(normRefs)
	normRefs = slices.Compact(normRefs)

	epRev := cur.Episode.RevisionID
	plan := model.RecallPlan{
		Reason:                      string(family),
		NormativeConstraintRefs:     codec.NonNilSlice[string](normRefs),
		RelevantEpisodeRevision:     &epRev,
		ApplicableProcedureRevision: nil,
		OpenLoops:                   sortedUniqueStrings(cp.OpenLoops),
		StaleDeliveredObjects:       codec.NonNilSlice[string]{},
		SupportingEvidenceRefs:      sortedUniqueStrings(cp.VerifierRefs),
	}
	if plan.Validate() != nil {
		return nil, nil
	}

	var current *model.RecallNeed
	if len(existing) == 1 {
		current = existing[0]
		if current.ObligationState != model.RecallObligationActive ||
			(current.DeliveryState != model.RecallDeliveryDetected &&
				current.DeliveryState != model.RecallDeliveryScheduled &&
				current.DeliveryState != model.RecallDeliveryFailedPreEmit) {
			return nil, nil
		}
	}

	need := model.RecallNeed{
		RecallNeedID:            model.NewRecallNeedID(),
		RevisionID:              model.NewRevisionID(),
		TriggerFamily:           family,
		SourceRevisionIDs:       codec.NonNilSlice[model.RevisionID](sourceRevs),
		MatchedContractIDs:      codec.NonNilSlice[[32]byte](contractIDs),
		SessionID:               anchor.SessionID,
		ExecutionLaneID:         anchor.ExecutionLaneID,
		TaskID:                  anchor.TaskID,
		WorkstreamID:            anchor.WorkstreamID,
		EpisodeRevisionID:       anchor.EpisodeRevisionID,
		RepositoryID:            anchor.RepositoryID,
		WorktreeID:              anchor.WorktreeID,
		BoundaryEventRef:        boundaryRef,
		TriggerState:            cur.TriggerState(),
		SourceWatermark:         cp.SourceWatermark,
		RecallPlan:              plan,
		DeliveryState:           model.RecallDeliveryDetected,
		AgentResponse:           model.RecallResponseNotRetrieved,
		ObligationState:         model.RecallObligationActive,
		CreatedAtUS:             nowUS,
		PresentationExpiresAtUS: nowUS + NeedPresentationTTLUS,
	}
	if current != nil {
		need.RecallNeedID = current.RecallNeedID
		parent := current.RevisionID
		need.ParentRevisionID = &parent
		need.DeliveryState = current.DeliveryState
		need.AgentResponse = current.AgentResponse
		need.CreatedAtUS = current.CreatedAtUS
		need.PresentationExpiresAtUS = current.PresentationExpiresAtUS
		need.ObligationExpiresAtUS = current.ObligationExpiresAtUS
		need.ActivePresentationAttemptID = current.ActivePresentationAttemptID
		need.ActiveRetrievalRequestID = current.ActiveRetrievalRequestID
	}
	if err := need.Seal(); err != nil {
		return nil, err
	}
	if current != nil && current.RecallNeedHash == need.RecallNeedHash {
		return nil, nil
	}
	return &LedgerAction{NeedRecorded: &need}, nil
}

// WorkerConfig configures the background 3-trigger-family recall detector worker.
type WorkerConfig struct {
	Store          *store.Store
	DataDir        string
	Runtime        *hostwire.RuntimeSnapshot
	Clock          func() int64
	BlockedRepos   BlockedRepoChecker
	SourceReadable SourceReadabilityChecker
	// PublishHook overrides writing RuntimeSnapshot to disk when non-nil (for daemon integration).
	PublishHook func(next *hostwire.RuntimeSnapshot) error
}

// Worker runs the 3-trigger-family recall detector and publishes sealed cues to
// ETRUN001 v4 `runtime/hook-runtime-v1.json` via internal/hostwire.
type Worker struct {
	store          *store.Store
	dataDir        string
	snapshotPath   string
	clock          func() int64
	blockedRepos   BlockedRepoChecker
	sourceReadable SourceReadabilityChecker
	publishHook    func(next *hostwire.RuntimeSnapshot) error

	mu      sync.Mutex
	runtime *hostwire.RuntimeSnapshot
}

func NewWorker(cfg WorkerConfig) (*Worker, error) {
	if cfg.Store == nil || cfg.Runtime == nil {
		return nil, ErrInvalidInput
	}
	if err := cfg.Runtime.Validate(); err != nil {
		return nil, ErrInvalidInput
	}
	dataDir := cfg.DataDir
	if dataDir == "" {
		var err error
		dataDir, err = cfg.Runtime.DataDir()
		if err != nil {
			return nil, ErrInvalidInput
		}
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().UnixMicro() }
	}
	blocked := cfg.BlockedRepos
	if blocked == nil {
		blocked = DefaultBlockedRepoChecker{}
	}
	readable := cfg.SourceReadable
	if readable == nil {
		readable = DefaultSourceReadabilityChecker{}
	}
	cp := cloneRuntimeSnapshot(cfg.Runtime)
	return &Worker{
		store:          cfg.Store,
		dataDir:        dataDir,
		snapshotPath:   hostwire.SnapshotPath(dataDir),
		clock:          clock,
		blockedRepos:   blocked,
		sourceReadable: readable,
		publishHook:    cfg.PublishHook,
		runtime:        cp,
	}, nil
}

// RuntimeSnapshot returns a safe deep copy of the worker's currently published RuntimeSnapshot.
func (w *Worker) RuntimeSnapshot() *hostwire.RuntimeSnapshot {
	w.mu.Lock()
	defer w.mu.Unlock()
	return cloneRuntimeSnapshot(w.runtime)
}

// Start launches the background recall worker goroutine.
// It runs an initial pass with abandonClaims=true (cleaning orphaned ClaimedForBoundary
// attempts from prior runs), then wakes whenever notify fires until ctx is canceled or notify closes.
func (w *Worker) Start(ctx context.Context, notify <-chan struct{}) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		startup := true
		for {
			if err := w.ProcessBatch(ctx, startup); err != nil && ctx.Err() == nil {
				// Retry once on transient error (matching detector.rs:284-305).
				_ = w.ProcessBatch(ctx, startup)
			}
			startup = false
			if notify == nil {
				<-ctx.Done()
				return
			}
			select {
			case <-ctx.Done():
				return
			case _, ok := <-notify:
				if !ok {
					return
				}
			}
		}
	}()
	return done
}

// ProcessBatch evaluates all active contexts, advances up to 2 state batches,
// cleans up expired/orphaned claims, and publishes up to 32 sealed cues to
// ETRUN001 v4 `runtime/hook-runtime-v1.json`.
func (w *Worker) ProcessBatch(ctx context.Context, abandonClaims bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	var stateAdvances uint8
	var staleRetries uint8
	const maxStaleRetries uint8 = 2
	for {
		nowUS := w.clock()
		var actions []LedgerAction

		err := w.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			contexts, err := loadCurrentContexts(rx, 0)
			if err != nil {
				return err
			}
			index, err := LoadTriggerIndex(rx)
			if err != nil {
				return err
			}
			ctxClosures, _, repoIDs, err := collectContextRepoIDs(ctx, rx, contexts, false)
			if err != nil {
				return err
			}
			blocked, err := w.blockedRepos.BlockedRepositories(ctx, rx, repoIDs)
			if err != nil {
				return err
			}

			for i, cur := range contexts {
				if ctxClosures[i].hasBlocked(blocked) {
					continue
				}
				terminalized := false
				for _, need := range cur.Needs {
					val, err := CurrentNeedValidity(cur, need, index, nowUS)
					if err != nil {
						return err
					}
					switch val.Kind {
					case ValidityTerminal:
						succ, err := TerminalNeedSuccessor(need, val.TerminalState)
						if err != nil {
							return err
						}
						reason := string(val.TerminalState)
						actions = append(actions, LedgerAction{NeedRecorded: &succ, RetirementReason: &reason})
						terminalized = true
						continue
					case ValidityUnavailable:
						continue
					}

					// Refresh expired unclaimed need (+30s TTL).
					if need.PresentationExpiresAtUS <= nowUS &&
						need.ActivePresentationAttemptID == nil &&
						(need.DeliveryState == model.RecallDeliveryDetected ||
							need.DeliveryState == model.RecallDeliveryScheduled ||
							need.DeliveryState == model.RecallDeliveryFailedPreEmit) {
						succ := need
						parent := need.RevisionID
						succ.ParentRevisionID = &parent
						succ.RevisionID = model.NewRevisionID()
						succ.PresentationExpiresAtUS = nowUS + NeedPresentationTTLUS
						if err := succ.Seal(); err != nil {
							return err
						}
						actions = append(actions, LedgerAction{NeedRecorded: &succ})
						terminalized = true
						continue
					}

					// Startup or timeout cleanup of orphaned ClaimedForBoundary attempts.
					if need.DeliveryState == model.RecallDeliveryClaimedForBoundary &&
						(abandonClaims || need.PresentationExpiresAtUS <= nowUS) &&
						need.ActivePresentationAttemptID != nil {
						actions = append(actions, LedgerAction{
							PresentationAttempt: &PresentationAttemptEvent{
								PresentationAttemptID: *need.ActivePresentationAttemptID,
								RecallNeedID:          need.RecallNeedID,
								RecallNeedHash:        need.RecallNeedHash,
								BoundaryEventRef:      need.BoundaryEventRef,
								State:                 ipc.PresentationPresentationUnknown,
								OccurredAtUS:          nowUS,
							},
						})
					}
				}

				if !terminalized {
					act, err := DetectCurrentContext(ctx, rx, cur, index, w.sourceReadable, nowUS)
					if err != nil {
						return err
					}
					if act != nil {
						actions = append(actions, *act)
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}

		if len(actions) > 0 {
			if err := EnsureStateAdvanceAllowed(stateAdvances); err != nil {
				return err
			}
			committed, err := w.commitActions(ctx, actions, nowUS)
			if err != nil {
				return err
			}
			if committed == 0 {
				staleRetries++
				if staleRetries > maxStaleRetries {
					return ErrStateAdvanceExceeded
				}
				continue
			}
			stateAdvances++
			continue
		}

		return w.publishCuesLocked(ctx, nowUS)
	}
}

func (w *Worker) commitActions(ctx context.Context, actions []LedgerAction, nowUS int64) (int, error) {
	committed := 0
	err := w.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		committed = 0
		for _, act := range actions {
			if act.NeedRecorded != nil {
				didCommit, err := persistRecallNeedTx(tx, *act.NeedRecorded, act.RetirementReason, nowUS)
				if err != nil {
					return err
				}
				if didCommit {
					committed++
				}
			}
			if act.PresentationAttempt != nil {
				didCommit, err := abandonOrphanPresentationAttemptTx(tx, *act.PresentationAttempt)
				if err != nil {
					return err
				}
				if didCommit {
					committed++
				}
			}
		}
		return nil
	})
	return committed, err
}

func (w *Worker) publishCuesLocked(ctx context.Context, nowUS int64) error {
	var cues []hostwire.RecallCueSnapshot
	err := w.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if w.runtime.RecallCueGate != hostwire.RecallCueGateActive {
			return nil
		}
		manifest := w.runtime.RecallCueAdapterManifestID
		if manifest == "" {
			return ErrStoreCorrupt
		}
		contexts, err := loadCurrentContexts(rx, 0)
		if err != nil {
			return err
		}
		if len(contexts) == 0 {
			return nil
		}
		index, err := LoadTriggerIndex(rx)
		if err != nil {
			return err
		}
		ctxClosures, needClosures, repoIDs, err := collectContextRepoIDs(ctx, rx, contexts, true)
		if err != nil {
			return err
		}
		blocked, err := w.blockedRepos.BlockedRepositories(ctx, rx, repoIDs)
		if err != nil {
			return err
		}

		var reusableCues []hostwire.RecallCueSnapshot
		var freshCues []hostwire.RecallCueSnapshot
		priorCount := len(w.runtime.RecallCues)

		for i, cur := range contexts {
			if len(reusableCues) >= MaxPublishedCues ||
				(priorCount == 0 && len(freshCues) >= MaxPublishedCues) {
				break
			}
			if ctxClosures[i].hasBlocked(blocked) {
				continue
			}
			if !slices.Contains(cur.Lane.AdapterManifestIDs, manifest) {
				continue
			}
			for _, need := range cur.Needs {
				if needClosures[need.RecallNeedID].hasBlocked(blocked) {
					continue
				}
				if need.ObligationState != model.RecallObligationActive ||
					need.EpisodeRevisionID != cur.Episode.RevisionID ||
					need.PresentationExpiresAtUS <= nowUS ||
					need.ActivePresentationAttemptID != nil ||
					(need.DeliveryState != model.RecallDeliveryDetected &&
						need.DeliveryState != model.RecallDeliveryScheduled &&
						need.DeliveryState != model.RecallDeliveryFailedPreEmit) {
					continue
				}
				if !index.SourcesCurrentlyReadable(ctx, rx, need, w.sourceReadable, nowUS) {
					continue
				}

				var reusable *hostwire.RecallCueSnapshot
				if need.DeliveryState != model.RecallDeliveryFailedPreEmit {
					for i := range w.runtime.RecallCues {
						c := w.runtime.RecallCues[i]
						if c.SessionID == cur.Lane.HostSessionID &&
							c.ExecutionLaneID == cur.Lane.ExecutionLaneID.String() &&
							c.RecallNeedHash == hostwire.Digest32(need.RecallNeedHash) &&
							c.ExpiresAtUs > nowUS {
							cp := c
							reusable = &cp
							break
						}
					}
				}
				if reusable != nil {
					if len(reusableCues) < MaxPublishedCues {
						reusableCues = append(reusableCues, *reusable)
					}
					continue
				}
				if len(freshCues) >= MaxPublishedCues {
					continue
				}

				expiresAt := need.PresentationExpiresAtUS
				if capExp := nowUS + CueSnapshotTTLUS; capExp < expiresAt {
					expiresAt = capExp
				}
				cue := hostwire.RecallCueSnapshot{
					SessionID:             cur.Lane.HostSessionID,
					ExecutionLaneID:       cur.Lane.ExecutionLaneID.String(),
					HostLaneKey:           cur.Lane.HostLaneKey,
					AdapterManifestID:     manifest,
					RuntimeGeneration:     w.runtime.Generation,
					RecallNeedHash:        hostwire.Digest32(need.RecallNeedHash),
					PresentationAttemptID: model.NewPresentationAttemptID().String(),
					ExpiresAtUs:           expiresAt,
				}
				cue.Seal()
				if !cue.Validate() {
					return ErrStoreCorrupt
				}
				freshCues = append(freshCues, cue)
			}
		}
		cues = append(cues, reusableCues...)
		if rem := MaxPublishedCues - len(cues); rem > 0 {
			if len(freshCues) > rem {
				freshCues = freshCues[:rem]
			}
			cues = append(cues, freshCues...)
		}
		return nil
	})
	if err != nil {
		return err
	}

	slices.SortFunc(cues, func(a, b hostwire.RecallCueSnapshot) int {
		if c := cmp.Compare(a.SessionID, b.SessionID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ExecutionLaneID, b.ExecutionLaneID); c != 0 {
			return c
		}
		return cmp.Compare(a.PresentationAttemptID, b.PresentationAttemptID)
	})
	if len(cues) > MaxPublishedCues {
		return ErrInvalidInput
	}

	if slices.Equal(w.runtime.RecallCues, cues) {
		return nil
	}
	next := cloneRuntimeSnapshot(w.runtime)
	next.RecallCues = cues
	if w.publishHook != nil {
		if err := w.publishHook(next); err != nil {
			return err
		}
	} else {
		if err := next.Publish(w.snapshotPath); err != nil {
			return err
		}
	}
	// Only update in-memory runtime snapshot AFTER publish succeeds!
	w.runtime = next
	return nil
}

func isUnclaimedDeliveryState(st model.RecallDeliveryState) bool {
	return st == model.RecallDeliveryDetected ||
		st == model.RecallDeliveryScheduled ||
		st == model.RecallDeliveryFailedPreEmit
}

func isEpisodeCurrentOpenTx(r *store.ReadTx, epRevID model.RevisionID) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT 1 FROM work_episodes
		WHERE revision_id = ? AND is_current = 1 AND lifecycle_status = 'open'
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, epRevID.String())
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func hasActiveNeedForBoundaryTx(
	r *store.ReadTx,
	sessionID string,
	laneID model.ExecutionLaneID,
	epRevID model.RevisionID,
	boundaryRef string,
) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM recall_needs
		WHERE session_id = ?
		  AND execution_lane_id = ?
		  AND episode_revision_id = ?
		  AND obligation_state = 'active'
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)
	stmt.BindText(2, laneID.String())
	stmt.BindText(3, epRevID.String())
	for stmt.Step() {
		var existing model.RecallNeed
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &existing); err != nil {
			return false, ErrStoreCorrupt
		}
		if existing.ObligationState == model.RecallObligationActive && existing.BoundaryEventRef == boundaryRef {
			return true, nil
		}
	}
	return false, stmt.Err()
}

func persistRecallNeedTx(tx *store.Tx, need model.RecallNeed, retirementReason *string, nowUS int64) (bool, error) {
	row, err := tx.GetRecallNeed(need.RecallNeedID.String())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	exists := err == nil && row != nil

	var toWrite model.RecallNeed

	if need.ObligationState != model.RecallObligationActive || retirementReason != nil {
		// Terminal retirement: re-read live state so concurrent SearchDue/CueService
		// mutations are preserved and already-terminal rows are never overwritten.
		if need.ObligationState == model.RecallObligationActive {
			return false, ErrInvalidInput
		}
		if !exists {
			return false, nil
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return false, ErrStoreCorrupt
		}
		if row.ObligationState != string(model.RecallObligationActive) || live.ObligationState != model.RecallObligationActive {
			return false, nil
		}
		succ, err := TerminalNeedSuccessor(live, need.ObligationState)
		if err != nil {
			return false, err
		}
		toWrite = succ
		if retirementReason == nil {
			reason := string(need.ObligationState)
			retirementReason = &reason
		}
	} else if need.ParentRevisionID != nil {
		// Active need update or TTL refresh: re-read live state, never resurrect terminal
		// rows, abort if CueService already claimed the cue or the episode was superseded,
		// and preserve concurrent SearchDue/CueService fields and revision lineage.
		if !exists {
			return false, nil
		}
		var live model.RecallNeed
		if err := json.Unmarshal([]byte(row.PayloadJSON), &live); err != nil {
			return false, ErrStoreCorrupt
		}
		if row.ObligationState != string(model.RecallObligationActive) || live.ObligationState != model.RecallObligationActive {
			return false, nil
		}
		epCurrent, err := isEpisodeCurrentOpenTx(tx.ReadTx, need.EpisodeRevisionID)
		if err != nil {
			return false, err
		}
		if !epCurrent {
			return false, nil
		}
		if live.ActivePresentationAttemptID != nil || !isUnclaimedDeliveryState(live.DeliveryState) ||
			row.ActivePresentationAttemptID != nil || !isUnclaimedDeliveryState(model.RecallDeliveryState(row.DeliveryState)) {
			return false, nil
		}
		if need.RecallNeedHash == live.RecallNeedHash {
			// Pure TTL refresh: skip if another writer already extended TTL past nowUS.
			if live.PresentationExpiresAtUS > nowUS {
				return false, nil
			}
			succ := live
			parent := live.RevisionID
			succ.ParentRevisionID = &parent
			succ.RevisionID = model.NewRevisionID()
			succ.PresentationExpiresAtUS = need.PresentationExpiresAtUS
			if err := succ.Seal(); err != nil {
				return false, err
			}
			toWrite = succ
		} else {
			// Content/contract revision update: merge live delivery/retrieval state and lineage.
			succ := need
			parent := live.RevisionID
			succ.ParentRevisionID = &parent
			if succ.RevisionID == live.RevisionID {
				succ.RevisionID = model.NewRevisionID()
			}
			succ.DeliveryState = live.DeliveryState
			succ.ActivePresentationAttemptID = live.ActivePresentationAttemptID
			succ.AgentResponse = live.AgentResponse
			succ.ActiveRetrievalRequestID = live.ActiveRetrievalRequestID
			succ.CreatedAtUS = live.CreatedAtUS
			succ.PresentationExpiresAtUS = live.PresentationExpiresAtUS
			succ.ObligationExpiresAtUS = live.ObligationExpiresAtUS
			if err := succ.Seal(); err != nil {
				return false, err
			}
			toWrite = succ
		}
	} else {
		// Brand-new active need: never collide with an existing need or dead/superseded episode.
		if exists {
			return false, nil
		}
		epCurrent, err := isEpisodeCurrentOpenTx(tx.ReadTx, need.EpisodeRevisionID)
		if err != nil {
			return false, err
		}
		if !epCurrent {
			return false, nil
		}
		dup, err := hasActiveNeedForBoundaryTx(tx.ReadTx, need.SessionID, need.ExecutionLaneID, need.EpisodeRevisionID, need.BoundaryEventRef)
		if err != nil {
			return false, err
		}
		if dup {
			return false, nil
		}
		toWrite = need
	}

	if err := toWrite.Validate(); err != nil {
		return false, err
	}
	raw, err := json.Marshal(toWrite)
	if err != nil {
		return false, err
	}
	var repoStr, wtStr, attStr *string
	if toWrite.RepositoryID != nil {
		v := toWrite.RepositoryID.String()
		repoStr = &v
	}
	if toWrite.WorktreeID != nil {
		v := toWrite.WorktreeID.String()
		wtStr = &v
	}
	if toWrite.ActivePresentationAttemptID != nil {
		v := toWrite.ActivePresentationAttemptID.String()
		attStr = &v
	}
	if err := tx.UpsertRecallNeed(store.RecallNeed{
		RecallNeedID:                toWrite.RecallNeedID.String(),
		RevisionID:                  toWrite.RevisionID.String(),
		SessionID:                   toWrite.SessionID,
		ExecutionLaneID:             toWrite.ExecutionLaneID.String(),
		TaskID:                      toWrite.TaskID.String(),
		WorkstreamID:                toWrite.WorkstreamID.String(),
		EpisodeRevisionID:           toWrite.EpisodeRevisionID.String(),
		RepositoryID:                repoStr,
		WorktreeID:                  wtStr,
		ObligationState:             string(toWrite.ObligationState),
		DeliveryState:               string(toWrite.DeliveryState),
		AgentResponse:               string(toWrite.AgentResponse),
		ActivePresentationAttemptID: attStr,
		ActiveRetrievalRequestID:    toWrite.ActiveRetrievalRequestID,
		PayloadJSON:                 string(raw),
	}); err != nil {
		return false, err
	}
	_, err = tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
		RecallNeedID:     toWrite.RecallNeedID.String(),
		EventKind:        "need_recorded",
		RetirementReason: retirementReason,
		OccurredAtUS:     nowUS,
		PayloadJSON:      string(raw),
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

func abandonOrphanPresentationAttemptTx(tx *store.Tx, ev PresentationAttemptEvent) (bool, error) {
	if ev.State != ipc.PresentationPresentationUnknown {
		return false, ErrInvalidInput
	}
	row, err := tx.GetRecallNeed(ev.RecallNeedID.String())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	var need model.RecallNeed
	if err := json.Unmarshal([]byte(row.PayloadJSON), &need); err != nil {
		return false, ErrStoreCorrupt
	}
	// Only abandon if still active, episode is still current/open, and still holding
	// this exact ClaimedForBoundary attempt.
	if row.ObligationState != string(model.RecallObligationActive) ||
		need.ObligationState != model.RecallObligationActive ||
		need.RecallNeedHash != ev.RecallNeedHash ||
		row.DeliveryState != string(model.RecallDeliveryClaimedForBoundary) ||
		need.DeliveryState != model.RecallDeliveryClaimedForBoundary ||
		need.ActivePresentationAttemptID == nil ||
		*need.ActivePresentationAttemptID != ev.PresentationAttemptID {
		return false, nil
	}
	epCurrent, err := isEpisodeCurrentOpenTx(tx.ReadTx, need.EpisodeRevisionID)
	if err != nil {
		return false, err
	}
	if !epCurrent {
		return false, nil
	}
	if err := applyPresentationAttemptTx(tx, ev); err != nil {
		return false, err
	}
	return true, nil
}

func applyPresentationAttemptTx(tx *store.Tx, ev PresentationAttemptEvent) error {
	row, err := tx.GetRecallNeed(ev.RecallNeedID.String())
	if err != nil {
		return err
	}
	var need model.RecallNeed
	if err := json.Unmarshal([]byte(row.PayloadJSON), &need); err != nil {
		return ErrStoreCorrupt
	}
	if row.ObligationState != string(model.RecallObligationActive) ||
		need.ObligationState != model.RecallObligationActive ||
		need.RecallNeedHash != ev.RecallNeedHash {
		return ErrStore
	}
	attID := ev.PresentationAttemptID
	switch ev.State {
	case ipc.PresentationClaimedForBoundary:
		if need.ActivePresentationAttemptID != nil || !isUnclaimedDeliveryState(need.DeliveryState) {
			return ErrStore
		}
		need.DeliveryState = model.RecallDeliveryClaimedForBoundary
		need.ActivePresentationAttemptID = &attID
	case ipc.PresentationEmitted:
		if need.DeliveryState != model.RecallDeliveryClaimedForBoundary ||
			need.ActivePresentationAttemptID == nil ||
			*need.ActivePresentationAttemptID != attID {
			return ErrStore
		}
		need.DeliveryState = model.RecallDeliveryEmitted
		need.ActivePresentationAttemptID = &attID
	case ipc.PresentationHostPresented:
		if need.DeliveryState != model.RecallDeliveryClaimedForBoundary ||
			need.ActivePresentationAttemptID == nil ||
			*need.ActivePresentationAttemptID != attID {
			return ErrStore
		}
		need.DeliveryState = model.RecallDeliveryHostPresented
		need.ActivePresentationAttemptID = &attID
	case ipc.PresentationPresentationUnknown:
		if (need.DeliveryState != model.RecallDeliveryClaimedForBoundary &&
			need.DeliveryState != model.RecallDeliveryEmitted) ||
			need.ActivePresentationAttemptID == nil ||
			*need.ActivePresentationAttemptID != attID {
			return ErrStore
		}
		need.DeliveryState = model.RecallDeliveryPresentationUnknown
		need.ActivePresentationAttemptID = &attID
	case ipc.PresentationFailedPreEmit:
		if need.DeliveryState != model.RecallDeliveryClaimedForBoundary ||
			need.ActivePresentationAttemptID == nil ||
			*need.ActivePresentationAttemptID != attID {
			return ErrStore
		}
		need.DeliveryState = model.RecallDeliveryFailedPreEmit
		need.ActivePresentationAttemptID = nil
	default:
		return ErrInvalidInput
	}
	if err := need.Validate(); err != nil {
		return err
	}
	evJSON, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := tx.AppendRecallLedgerEvent(store.RecallLedgerEvent{
		RecallNeedID: ev.RecallNeedID.String(),
		EventKind:    "presentation_attempt",
		OccurredAtUS: ev.OccurredAtUS,
		PayloadJSON:  string(evJSON),
	}); err != nil {
		return err
	}
	needJSON, err := json.Marshal(need)
	if err != nil {
		return err
	}
	var attStr *string
	if need.ActivePresentationAttemptID != nil {
		v := need.ActivePresentationAttemptID.String()
		attStr = &v
	}
	updatedRow := *row
	updatedRow.DeliveryState = string(need.DeliveryState)
	updatedRow.ActivePresentationAttemptID = attStr
	updatedRow.UpdatedSeq = 0
	updatedRow.PayloadJSON = string(needJSON)
	return tx.UpsertRecallNeed(updatedRow)
}

func collectContextRepoIDs(
	ctx context.Context,
	r *store.ReadTx,
	contexts []CurrentContext,
	includeNeeds bool,
) ([]controllingRepoClosure, map[model.RecallNeedID]controllingRepoClosure, []model.RepositoryID, error) {
	ctxClosures := make([]controllingRepoClosure, len(contexts))
	var needClosures map[model.RecallNeedID]controllingRepoClosure
	if includeNeeds {
		needClosures = make(map[model.RecallNeedID]controllingRepoClosure)
	}
	seen := make(map[model.RepositoryID]struct{})
	addRepos := func(cl controllingRepoClosure) {
		for id := range cl.Repos {
			seen[id] = struct{}{}
		}
	}
	for i := range contexts {
		cur := &contexts[i]
		cl, err := resolveContextAndNeedControllingRepos(ctx, r, cur, nil)
		if err != nil {
			return nil, nil, nil, err
		}
		ctxClosures[i] = cl
		addRepos(cl)
		if includeNeeds {
			for j := range cur.Needs {
				need := &cur.Needs[j]
				ncl, err := resolveContextAndNeedControllingRepos(ctx, r, cur, need)
				if err != nil {
					return nil, nil, nil, err
				}
				needClosures[need.RecallNeedID] = ncl
				addRepos(ncl)
			}
		}
	}
	out := make([]model.RepositoryID, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return ctxClosures, needClosures, out, nil
}

func containsHash32(list [][32]byte, target [32]byte) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func cloneRuntimeSnapshot(s *hostwire.RuntimeSnapshot) *hostwire.RuntimeSnapshot {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.RecallCues) > 0 {
		cp.RecallCues = slices.Clone(s.RecallCues)
	} else {
		cp.RecallCues = nil
	}
	return &cp
}
