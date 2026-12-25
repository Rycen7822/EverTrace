package recall

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// CueService is the frozen cross-package interface defined in Go v2 Plan 03 §5.1.
type CueService interface {
	Authorize(ctx context.Context, req CueAuthorizeRequest) (CueAuthorizeResult, error)
	RecordOutcome(ctx context.Context, req CueOutcomeRequest) (CueOutcomeResult, error)
}

type CueAuthorizeRequest struct {
	Snapshot model.RecallCueSnapshot
}

type CueAuthorizeResult struct {
	Status ipc.RecallCueStatus
}

type CueOutcomeRequest struct {
	Snapshot model.RecallCueSnapshot
	Outcome  ipc.PresentationAttemptState
}

type CueOutcomeResult struct {
	Status ipc.RecallCueStatus
}

// CueServiceConfig configures a SQLite-backed Recall CueService.
type CueServiceConfig struct {
	Store             *store.Store
	Gate              hostwire.RecallCueGateMode
	AdapterManifestID string
	RuntimeGeneration uint64
	DataDir           string
	SnapshotPath      string // optional override; defaults to hostwire.SnapshotPath(DataDir)
	Clock             func() int64
	BlockedRepos      BlockedRepoChecker
	SourceReadable    SourceReadabilityChecker
}

// Service implements CueService: validates published ETRUN001 v4 snapshot membership
// and executes atomic ClaimedForBoundary / [Emitted, PresentationUnknown] transitions.
type Service struct {
	store             *store.Store
	gate              hostwire.RecallCueGateMode
	adapterManifestID string
	runtimeGeneration uint64
	snapshotPath      string
	clock             func() int64
	blockedRepos      BlockedRepoChecker
	sourceReadable    SourceReadabilityChecker
}

var _ CueService = (*Service)(nil)

func NewCueService(cfg CueServiceConfig) *Service {
	snapPath := cfg.SnapshotPath
	if snapPath == "" && cfg.DataDir != "" {
		snapPath = hostwire.SnapshotPath(cfg.DataDir)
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
	return &Service{
		store:             cfg.Store,
		gate:              cfg.Gate,
		adapterManifestID: cfg.AdapterManifestID,
		runtimeGeneration: cfg.RuntimeGeneration,
		snapshotPath:      snapPath,
		clock:             clock,
		blockedRepos:      blocked,
		sourceReadable:    readable,
	}
}

// ClaimIsPublished verifies that claim is an exact member of the published ETRUN001 v4
// RuntimeSnapshot at snapshotPath with matching runtime generation.
// A valid ETC1 checksum alone is NEVER authority without exact published membership.
func ClaimIsPublished(snapshotPath string, expectedGeneration uint64, claim model.RecallCueSnapshot) (bool, error) {
	published, err := hostwire.LoadRuntimeSnapshot(snapshotPath)
	if err != nil {
		return false, ErrStore
	}
	if published.Generation != expectedGeneration {
		return false, nil
	}
	hwClaim := ToHostwireCue(claim)
	for _, cue := range published.RecallCues {
		if cue == hwClaim {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) validClaim(claim model.RecallCueSnapshot) bool {
	return s.gate == hostwire.RecallCueGateActive &&
		claim.Validate() == nil &&
		claim.RuntimeGeneration == s.runtimeGeneration &&
		s.adapterManifestID != "" &&
		s.adapterManifestID == claim.AdapterManifestID
}

// Authorize validates claim against the published RuntimeSnapshot and atomically
// claims the matching active RecallNeed (ClaimedForBoundary) inside a serialized write tx,
// guaranteeing strictly one winner under concurrent authorization races.
func (s *Service) Authorize(ctx context.Context, req CueAuthorizeRequest) (CueAuthorizeResult, error) {
	claim := req.Snapshot
	if s.store == nil || !s.validClaim(claim) {
		return CueAuthorizeResult{}, ErrInvalidInput
	}
	published, err := ClaimIsPublished(s.snapshotPath, s.runtimeGeneration, claim)
	if err != nil {
		return CueAuthorizeResult{}, err
	}
	if !published {
		return CueAuthorizeResult{}, ErrCueNotPublished
	}
	nowUS := s.clock()
	if claim.ExpiresAtUS <= nowUS {
		return CueAuthorizeResult{}, ErrCueExpired
	}

	err = s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		contexts, err := LoadContextsForSessionNeeds(tx.ReadTx, claim.SessionID, claim.ExecutionLaneID)
		if err != nil {
			return err
		}
		index, err := LoadTriggerIndex(tx.ReadTx)
		if err != nil {
			return err
		}
		cur, need, err := selectNeed(contexts, claim, false)
		if err != nil {
			return err
		}
		if cur.Episode.RepositoryInstanceID != nil {
			blocked, err := s.blockedRepos.BlockedRepositories(ctx, tx.ReadTx, []model.RepositoryID{*cur.Episode.RepositoryInstanceID})
			if err != nil {
				return ErrStore
			}
			if len(blocked) > 0 {
				return ErrInvalidInput
			}
		}
		if !latestValid(*cur, *need, index, nowUS, claim.AdapterManifestID) {
			return ErrStore
		}
		if !index.SourcesCurrentlyReadable(ctx, tx.ReadTx, *need, s.sourceReadable, nowUS) {
			return ErrInvalidInput
		}

		return applyPresentationAttemptTx(tx, PresentationAttemptEvent{
			PresentationAttemptID: claim.PresentationAttemptID,
			RecallNeedID:          need.RecallNeedID,
			RecallNeedHash:        need.RecallNeedHash,
			BoundaryEventRef:      need.BoundaryEventRef,
			State:                 ipc.PresentationClaimedForBoundary,
			OccurredAtUS:          nowUS,
		})
	})
	if err != nil {
		return CueAuthorizeResult{}, err
	}
	return CueAuthorizeResult{Status: ipc.RecallCueStatusAuthorized}, nil
}

// RecordOutcome records the hook delivery outcome for a previously authorized cue.
// When Outcome == Emitted, it ATOMICALLY commits BOTH [Emitted, PresentationUnknown]
// inside a single write transaction so idempotent replay matches the first outcome
// (Emitted) while preventing repeated re-emission of the same cue.
func (s *Service) RecordOutcome(ctx context.Context, req CueOutcomeRequest) (CueOutcomeResult, error) {
	claim := req.Snapshot
	if s.store == nil || !s.validClaim(claim) || !req.Outcome.IsValidHookOutcome() {
		return CueOutcomeResult{}, ErrInvalidInput
	}
	nowUS := s.clock()

	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Check idempotent replay against the first terminal/outcome event recorded
		// for this presentation_attempt_id (matching cue.rs:148-167).
		priorOutcome, foundPrior, err := findFirstOutcomeEvent(tx.ReadTx, claim.PresentationAttemptID)
		if err != nil {
			return err
		}
		if foundPrior {
			if priorOutcome.RecallNeedHash == claim.RecallNeedHash && priorOutcome.State == req.Outcome {
				return nil
			}
			return ErrStore
		}

		contexts, err := LoadContextsForSessionNeeds(tx.ReadTx, claim.SessionID, claim.ExecutionLaneID)
		if err != nil {
			return err
		}
		_, need, err := selectNeed(contexts, claim, true)
		if err != nil {
			return err
		}

		primaryEv := PresentationAttemptEvent{
			PresentationAttemptID: claim.PresentationAttemptID,
			RecallNeedID:          need.RecallNeedID,
			RecallNeedHash:        need.RecallNeedHash,
			BoundaryEventRef:      need.BoundaryEventRef,
			State:                 req.Outcome,
			OccurredAtUS:          nowUS,
		}
		if err := applyPresentationAttemptTx(tx, primaryEv); err != nil {
			return err
		}

		if req.Outcome == ipc.PresentationEmitted {
			followUp := PresentationAttemptEvent{
				PresentationAttemptID: claim.PresentationAttemptID,
				RecallNeedID:          need.RecallNeedID,
				RecallNeedHash:        need.RecallNeedHash,
				BoundaryEventRef:      need.BoundaryEventRef,
				State:                 ipc.PresentationPresentationUnknown,
				OccurredAtUS:          nowUS,
			}
			if err := applyPresentationAttemptTx(tx, followUp); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return CueOutcomeResult{}, err
	}
	return CueOutcomeResult{Status: ipc.RecallCueStatusOutcomeAccepted}, nil
}

func selectNeed(contexts []CurrentContext, claim model.RecallCueSnapshot, claimed bool) (*CurrentContext, *model.RecallNeed, error) {
	var matchedCtx *CurrentContext
	var matchedNeed *model.RecallNeed
	matches := 0

	for i := range contexts {
		cur := &contexts[i]
		if cur.Lane.HostSessionID != claim.SessionID ||
			cur.Lane.ExecutionLaneID != claim.ExecutionLaneID ||
			cur.Lane.HostLaneKey != claim.HostLaneKey {
			continue
		}
		for j := range cur.Needs {
			need := &cur.Needs[j]
			if need.RecallNeedHash != claim.RecallNeedHash ||
				need.ObligationState != model.RecallObligationActive {
				continue
			}
			var stateOK bool
			if claimed {
				stateOK = need.DeliveryState == model.RecallDeliveryClaimedForBoundary &&
					need.ActivePresentationAttemptID != nil &&
					*need.ActivePresentationAttemptID == claim.PresentationAttemptID
			} else {
				lastAtt, hasLast := cur.LastPresentationAttempts[need.RecallNeedID]
				stateOK = (need.DeliveryState == model.RecallDeliveryDetected ||
					need.DeliveryState == model.RecallDeliveryScheduled ||
					need.DeliveryState == model.RecallDeliveryFailedPreEmit) &&
					need.ActivePresentationAttemptID == nil &&
					(!hasLast || lastAtt != claim.PresentationAttemptID)
			}
			if !stateOK {
				continue
			}
			matches++
			if matches > 1 {
				return nil, nil, ErrStore
			}
			matchedCtx = cur
			matchedNeed = need
		}
	}
	if matches != 1 {
		return nil, nil, ErrStore
	}
	return matchedCtx, matchedNeed, nil
}

func latestValid(
	cur CurrentContext,
	need model.RecallNeed,
	index *TriggerIndex,
	nowUS int64,
	adapterManifestID string,
) bool {
	if need.PresentationExpiresAtUS <= nowUS ||
		!slices.Contains(cur.Lane.AdapterManifestIDs, adapterManifestID) ||
		need.BoundaryEventRef != cur.Checkpoint.StableKey() ||
		need.SourceWatermark != cur.Checkpoint.SourceWatermark ||
		need.TaskID != cur.TaskID ||
		need.WorkstreamID != cur.Workstream.WorkstreamID ||
		need.EpisodeRevisionID != cur.Episode.RevisionID ||
		need.RecallPlan.Validate() != nil {
		return false
	}
	val, err := CurrentNeedValidity(cur, need, index, nowUS)
	return err == nil && val.Kind == ValidityValid
}

func findFirstOutcomeEvent(r *store.ReadTx, attID model.PresentationAttemptID) (PresentationAttemptEvent, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM recall_ledger_events
		WHERE event_kind = 'presentation_attempt'
		ORDER BY event_seq ASC
	`)
	if err != nil {
		return PresentationAttemptEvent{}, false, err
	}
	defer stmt.Close()

	for stmt.Step() {
		var ev PresentationAttemptEvent
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ev); err != nil {
			return PresentationAttemptEvent{}, false, ErrStoreCorrupt
		}
		if ev.PresentationAttemptID != attID {
			continue
		}
		if ev.State != ipc.PresentationClaimedForBoundary {
			return ev, true, nil
		}
	}
	return PresentationAttemptEvent{}, false, stmt.Err()
}
