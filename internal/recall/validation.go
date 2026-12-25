package recall

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// DetectionAnchor uniquely identifies an active host execution boundary.
type DetectionAnchor struct {
	SessionID         string
	ExecutionLaneID   model.ExecutionLaneID
	TaskID            model.TaskID
	WorkstreamID      model.WorkstreamID
	EpisodeRevisionID model.RevisionID
	RepositoryID      *model.RepositoryID
	WorktreeID        *model.WorktreeID
}

// CheckpointRecord mirrors the serialized JSON payload stored in work_checkpoints.
type CheckpointRecord struct {
	EpisodeID                 model.WorkEpisodeID           `json:"episode_id"`
	EpisodeRevisionID         model.RevisionID              `json:"episode_revision_id"`
	SourceWatermark           uint64                        `json:"source_watermark"`
	ActiveAttemptIDs          []model.AttemptID             `json:"active_attempt_ids"`
	PhaseContract             model.PhaseContract           `json:"phase_contract"`
	OpenLoops                 []string                      `json:"open_loops"`
	VerifierState             model.CheckpointVerifierState `json:"verifier_state"`
	VerifierRefs              []string                      `json:"verifier_refs"`
	CurrentWorktreeSnapshotID *model.WorktreeSnapshotID     `json:"current_worktree_snapshot_id,omitempty"`
	CreatedReason             model.CheckpointReason        `json:"created_reason"`
	ContinuationCandidate     bool                          `json:"continuation_candidate"`
	CaptureGapRefs            []string                      `json:"capture_gap_refs,omitempty"`
	CaptureOutageRefs         []string                      `json:"capture_outage_refs,omitempty"`
	AlgorithmRevision         uint32                        `json:"algorithm_revision"`
}

func (c CheckpointRecord) StableKey() string {
	return fmt.Sprintf("%s:%d:%s:%d", c.EpisodeID, c.SourceWatermark, c.CreatedReason, c.AlgorithmRevision)
}

func (c CheckpointRecord) Validate() error {
	if err := c.EpisodeID.Validate(); err != nil {
		return err
	}
	if err := c.EpisodeRevisionID.Validate(); err != nil {
		return err
	}
	if err := c.PhaseContract.Validate(); err != nil {
		return err
	}
	if c.SourceWatermark == 0 || c.AlgorithmRevision == 0 || !c.VerifierState.Valid() {
		return ErrInvalidInput
	}
	return nil
}

// ConstraintState returns the canonical sorted ConstraintState for this checkpoint:
// {PhaseKind, VerifierState, Phase} (matching Rust ConstraintField declaration order).
func (c CheckpointRecord) ConstraintState() model.ConstraintState {
	return model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(c.PhaseContract.PhaseKind))},
			{Field: model.FieldVerifierState, Value: model.TextValue(string(c.VerifierState))},
			{Field: model.FieldPhase, Value: model.TextValue(c.PhaseContract.PhaseLabel)},
		},
	}
}

// LaneRecord represents the JSON payload in capture_lanes.lane_json.
type LaneRecord struct {
	ExecutionLaneID    model.ExecutionLaneID `json:"execution_lane_id"`
	HostSessionID      string                `json:"host_session_id"`
	HostLaneKey        string                `json:"host_lane_key"`
	Status             string                `json:"status"` // "active"
	AdapterManifestIDs []string              `json:"adapter_manifest_ids"`
	OperationIDs       []model.OperationID   `json:"operation_ids,omitempty"`
}

// WorkstreamRecord represents the JSON payload in workstreams.payload_json.
type WorkstreamRecord struct {
	WorkstreamID     model.WorkstreamID      `json:"workstream_id"`
	TaskID           model.TaskID            `json:"task_id"`
	Status           string                  `json:"status"` // "active"
	RepositoryID     *model.RepositoryID     `json:"repository_instance_id,omitempty"`
	WorktreeID       *model.WorktreeID       `json:"active_worktree_instance_id,omitempty"`
	ExecutionLaneIDs []model.ExecutionLaneID `json:"execution_lane_ids,omitempty"`
	ActiveEpisodeID  *model.WorkEpisodeID    `json:"active_episode_id,omitempty"`
}

// BindingRecord represents the JSON payload in work_bindings.payload_json.
type BindingRecord struct {
	WorkBindingRevisionID model.WorkBindingRevisionID `json:"work_binding_revision_id"`
	OperationID           model.OperationID           `json:"operation_id"`
	AssignmentStatus      string                      `json:"assignment_status"` // "resolved"
	PrimaryTaskID         *model.TaskID               `json:"task_id,omitempty"`
	PrimaryWorkstreamID   *model.WorkstreamID         `json:"workstream_id,omitempty"`
	EpisodeID             *model.WorkEpisodeID        `json:"episode_id,omitempty"`
	ScopeEffectRefs       []model.ScopeEffectID       `json:"scope_effect_refs,omitempty"`
}

// PresentationAttemptEvent is stored inside recall_ledger_events.payload_json for event_kind="presentation_attempt".
type PresentationAttemptEvent struct {
	PresentationAttemptID model.PresentationAttemptID  `json:"presentation_attempt_id"`
	RecallNeedID          model.RecallNeedID           `json:"recall_need_id"`
	RecallNeedHash        [32]byte                     `json:"recall_need_hash"`
	BoundaryEventRef      string                       `json:"boundary_event_ref"`
	State                 ipc.PresentationAttemptState `json:"state"`
	OccurredAtUS          int64                        `json:"occurred_at_us"`
}

// CurrentContext bundles all live domain records for one active execution boundary.
type CurrentContext struct {
	Frontier                 int64
	Lane                     LaneRecord
	TaskID                   model.TaskID
	Workstream               WorkstreamRecord
	Episode                  model.WorkEpisode
	Checkpoint               CheckpointRecord
	PreviousCheckpoint       *CheckpointRecord
	Binding                  BindingRecord
	Needs                    []model.RecallNeed
	LastPresentationAttempts map[model.RecallNeedID]model.PresentationAttemptID
}

func (c CurrentContext) Anchor() DetectionAnchor {
	return DetectionAnchor{
		SessionID:         c.Lane.HostSessionID,
		ExecutionLaneID:   c.Lane.ExecutionLaneID,
		TaskID:            c.TaskID,
		WorkstreamID:      c.Workstream.WorkstreamID,
		EpisodeRevisionID: c.Episode.RevisionID,
		RepositoryID:      c.Workstream.RepositoryID,
		WorktreeID:        c.Workstream.WorktreeID,
	}
}

func (c CurrentContext) TriggerState() model.RecallTriggerState {
	bindID := c.Binding.WorkBindingRevisionID
	attIDs := slices.Clone(c.Checkpoint.ActiveAttemptIDs)
	slices.Sort(attIDs)
	attIDs = slices.Compact(attIDs)
	seRefs := slices.Clone(c.Binding.ScopeEffectRefs)
	slices.Sort(seRefs)
	seRefs = slices.Compact(seRefs)
	return model.RecallTriggerState{
		PhaseKind:          c.Checkpoint.PhaseContract.PhaseKind,
		VerifierState:      c.Checkpoint.VerifierState,
		AttemptIDs:         codec.NonNilSlice[model.AttemptID](attIDs),
		WorktreeSnapshotID: c.Checkpoint.CurrentWorktreeSnapshotID,
		BindingRevisionID:  &bindID,
		ScopeEffectRefs:    codec.NonNilSlice[model.ScopeEffectID](seRefs),
	}
}

// NeedValidityKind is the tri-state result of need revalidation.
type NeedValidityKind int

const (
	ValidityValid NeedValidityKind = iota
	ValidityTerminal
	ValidityUnavailable
)

type NeedValidity struct {
	Kind          NeedValidityKind
	TerminalState model.RecallObligationState
}

// TerminalNeedSuccessor creates a sealed terminal successor of an Active RecallNeed.
func TerminalNeedSuccessor(need model.RecallNeed, state model.RecallObligationState) (model.RecallNeed, error) {
	if need.ObligationState != model.RecallObligationActive || state == model.RecallObligationActive {
		return model.RecallNeed{}, ErrInvalidInput
	}
	next := need
	parent := need.RevisionID
	next.ParentRevisionID = &parent
	next.RevisionID = model.NewRevisionID()
	next.ObligationState = state
	if err := next.Seal(); err != nil {
		return model.RecallNeed{}, err
	}
	return next, nil
}

// ScopeMatches checks whether a trigger contract scope applies to anchor.
func ScopeMatches(scope model.Scope, anchor DetectionAnchor) bool {
	switch scope.Kind {
	case model.ScopeGlobal:
		return true
	case model.ScopeTask:
		return scope.TaskID == anchor.TaskID
	case model.ScopeRepository:
		return anchor.RepositoryID != nil && *anchor.RepositoryID == scope.RepositoryID
	case model.ScopeWorktree:
		return anchor.RepositoryID != nil && *anchor.RepositoryID == scope.RepositoryID &&
			anchor.WorktreeID != nil && *anchor.WorktreeID == scope.WorktreeID
	default:
		return false
	}
}

// RuntimeAnomaly reports a typed Passed -> Failed verifier transition between checkpoints.
func RuntimeAnomaly(previous *CheckpointRecord, current CheckpointRecord) bool {
	return previous != nil &&
		previous.VerifierState == model.VerifierPassed &&
		current.VerifierState == model.VerifierFailed
}

// ValidateNeedAgainstCurrent validates an active RecallNeed against the current anchor,
// checkpoint pair, trigger state, and TriggerIndex, returning Valid, Terminal(state), or Unavailable.
func ValidateNeedAgainstCurrent(
	need model.RecallNeed,
	anchor DetectionAnchor,
	checkpoint CheckpointRecord,
	previous *CheckpointRecord,
	currentTriggerState model.RecallTriggerState,
	index *TriggerIndex,
	nowUS int64,
) (NeedValidity, error) {
	if need.Validate() != nil || need.ObligationState != model.RecallObligationActive {
		return NeedValidity{Kind: ValidityUnavailable}, nil
	}
	if need.ObligationExpiresAtUS != nil && *need.ObligationExpiresAtUS <= nowUS {
		return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationExpired}, nil
	}
	if need.SessionID != anchor.SessionID ||
		need.ExecutionLaneID != anchor.ExecutionLaneID ||
		need.TaskID != anchor.TaskID ||
		need.WorkstreamID != anchor.WorkstreamID ||
		need.EpisodeRevisionID != anchor.EpisodeRevisionID ||
		!equalRepoPtr(need.RepositoryID, anchor.RepositoryID) ||
		!equalWtPtr(need.WorktreeID, anchor.WorktreeID) ||
		need.SourceWatermark != checkpoint.SourceWatermark ||
		need.BoundaryEventRef != checkpoint.StableKey() ||
		!triggerStateEqual(need.TriggerState, currentTriggerState) {
		return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationSuperseded}, nil
	}

	var expectedContracts []model.FutureCueContract
	validTrigger := false

	switch need.TriggerFamily {
	case model.TriggerExplicitOrRecovery:
		validTrigger = checkpoint.CreatedReason == model.CheckpointCompact &&
			checkpoint.ContinuationCandidate &&
			(len(checkpoint.OpenLoops) > 0 || len(checkpoint.ActiveAttemptIDs) > 0)

	case model.TriggerRuntimeAnomaly:
		validTrigger = RuntimeAnomaly(previous, checkpoint)

	case model.TriggerProspectiveObligation:
		conditions := index.Evaluate(checkpoint.ConstraintState(), nil)
		for _, contractID := range need.MatchedContractIDs {
			var cond *CandidateCondition
			for i := range conditions {
				if conditions[i].FutureCueContractID == contractID {
					cond = &conditions[i]
					break
				}
			}
			if cond == nil {
				return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationSuperseded}, nil
			}
			if cond.ResolveTruth == model.TruthTrue {
				return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationResolved}, nil
			}
			if cond.SuppressTruth == model.TruthTrue {
				return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationCanceled}, nil
			}
			if cond.MatchTruth != model.TruthTrue ||
				cond.ResolveTruth != model.TruthFalse ||
				cond.SuppressTruth != model.TruthFalse {
				return NeedValidity{Kind: ValidityUnavailable}, nil
			}
			entry, ok := index.Entry(contractID)
			if !ok || !ScopeMatches(entry.Scope, anchor) {
				return NeedValidity{Kind: ValidityUnavailable}, nil
			}
			expectedContracts = append(expectedContracts, entry.Contract)
		}
		validTrigger = len(expectedContracts) > 0
	}

	if !validTrigger {
		return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationSuperseded}, nil
	}

	sourceRevs := make([]model.RevisionID, 0, len(expectedContracts)+1)
	normRefs := make([]string, 0, len(expectedContracts))
	for _, c := range expectedContracts {
		sourceRevs = append(sourceRevs, c.SourceRevisionID)
		normRefs = append(normRefs, c.SourceRevisionID.String())
	}
	sourceRevs = append(sourceRevs, anchor.EpisodeRevisionID)
	slices.Sort(sourceRevs)
	sourceRevs = slices.Compact(sourceRevs)
	slices.Sort(normRefs)
	normRefs = slices.Compact(normRefs)

	epRev := anchor.EpisodeRevisionID
	expectedPlan := model.RecallPlan{
		Reason:                      string(need.TriggerFamily),
		NormativeConstraintRefs:     codec.NonNilSlice[string](normRefs),
		RelevantEpisodeRevision:     &epRev,
		ApplicableProcedureRevision: nil,
		OpenLoops:                   sortedUniqueStrings(checkpoint.OpenLoops),
		StaleDeliveredObjects:       codec.NonNilSlice[string]{},
		SupportingEvidenceRefs:      sortedUniqueStrings(checkpoint.VerifierRefs),
	}
	expectedFP, err := expectedPlan.Fingerprint()
	if err != nil {
		return NeedValidity{}, err
	}
	if !slices.Equal(need.SourceRevisionIDs, sourceRevs) ||
		!recallPlanEqual(need.RecallPlan, expectedPlan) ||
		need.RecallPlanFingerprint != expectedFP {
		return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationSuperseded}, nil
	}
	return NeedValidity{Kind: ValidityValid}, nil
}

// CurrentNeedValidity validates a RecallNeed against an already-loaded CurrentContext.
func CurrentNeedValidity(ctx CurrentContext, need model.RecallNeed, index *TriggerIndex, nowUS int64) (NeedValidity, error) {
	return ValidateNeedAgainstCurrent(
		need,
		ctx.Anchor(),
		ctx.Checkpoint,
		ctx.PreviousCheckpoint,
		ctx.TriggerState(),
		index,
		nowUS,
	)
}

// RevalidateNeedForDelivery revalidates a RecallNeed directly against SQLite for `@due` delivery.
func RevalidateNeedForDelivery(
	ctx context.Context,
	r *store.ReadTx,
	need model.RecallNeed,
	checker SourceReadabilityChecker,
	nowUS int64,
) (NeedValidity, error) {
	index, err := LoadTriggerIndex(r)
	if err != nil {
		return NeedValidity{}, err
	}
	cur, ok, err := LoadContextForNeed(r, need)
	if err != nil {
		return NeedValidity{}, err
	}
	var curPtr *CurrentContext
	if ok {
		curPtr = &cur
	}
	blocked, err := isContextOrNeedRepoBlocked(ctx, r, DefaultBlockedRepoChecker{}, curPtr, &need)
	if err != nil {
		return NeedValidity{}, err
	}
	if blocked {
		return NeedValidity{Kind: ValidityUnavailable}, nil
	}
	if !ok {
		return NeedValidity{Kind: ValidityTerminal, TerminalState: model.RecallObligationSuperseded}, nil
	}
	val, err := CurrentNeedValidity(cur, need, index, nowUS)
	if err != nil {
		return NeedValidity{}, err
	}
	if val.Kind == ValidityValid && !index.SourcesCurrentlyReadable(ctx, r, need, checker, nowUS) {
		return NeedValidity{Kind: ValidityUnavailable}, nil
	}
	return val, nil
}

// LoadContextForNeed loads the exact current open execution context for a
// RecallNeed by indexed (session_id, execution_lane_id, episode_revision_id)
// lookup with no global top-N truncation.
func LoadContextForNeed(r *store.ReadTx, need model.RecallNeed) (CurrentContext, bool, error) {
	return LoadContextForSession(r, need.SessionID, need.ExecutionLaneID, need.EpisodeRevisionID)
}

// LoadContextForSession loads the exact current open execution context for
// (sessionID, laneID, episodeRevID) directly from SQLite by indexed keys
// without scanning or truncating global top-N episodes.
func LoadContextForSession(
	r *store.ReadTx,
	sessionID string,
	laneID model.ExecutionLaneID,
	episodeRevID model.RevisionID,
) (CurrentContext, bool, error) {
	if r == nil {
		return CurrentContext{}, false, ErrInvalidInput
	}
	if sessionID == "" || laneID == "" || episodeRevID == "" {
		return CurrentContext{}, false, nil
	}
	frontier, err := readStoreFrontier(r)
	if err != nil {
		return CurrentContext{}, false, err
	}
	lane, ok, err := loadActiveLaneByID(r, laneID)
	if err != nil || !ok || lane.HostSessionID != sessionID {
		return CurrentContext{}, false, err
	}
	ep, ok, err := loadOpenCurrentEpisodeByRevision(r, episodeRevID)
	if err != nil || !ok {
		return CurrentContext{}, false, err
	}
	cur, ok, err := buildContextForEpisodeAndLane(r, frontier, ep, lane)
	if err != nil || !ok {
		return CurrentContext{}, false, err
	}
	sessionNeeds, err := loadActiveNeedsForSessionLane(r, sessionID, laneID)
	if err != nil {
		return CurrentContext{}, false, err
	}
	for _, sn := range sessionNeeds {
		if sn.episodeID != "" && sn.episodeID == ep.EpisodeID {
			cur.Needs = append(cur.Needs, sn.need)
			continue
		}
		if sn.need.TaskID != ep.TaskID || sn.need.WorkstreamID != ep.WorkstreamID {
			continue
		}
		if sn.episodeID != "" {
			_, otherOpen, err := loadOpenCurrentEpisodeByID(r, sn.episodeID)
			if err != nil {
				return CurrentContext{}, false, err
			}
			if otherOpen {
				continue
			}
		}
		cur.Needs = append(cur.Needs, sn.need)
	}
	lastAttempts, err := loadLastPresentationAttemptsForNeeds(r, cur.Needs)
	if err != nil {
		return CurrentContext{}, false, err
	}
	cur.LastPresentationAttempts = lastAttempts
	return cur, true, nil
}

// LoadContextsForSessionNeeds loads all current open execution contexts for a
// specific (session_id, execution_lane_id) that own active recall_needs, using
// targeted SQLite lookups with no global top-N episode truncation.
func LoadContextsForSessionNeeds(
	r *store.ReadTx,
	sessionID string,
	laneID model.ExecutionLaneID,
) ([]CurrentContext, error) {
	if r == nil {
		return nil, ErrInvalidInput
	}
	if sessionID == "" || laneID == "" {
		return nil, nil
	}
	frontier, err := readStoreFrontier(r)
	if err != nil {
		return nil, err
	}
	lane, ok, err := loadActiveLaneByID(r, laneID)
	if err != nil || !ok || lane.HostSessionID != sessionID {
		return nil, err
	}
	sessionNeeds, err := loadActiveNeedsForSessionLane(r, sessionID, laneID)
	if err != nil || len(sessionNeeds) == 0 {
		return nil, err
	}

	byEpID := make(map[model.WorkEpisodeID]openEpisodeRow)
	needsByEpID := make(map[model.WorkEpisodeID][]model.RecallNeed)
	fallbackByAnchor := make(map[activeNeedAnchorKey][]model.RecallNeed)
	var fallbackKeys []activeNeedAnchorKey
	seenFallbackKey := make(map[activeNeedAnchorKey]struct{})

	for _, sn := range sessionNeeds {
		if sn.episodeID != "" {
			if _, exists := byEpID[sn.episodeID]; exists {
				needsByEpID[sn.episodeID] = append(needsByEpID[sn.episodeID], sn.need)
				continue
			}
			epRow, open, err := loadOpenCurrentEpisodeByID(r, sn.episodeID)
			if err != nil {
				return nil, err
			}
			if open {
				byEpID[epRow.ep.EpisodeID] = epRow
				needsByEpID[epRow.ep.EpisodeID] = append(needsByEpID[epRow.ep.EpisodeID], sn.need)
				continue
			}
		}
		key := activeNeedAnchorKey{
			TaskID:          sn.need.TaskID,
			WorkstreamID:    sn.need.WorkstreamID,
			SessionID:       sn.need.SessionID,
			ExecutionLaneID: sn.need.ExecutionLaneID,
		}
		fallbackByAnchor[key] = append(fallbackByAnchor[key], sn.need)
		if _, seen := seenFallbackKey[key]; !seen {
			seenFallbackKey[key] = struct{}{}
			fallbackKeys = append(fallbackKeys, key)
		}
	}

	for _, key := range fallbackKeys {
		eps, err := loadOpenCurrentEpisodesByWorkstream(r, key.TaskID, key.WorkstreamID)
		if err != nil {
			return nil, err
		}
		for _, epRow := range eps {
			if _, exists := byEpID[epRow.ep.EpisodeID]; !exists {
				byEpID[epRow.ep.EpisodeID] = epRow
			}
		}
	}

	epEntries := make([]openEpisodeRow, 0, len(byEpID))
	for _, row := range byEpID {
		epEntries = append(epEntries, row)
	}
	slices.SortFunc(epEntries, func(a, b openEpisodeRow) int {
		if c := cmp.Compare(b.updatedSeq, a.updatedSeq); c != 0 {
			return c
		}
		return cmp.Compare(a.ep.RevisionID, b.ep.RevisionID)
	})

	allNeeds := make([]model.RecallNeed, 0, len(sessionNeeds))
	for _, sn := range sessionNeeds {
		allNeeds = append(allNeeds, sn.need)
	}
	lastAttempts, err := loadLastPresentationAttemptsForNeeds(r, allNeeds)
	if err != nil {
		return nil, err
	}

	contexts := make([]CurrentContext, 0, len(epEntries))
	for _, entry := range epEntries {
		cur, ok, err := buildContextForEpisodeAndLane(r, frontier, entry.ep, lane)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		epNeeds := slices.Clone(needsByEpID[entry.ep.EpisodeID])
		anchorKey := activeNeedAnchorKey{
			TaskID:          entry.ep.TaskID,
			WorkstreamID:    entry.ep.WorkstreamID,
			SessionID:       lane.HostSessionID,
			ExecutionLaneID: lane.ExecutionLaneID,
		}
		if fb := fallbackByAnchor[anchorKey]; len(fb) > 0 {
			epNeeds = append(epNeeds, fb...)
			delete(fallbackByAnchor, anchorKey)
		}
		cur.Needs = epNeeds
		cur.LastPresentationAttempts = lastAttempts
		contexts = append(contexts, cur)
	}
	return contexts, nil
}

// LoadCurrentContexts loads active execution contexts directly from SQLite tables
// (`capture_lanes`, `tasks`, `workstreams`, `work_episodes`, `work_checkpoints`,
// `work_bindings`, `recall_needs`, `recall_ledger_events`).
func LoadCurrentContexts(r *store.ReadTx, limit int) ([]CurrentContext, error) {
	if r == nil {
		return nil, ErrInvalidInput
	}
	if limit <= 0 {
		limit = 32
	}
	return loadCurrentContexts(r, limit)
}

func loadCurrentContexts(r *store.ReadTx, limit int) ([]CurrentContext, error) {
	if r == nil {
		return nil, ErrInvalidInput
	}
	frontier, err := readStoreFrontier(r)
	if err != nil {
		return nil, err
	}

	// 1. Load active capture_lanes.
	lanes, err := loadActiveLanes(r)
	if err != nil {
		return nil, err
	}
	if len(lanes) == 0 {
		return nil, nil
	}

	// 2. Load active tasks.
	activeTasks, err := loadActiveTaskIDs(r)
	if err != nil {
		return nil, err
	}

	// 3. Load active workstreams.
	workstreams, err := loadActiveWorkstreams(r)
	if err != nil {
		return nil, err
	}

	// 4. Load current open work_episodes.
	episodes, err := loadOpenCurrentEpisodes(r)
	if err != nil {
		return nil, err
	}

	openEpisodeIDs := make(map[model.WorkEpisodeID]struct{}, len(episodes))
	for _, ep := range episodes {
		openEpisodeIDs[ep.EpisodeID] = struct{}{}
	}

	// 5. Load all active recall_needs indexed by episode_id (joining work_episodes so
	//    stale-revision needs remain associated after epRev1 -> epRev2 advancement),
	//    with task+workstream+session+lane fallback when the prior episode is closed or absent.
	needsIdx, err := loadActiveNeedsByEpisode(r, openEpisodeIDs)
	if err != nil {
		return nil, err
	}

	// 6. Load last presentation attempt ID per recall_need_id from recall_ledger_events.
	lastAttempts, err := loadLastPresentationAttempts(r)
	if err != nil {
		return nil, err
	}

	contexts := make([]CurrentContext, 0)
	for _, ep := range episodes {
		if _, ok := activeTasks[ep.TaskID]; !ok {
			continue
		}
		ws, ok := workstreams[ep.WorkstreamID]
		if !ok || ws.TaskID != ep.TaskID {
			continue
		}
		// Match an active execution lane linked to this workstream & episode.
		var matchedLane *LaneRecord
		for _, laneID := range ep.ExecutionLaneIDs {
			lane, exists := lanes[laneID]
			if !exists {
				continue
			}
			if !slices.Contains(ep.SessionIDs, lane.HostSessionID) {
				continue
			}
			if len(ws.ExecutionLaneIDs) > 0 && !slices.Contains(ws.ExecutionLaneIDs, laneID) {
				continue
			}
			cp := lane
			matchedLane = &cp
			break
		}
		if matchedLane == nil {
			continue
		}

		latestCP, prevCP, ok, err := loadLatestCheckpointsForEpisode(r, ep)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		binding, ok, err := loadLatestResolvedBinding(r, ep, *matchedLane)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}

		var epNeeds []model.RecallNeed
		for _, n := range needsIdx.byEpisodeID[ep.EpisodeID] {
			if n.SessionID == matchedLane.HostSessionID && n.ExecutionLaneID == matchedLane.ExecutionLaneID {
				epNeeds = append(epNeeds, n)
			}
		}
		anchorKey := activeNeedAnchorKey{
			TaskID:          ep.TaskID,
			WorkstreamID:    ep.WorkstreamID,
			SessionID:       matchedLane.HostSessionID,
			ExecutionLaneID: matchedLane.ExecutionLaneID,
		}
		if fallback := needsIdx.fallbackByAnchor[anchorKey]; len(fallback) > 0 {
			epNeeds = append(epNeeds, fallback...)
			delete(needsIdx.fallbackByAnchor, anchorKey)
		}

		contexts = append(contexts, CurrentContext{
			Frontier:                 frontier,
			Lane:                     *matchedLane,
			TaskID:                   ep.TaskID,
			Workstream:               ws,
			Episode:                  ep,
			Checkpoint:               latestCP,
			PreviousCheckpoint:       prevCP,
			Binding:                  binding,
			Needs:                    epNeeds,
			LastPresentationAttempts: lastAttempts,
		})
		if limit > 0 && len(contexts) >= limit {
			break
		}
	}
	return contexts, nil
}

func buildContextForEpisodeAndLane(
	r *store.ReadTx,
	frontier int64,
	ep model.WorkEpisode,
	lane LaneRecord,
) (CurrentContext, bool, error) {
	if !slices.Contains(ep.ExecutionLaneIDs, lane.ExecutionLaneID) ||
		!slices.Contains(ep.SessionIDs, lane.HostSessionID) {
		return CurrentContext{}, false, nil
	}
	taskActive, err := isTaskActive(r, ep.TaskID)
	if err != nil || !taskActive {
		return CurrentContext{}, false, err
	}
	ws, wsOK, err := loadActiveWorkstreamByID(r, ep.WorkstreamID)
	if err != nil || !wsOK || ws.TaskID != ep.TaskID {
		return CurrentContext{}, false, err
	}
	if len(ws.ExecutionLaneIDs) > 0 && !slices.Contains(ws.ExecutionLaneIDs, lane.ExecutionLaneID) {
		return CurrentContext{}, false, nil
	}
	latestCP, prevCP, cpOK, err := loadLatestCheckpointsForEpisode(r, ep)
	if err != nil || !cpOK {
		return CurrentContext{}, false, err
	}
	binding, bindOK, err := loadLatestResolvedBinding(r, ep, lane)
	if err != nil || !bindOK {
		return CurrentContext{}, false, err
	}
	return CurrentContext{
		Frontier:                 frontier,
		Lane:                     lane,
		TaskID:                   ep.TaskID,
		Workstream:               ws,
		Episode:                  ep,
		Checkpoint:               latestCP,
		PreviousCheckpoint:       prevCP,
		Binding:                  binding,
		LastPresentationAttempts: make(map[model.RecallNeedID]model.PresentationAttemptID),
	}, true, nil
}

func loadActiveLaneByID(r *store.ReadTx, laneID model.ExecutionLaneID) (LaneRecord, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT lane_json FROM capture_lanes
		WHERE execution_lane_id = ? AND status = 'active'
	`)
	if err != nil {
		return LaneRecord{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, laneID.String())
	if !stmt.Step() {
		return LaneRecord{}, false, stmt.Err()
	}
	var l LaneRecord
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &l); err != nil {
		return LaneRecord{}, false, ErrStoreCorrupt
	}
	if l.ExecutionLaneID != laneID {
		return LaneRecord{}, false, nil
	}
	return l, true, nil
}

func isTaskActive(r *store.ReadTx, taskID model.TaskID) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT 1 FROM tasks
		WHERE task_id = ? AND is_current = 1 AND lifecycle = 'active'
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, taskID.String())
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func decodeWorkstreamRow(stmt *sqlite3.Stmt) (WorkstreamRecord, error) {
	wsID := model.WorkstreamID(stmt.ColumnText(0))
	taskID := model.TaskID(stmt.ColumnText(1))
	repoStr := scanNullText(stmt, 2)
	wtStr := scanNullText(stmt, 3)
	status := stmt.ColumnText(4)
	raw := stmt.ColumnText(5)
	var ws WorkstreamRecord
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &ws); err != nil {
			return WorkstreamRecord{}, ErrStoreCorrupt
		}
	}
	if ws.WorkstreamID == "" {
		ws.WorkstreamID = wsID
	}
	if ws.TaskID == "" {
		ws.TaskID = taskID
	}
	if ws.Status == "" {
		ws.Status = status
	}
	if ws.RepositoryID == nil && repoStr != nil {
		id := model.RepositoryID(*repoStr)
		ws.RepositoryID = &id
	}
	if ws.WorktreeID == nil && wtStr != nil {
		id := model.WorktreeID(*wtStr)
		ws.WorktreeID = &id
	}
	return ws, nil
}

func loadActiveWorkstreamByID(r *store.ReadTx, wsID model.WorkstreamID) (WorkstreamRecord, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT workstream_id, task_id, repository_id, worktree_id, status, payload_json
		FROM workstreams
		WHERE workstream_id = ? AND is_current = 1 AND status = 'active'
	`)
	if err != nil {
		return WorkstreamRecord{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, wsID.String())
	if !stmt.Step() {
		return WorkstreamRecord{}, false, stmt.Err()
	}
	ws, err := decodeWorkstreamRow(stmt)
	if err != nil {
		return WorkstreamRecord{}, false, err
	}
	if ws.WorkstreamID != wsID {
		return WorkstreamRecord{}, false, nil
	}
	return ws, true, nil
}

type openEpisodeRow struct {
	ep         model.WorkEpisode
	updatedSeq int64
}

func loadOpenCurrentEpisodeByRevision(
	r *store.ReadTx,
	epRevID model.RevisionID,
) (model.WorkEpisode, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM work_episodes
		WHERE revision_id = ? AND is_current = 1 AND lifecycle_status = 'open'
	`)
	if err != nil {
		return model.WorkEpisode{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, epRevID.String())
	if !stmt.Step() {
		return model.WorkEpisode{}, false, stmt.Err()
	}
	var ep model.WorkEpisode
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ep); err != nil {
		return model.WorkEpisode{}, false, ErrStoreCorrupt
	}
	if ep.RevisionID != epRevID {
		return model.WorkEpisode{}, false, nil
	}
	return ep, true, nil
}

func loadOpenCurrentEpisodeByID(
	r *store.ReadTx,
	epID model.WorkEpisodeID,
) (openEpisodeRow, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, payload_json FROM work_episodes
		WHERE episode_id = ? AND is_current = 1 AND lifecycle_status = 'open'
	`)
	if err != nil {
		return openEpisodeRow{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, epID.String())
	if !stmt.Step() {
		return openEpisodeRow{}, false, stmt.Err()
	}
	seq := stmt.ColumnInt64(0)
	var ep model.WorkEpisode
	if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &ep); err != nil {
		return openEpisodeRow{}, false, ErrStoreCorrupt
	}
	if ep.EpisodeID != epID {
		return openEpisodeRow{}, false, nil
	}
	return openEpisodeRow{ep: ep, updatedSeq: seq}, true, nil
}

func loadOpenCurrentEpisodesByWorkstream(
	r *store.ReadTx,
	taskID model.TaskID,
	wsID model.WorkstreamID,
) ([]openEpisodeRow, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, payload_json FROM work_episodes
		WHERE is_current = 1 AND lifecycle_status = 'open'
		  AND task_id = ? AND workstream_id = ?
		ORDER BY updated_seq DESC, revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, taskID.String())
	stmt.BindText(2, wsID.String())
	var out []openEpisodeRow
	for stmt.Step() {
		seq := stmt.ColumnInt64(0)
		var ep model.WorkEpisode
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &ep); err != nil {
			return nil, ErrStoreCorrupt
		}
		out = append(out, openEpisodeRow{ep: ep, updatedSeq: seq})
	}
	return out, stmt.Err()
}

type activeSessionNeed struct {
	episodeID model.WorkEpisodeID
	need      model.RecallNeed
}

func loadActiveNeedsForSessionLane(
	r *store.ReadTx,
	sessionID string,
	laneID model.ExecutionLaneID,
) ([]activeSessionNeed, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT we.episode_id, rn.payload_json
		FROM recall_needs rn
		LEFT JOIN work_episodes we ON we.revision_id = rn.episode_revision_id
		WHERE rn.obligation_state = 'active'
		  AND rn.session_id = ?
		  AND rn.execution_lane_id = ?
		ORDER BY rn.updated_seq ASC, rn.recall_need_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)
	stmt.BindText(2, laneID.String())
	var out []activeSessionNeed
	for stmt.Step() {
		epIDStr := scanNullText(stmt, 0)
		var n model.RecallNeed
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &n); err != nil {
			return nil, ErrStoreCorrupt
		}
		if n.SessionID != sessionID || n.ExecutionLaneID != laneID {
			continue
		}
		var epID model.WorkEpisodeID
		if epIDStr != nil {
			epID = model.WorkEpisodeID(*epIDStr)
		}
		out = append(out, activeSessionNeed{episodeID: epID, need: n})
	}
	return out, stmt.Err()
}

func loadLastPresentationAttemptsForNeeds(
	r *store.ReadTx,
	needs []model.RecallNeed,
) (map[model.RecallNeedID]model.PresentationAttemptID, error) {
	out := make(map[model.RecallNeedID]model.PresentationAttemptID)
	if len(needs) == 0 {
		return out, nil
	}
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json
		FROM recall_ledger_events
		WHERE recall_need_id = ? AND event_kind = 'presentation_attempt'
		ORDER BY event_seq DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()

	seen := make(map[model.RecallNeedID]struct{}, len(needs))
	for _, n := range needs {
		if _, ok := seen[n.RecallNeedID]; ok {
			continue
		}
		seen[n.RecallNeedID] = struct{}{}
		stmt.Reset()
		stmt.BindText(1, n.RecallNeedID.String())
		if !stmt.Step() {
			if err := stmt.Err(); err != nil {
				return nil, err
			}
			continue
		}
		var ev PresentationAttemptEvent
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ev); err != nil {
			return nil, ErrStoreCorrupt
		}
		out[ev.RecallNeedID] = ev.PresentationAttemptID
	}
	return out, nil
}

func loadActiveLanes(r *store.ReadTx) (map[model.ExecutionLaneID]LaneRecord, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT lane_json FROM capture_lanes WHERE status = 'active'`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make(map[model.ExecutionLaneID]LaneRecord)
	for stmt.Step() {
		var l LaneRecord
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &l); err != nil {
			return nil, ErrStoreCorrupt
		}
		out[l.ExecutionLaneID] = l
	}
	return out, stmt.Err()
}

func loadActiveTaskIDs(r *store.ReadTx) (map[model.TaskID]struct{}, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT task_id FROM tasks WHERE is_current = 1 AND lifecycle = 'active'`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make(map[model.TaskID]struct{})
	for stmt.Step() {
		out[model.TaskID(stmt.ColumnText(0))] = struct{}{}
	}
	return out, stmt.Err()
}

func loadActiveWorkstreams(r *store.ReadTx) (map[model.WorkstreamID]WorkstreamRecord, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT workstream_id, task_id, repository_id, worktree_id, status, payload_json
		FROM workstreams WHERE is_current = 1 AND status = 'active'
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make(map[model.WorkstreamID]WorkstreamRecord)
	for stmt.Step() {
		ws, err := decodeWorkstreamRow(stmt)
		if err != nil {
			return nil, err
		}
		out[ws.WorkstreamID] = ws
	}
	return out, stmt.Err()
}

func loadOpenCurrentEpisodes(r *store.ReadTx) ([]model.WorkEpisode, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM work_episodes
		WHERE is_current = 1 AND lifecycle_status = 'open'
		ORDER BY updated_seq DESC, revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	var out []model.WorkEpisode
	for stmt.Step() {
		var ep model.WorkEpisode
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ep); err != nil {
			return nil, ErrStoreCorrupt
		}
		out = append(out, ep)
	}
	return out, stmt.Err()
}

func loadLatestCheckpointsForEpisode(r *store.ReadTx, ep model.WorkEpisode) (latest CheckpointRecord, prev *CheckpointRecord, ok bool, err error) {
	if len(ep.CheckpointRefs) == 0 {
		// Also inspect work_checkpoints directly by episode_revision_id for lean setups.
		rows, err := r.ListWorkCheckpointsByEpisode(ep.RevisionID.String(), 64)
		if err != nil {
			return CheckpointRecord{}, nil, false, err
		}
		if len(rows) == 0 {
			return CheckpointRecord{}, nil, false, nil
		}
		type cpItem struct {
			cp  CheckpointRecord
			seq int64
		}
		items := make([]cpItem, 0, len(rows))
		for _, row := range rows {
			var cp CheckpointRecord
			if err := json.Unmarshal([]byte(row.PayloadJSON), &cp); err != nil {
				return CheckpointRecord{}, nil, false, ErrStoreCorrupt
			}
			if cp.EpisodeID != ep.EpisodeID {
				continue
			}
			items = append(items, cpItem{cp: cp, seq: row.UpdatedSeq})
		}
		if len(items) == 0 {
			return CheckpointRecord{}, nil, false, nil
		}
		slices.SortFunc(items, func(a, b cpItem) int {
			if c := cmp.Compare(a.cp.SourceWatermark, b.cp.SourceWatermark); c != 0 {
				return c
			}
			return cmp.Compare(a.seq, b.seq)
		})
		latest = items[len(items)-1].cp
		if len(items) >= 2 {
			p := items[len(items)-2].cp
			prev = &p
		}
		return latest, prev, true, nil
	}

	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, payload_json FROM work_checkpoints WHERE checkpoint_key = ?
	`)
	if err != nil {
		return CheckpointRecord{}, nil, false, err
	}
	defer stmt.Close()

	type cpItem struct {
		cp  CheckpointRecord
		seq int64
	}
	items := make([]cpItem, 0, len(ep.CheckpointRefs))
	for _, ref := range ep.CheckpointRefs {
		stmt.Reset()
		stmt.BindText(1, ref)
		if !stmt.Step() {
			if err := stmt.Err(); err != nil {
				return CheckpointRecord{}, nil, false, err
			}
			return CheckpointRecord{}, nil, false, ErrStoreCorrupt
		}
		seq := stmt.ColumnInt64(0)
		var cp CheckpointRecord
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &cp); err != nil {
			return CheckpointRecord{}, nil, false, ErrStoreCorrupt
		}
		if cp.EpisodeID != ep.EpisodeID {
			return CheckpointRecord{}, nil, false, ErrStoreCorrupt
		}
		items = append(items, cpItem{cp: cp, seq: seq})
	}
	slices.SortFunc(items, func(a, b cpItem) int {
		if c := cmp.Compare(a.cp.SourceWatermark, b.cp.SourceWatermark); c != 0 {
			return c
		}
		return cmp.Compare(a.seq, b.seq)
	})
	if len(items) == 0 {
		return CheckpointRecord{}, nil, false, nil
	}
	latest = items[len(items)-1].cp
	if len(items) >= 2 {
		p := items[len(items)-2].cp
		prev = &p
	}
	return latest, prev, true, nil
}

func loadLatestResolvedBinding(r *store.ReadTx, ep model.WorkEpisode, lane LaneRecord) (BindingRecord, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT record_id, updated_seq, payload_json
		FROM work_bindings
		WHERE record_kind = 'work_binding'
		  AND is_current = 1
		  AND resolution_state = 'resolved'
		  AND primary_task_id = ?
		  AND primary_workstream_id = ?
		  AND episode_id = ?
		ORDER BY updated_seq DESC, record_id DESC
	`)
	if err != nil {
		return BindingRecord{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, ep.TaskID.String())
	stmt.BindText(2, ep.WorkstreamID.String())
	stmt.BindText(3, ep.EpisodeID.String())

	var chosen *BindingRecord
	var chosenSeq int64
	for stmt.Step() {
		seq := stmt.ColumnInt64(1)
		var b BindingRecord
		if err := json.Unmarshal([]byte(stmt.ColumnText(2)), &b); err != nil {
			return BindingRecord{}, false, ErrStoreCorrupt
		}
		if len(lane.OperationIDs) > 0 && !slices.Contains(lane.OperationIDs, b.OperationID) {
			continue
		}
		if chosen != nil && chosenSeq == seq {
			return BindingRecord{}, false, nil // ambiguous same-seq bindings -> fail closed
		}
		if chosen == nil {
			cp := b
			chosen = &cp
			chosenSeq = seq
		}
	}
	if err := stmt.Err(); err != nil {
		return BindingRecord{}, false, err
	}
	if chosen == nil {
		return BindingRecord{}, false, nil
	}
	return *chosen, true, nil
}

type activeNeedAnchorKey struct {
	TaskID          model.TaskID
	WorkstreamID    model.WorkstreamID
	SessionID       string
	ExecutionLaneID model.ExecutionLaneID
}

type activeNeedsIndex struct {
	byEpisodeID      map[model.WorkEpisodeID][]model.RecallNeed
	fallbackByAnchor map[activeNeedAnchorKey][]model.RecallNeed
}

func loadActiveNeedsByEpisode(r *store.ReadTx, openEpisodeIDs map[model.WorkEpisodeID]struct{}) (*activeNeedsIndex, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT we.episode_id, rn.payload_json
		FROM recall_needs rn
		LEFT JOIN work_episodes we ON we.revision_id = rn.episode_revision_id
		WHERE rn.obligation_state = 'active'
		ORDER BY rn.updated_seq ASC, rn.recall_need_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	idx := &activeNeedsIndex{
		byEpisodeID:      make(map[model.WorkEpisodeID][]model.RecallNeed),
		fallbackByAnchor: make(map[activeNeedAnchorKey][]model.RecallNeed),
	}
	for stmt.Step() {
		epIDStr := scanNullText(stmt, 0)
		var n model.RecallNeed
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &n); err != nil {
			return nil, ErrStoreCorrupt
		}
		if epIDStr != nil && *epIDStr != "" {
			epID := model.WorkEpisodeID(*epIDStr)
			if _, isOpen := openEpisodeIDs[epID]; isOpen {
				idx.byEpisodeID[epID] = append(idx.byEpisodeID[epID], n)
				continue
			}
		}
		key := activeNeedAnchorKey{
			TaskID:          n.TaskID,
			WorkstreamID:    n.WorkstreamID,
			SessionID:       n.SessionID,
			ExecutionLaneID: n.ExecutionLaneID,
		}
		idx.fallbackByAnchor[key] = append(idx.fallbackByAnchor[key], n)
	}
	return idx, stmt.Err()
}

func loadLastPresentationAttempts(r *store.ReadTx) (map[model.RecallNeedID]model.PresentationAttemptID, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT recall_need_id, payload_json
		FROM recall_ledger_events
		WHERE event_kind = 'presentation_attempt'
		ORDER BY event_seq ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make(map[model.RecallNeedID]model.PresentationAttemptID)
	for stmt.Step() {
		var ev PresentationAttemptEvent
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &ev); err != nil {
			return nil, ErrStoreCorrupt
		}
		out[ev.RecallNeedID] = ev.PresentationAttemptID
	}
	return out, stmt.Err()
}

func sortedUniqueStrings(in []string) codec.NonNilSlice[string] {
	if len(in) == 0 {
		return codec.NonNilSlice[string]{}
	}
	cp := slices.Clone(in)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	return codec.NonNilSlice[string](cp)
}

func equalRepoPtr(a, b *model.RepositoryID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalWtPtr(a, b *model.WorktreeID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalSnapPtr(a, b *model.WorktreeSnapshotID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalBindPtr(a, b *model.WorkBindingRevisionID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalRevPtr(a, b *model.RevisionID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func triggerStateEqual(a, b model.RecallTriggerState) bool {
	return a.PhaseKind == b.PhaseKind &&
		a.VerifierState == b.VerifierState &&
		slices.Equal(a.AttemptIDs, b.AttemptIDs) &&
		equalSnapPtr(a.WorktreeSnapshotID, b.WorktreeSnapshotID) &&
		equalBindPtr(a.BindingRevisionID, b.BindingRevisionID) &&
		slices.Equal(a.ScopeEffectRefs, b.ScopeEffectRefs)
}

func recallPlanEqual(a, b model.RecallPlan) bool {
	return a.Reason == b.Reason &&
		slices.Equal(a.NormativeConstraintRefs, b.NormativeConstraintRefs) &&
		equalRevPtr(a.RelevantEpisodeRevision, b.RelevantEpisodeRevision) &&
		equalRevPtr(a.ApplicableProcedureRevision, b.ApplicableProcedureRevision) &&
		slices.Equal(a.OpenLoops, b.OpenLoops) &&
		slices.Equal(a.StaleDeliveredObjects, b.StaleDeliveredObjects) &&
		slices.Equal(a.SupportingEvidenceRefs, b.SupportingEvidenceRefs)
}

const recallClosureBatchSize = 64

// controllingRepoClosure holds the full set of controlling repositories resolved
// for a CurrentContext and/or RecallNeed across direct repo IDs, worktrees, and
// the 6-table task scope closure (workstreams, work_episodes, work_attempts,
// work_bindings, tasks.payload_json.scope_memberships, and worktrees).
type controllingRepoClosure struct {
	Repos       map[model.RepositoryID]struct{}
	InvalidRepo bool
}

func (c *controllingRepoClosure) addRepo(rid model.RepositoryID) {
	if c.Repos == nil {
		c.Repos = make(map[model.RepositoryID]struct{}, 1)
	}
	c.Repos[rid] = struct{}{}
}

func (c controllingRepoClosure) sortedRepoIDs() []model.RepositoryID {
	if len(c.Repos) == 0 {
		return nil
	}
	out := make([]model.RepositoryID, 0, len(c.Repos))
	for rid := range c.Repos {
		out = append(out, rid)
	}
	slices.Sort(out)
	return out
}

func (c controllingRepoClosure) hasBlocked(blocked map[model.RepositoryID]struct{}) bool {
	if c.InvalidRepo {
		return true
	}
	for rid := range c.Repos {
		if _, isBlocked := blocked[rid]; isBlocked {
			return true
		}
	}
	return false
}

func recallSQLPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat("?,", n-1) + "?"
}

func dedupNonEmptyRecallStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func resolveControllingRepos(
	r *store.ReadTx,
	repoStrs, wtStrs, taskStrs []string,
) (controllingRepoClosure, error) {
	var cl controllingRepoClosure
	recordRepo := func(rStr string) {
		if rStr == "" {
			return
		}
		rid, err := model.ParseRepositoryID(rStr)
		if err != nil {
			cl.InvalidRepo = true
			return
		}
		cl.addRepo(rid)
	}

	for _, rStr := range dedupNonEmptyRecallStrings(repoStrs) {
		recordRepo(rStr)
	}

	wtSet := make(map[string]struct{}, len(wtStrs))
	for _, wStr := range dedupNonEmptyRecallStrings(wtStrs) {
		wtSet[wStr] = struct{}{}
	}
	cleanTasks := dedupNonEmptyRecallStrings(taskStrs)

	if r == nil {
		return cl, nil
	}
	conn := r.Conn()

	for start := 0; start < len(cleanTasks); start += recallClosureBatchSize {
		end := min(start+recallClosureBatchSize, len(cleanTasks))
		batch := cleanTasks[start:end]
		ph := recallSQLPlaceholders(len(batch))

		q := `SELECT repository_id, worktree_id FROM workstreams WHERE task_id IN (` + ph + `)
			UNION
			SELECT repository_id, worktree_id FROM work_episodes WHERE task_id IN (` + ph + `)
			UNION
			SELECT repository_id, worktree_id FROM work_attempts WHERE task_id IN (` + ph + `)
			UNION
			SELECT repository_id, worktree_id FROM work_bindings WHERE primary_task_id IN (` + ph + `)`
		stmt, _, err := conn.Prepare(q)
		if err != nil {
			return controllingRepoClosure{}, err
		}
		idx := 1
		for range 4 {
			for _, id := range batch {
				stmt.BindText(idx, id)
				idx++
			}
		}
		for stmt.Step() {
			if rStr := scanNullText(stmt, 0); rStr != nil {
				recordRepo(*rStr)
			}
			if wStr := scanNullText(stmt, 1); wStr != nil && *wStr != "" {
				wtSet[*wStr] = struct{}{}
			}
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return controllingRepoClosure{}, stepErr
		}

		tStmt, _, err := conn.Prepare(
			`SELECT payload_json FROM tasks WHERE task_id IN (` + ph + `)`,
		)
		if err != nil {
			return controllingRepoClosure{}, err
		}
		for i, id := range batch {
			tStmt.BindText(i+1, id)
		}
		for tStmt.Step() {
			raw := tStmt.ColumnText(0)
			var tp struct {
				ScopeMemberships []struct {
					RepositoryInstanceID *string  `json:"repository_instance_id"`
					WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
				} `json:"scope_memberships"`
			}
			if json.Unmarshal([]byte(raw), &tp) == nil {
				for _, sm := range tp.ScopeMemberships {
					if sm.RepositoryInstanceID != nil {
						recordRepo(*sm.RepositoryInstanceID)
					}
					for _, wStr := range sm.WorktreeInstanceIDs {
						if wStr != "" {
							wtSet[wStr] = struct{}{}
						}
					}
				}
			}
		}
		tErr := tStmt.Err()
		tStmt.Close()
		if tErr != nil {
			return controllingRepoClosure{}, tErr
		}
	}

	if len(wtSet) > 0 {
		wtList := make([]string, 0, len(wtSet))
		for w := range wtSet {
			wtList = append(wtList, w)
		}
		slices.Sort(wtList)
		for start := 0; start < len(wtList); start += recallClosureBatchSize {
			end := min(start+recallClosureBatchSize, len(wtList))
			batch := wtList[start:end]
			q := `SELECT DISTINCT worktree_id, repository_id FROM worktrees WHERE worktree_id IN (` +
				recallSQLPlaceholders(len(batch)) + `)`
			stmt, _, err := conn.Prepare(q)
			if err != nil {
				return controllingRepoClosure{}, err
			}
			for i, id := range batch {
				stmt.BindText(i+1, id)
			}
			for stmt.Step() {
				recordRepo(stmt.ColumnText(1))
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return controllingRepoClosure{}, stepErr
			}
		}
	}

	return cl, nil
}

func appendScopeFromQuery(
	conn *sqlite3.Conn,
	q string,
	arg string,
	repos, wts, tasks *[]string,
) error {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return err
	}
	defer stmt.Close()
	stmt.BindText(1, arg)
	for stmt.Step() {
		if rStr := scanNullText(stmt, 0); rStr != nil && *rStr != "" {
			*repos = append(*repos, *rStr)
		}
		if wStr := scanNullText(stmt, 1); wStr != nil && *wStr != "" {
			*wts = append(*wts, *wStr)
		}
		if tStr := scanNullText(stmt, 2); tStr != nil && *tStr != "" {
			*tasks = append(*tasks, *tStr)
		}
	}
	return stmt.Err()
}

// resolveContextAndNeedControllingRepos resolves ALL controlling repositories
// for cur and/or need across Episode, Workstream, RecallNeed, worktrees, and
// the full 6-table task scope closure.
func resolveContextAndNeedControllingRepos(
	r *store.ReadTx,
	cur *CurrentContext,
	need *model.RecallNeed,
) (controllingRepoClosure, error) {
	var repos, wts, tasks []string
	if cur != nil {
		if cur.Episode.RepositoryInstanceID != nil {
			repos = append(repos, cur.Episode.RepositoryInstanceID.String())
		}
		if cur.Workstream.RepositoryID != nil {
			repos = append(repos, cur.Workstream.RepositoryID.String())
		}
		if cur.Episode.WorktreeInstanceID != nil {
			wts = append(wts, cur.Episode.WorktreeInstanceID.String())
		}
		if cur.Workstream.WorktreeID != nil {
			wts = append(wts, cur.Workstream.WorktreeID.String())
		}
		if cur.TaskID != "" {
			tasks = append(tasks, cur.TaskID.String())
		}
		if cur.Workstream.TaskID != "" {
			tasks = append(tasks, cur.Workstream.TaskID.String())
		}
		if cur.Episode.TaskID != "" {
			tasks = append(tasks, cur.Episode.TaskID.String())
		}
	}
	if need != nil {
		if need.RepositoryID != nil {
			repos = append(repos, need.RepositoryID.String())
		}
		if need.WorktreeID != nil {
			wts = append(wts, need.WorktreeID.String())
		}
		if need.TaskID != "" {
			tasks = append(tasks, need.TaskID.String())
		}
		if r != nil {
			if need.EpisodeRevisionID != "" {
				if err := appendScopeFromQuery(
					r.Conn(),
					`SELECT repository_id, worktree_id, task_id FROM work_episodes WHERE revision_id = ?`,
					need.EpisodeRevisionID.String(),
					&repos, &wts, &tasks,
				); err != nil {
					return controllingRepoClosure{}, err
				}
			}
			if need.WorkstreamID != "" {
				if err := appendScopeFromQuery(
					r.Conn(),
					`SELECT repository_id, worktree_id, task_id FROM workstreams WHERE workstream_id = ?`,
					need.WorkstreamID.String(),
					&repos, &wts, &tasks,
				); err != nil {
					return controllingRepoClosure{}, err
				}
			}
		}
	}
	return resolveControllingRepos(r, repos, wts, tasks)
}

func isContextOrNeedRepoBlocked(
	ctx context.Context,
	r *store.ReadTx,
	checker BlockedRepoChecker,
	cur *CurrentContext,
	need *model.RecallNeed,
) (bool, error) {
	cl, err := resolveContextAndNeedControllingRepos(r, cur, need)
	if err != nil {
		return false, err
	}
	if cl.InvalidRepo {
		return true, nil
	}
	repoIDs := cl.sortedRepoIDs()
	if len(repoIDs) == 0 {
		return false, nil
	}
	if checker == nil {
		checker = DefaultBlockedRepoChecker{}
	}
	blocked, err := checker.BlockedRepositories(ctx, r, repoIDs)
	if err != nil {
		return false, err
	}
	return len(blocked) > 0, nil
}
