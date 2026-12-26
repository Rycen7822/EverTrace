package procedure

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// InputObsTiming carries the sequence and receipt recorded timestamp for an
// operation's input source observation, used by OperationAfterReturn.
type InputObsTiming struct {
	ObservationID       model.SourceObservationID
	ObsSeq              uint64
	ReceiptRecordedAtUS int64
}

// OperationAfterReturn strictly blocks pre-delivery operations from claiming
// procedure alignment: opSeq > exposureWatermark AND every input observation
// has obsSeq > exposureWatermark and receiptRecordedAtUS > firstReturnedTimeUS.
func OperationAfterReturn(
	exposureWatermark uint64,
	firstReturnedTimeUS int64,
	opSeq uint64,
	inputObs []InputObsTiming,
) bool {
	if exposureWatermark == 0 || firstReturnedTimeUS <= 0 || opSeq <= exposureWatermark {
		return false
	}
	for _, obs := range inputObs {
		if obs.ObsSeq <= exposureWatermark || obs.ReceiptRecordedAtUS <= firstReturnedTimeUS {
			return false
		}
	}
	return true
}

// AcceptsAdoptedAttempt checks whether an attempt is validly adopted for usage.
func AcceptsAdoptedAttempt(usage model.ProcedureUsageRevision, attempt AttemptRecord) bool {
	if attempt.TaskID != usage.TaskID || attempt.WorkstreamID != usage.WorkstreamID {
		return false
	}
	if attempt.StrategyContract.SearchPolicyRef == nil ||
		*attempt.StrategyContract.SearchPolicyRef != usage.ProcedureRevisionID.String() {
		return false
	}
	if attempt.StrategyContract.AcceptanceBoundaryRef != usage.DecisionBoundaryRef {
		return false
	}
	return attempt.AdoptionStatus.IsAdopted()
}

// IndependentTasks verifies that every usage belongs to a distinct independent root task:
//   - distinct task_id
//   - continuation_of_task_id == nil
//   - split_from_task_id == nil
//   - pairwise disjoint request_root_refs
func IndependentTasks(tasks map[model.TaskID]TaskRecord, usages []model.ProcedureUsageRevision) bool {
	seenTasks := make(map[model.TaskID]struct{}, len(usages))
	seenRoots := make(map[string]struct{})
	for _, u := range usages {
		task, ok := tasks[u.TaskID]
		if !ok {
			return false
		}
		if task.ContinuationOfTaskID != nil || task.SplitFromTaskID != nil {
			return false
		}
		if _, dup := seenTasks[task.TaskID]; dup {
			return false
		}
		seenTasks[task.TaskID] = struct{}{}
		for _, root := range task.RequestRootRefs {
			if _, overlap := seenRoots[root]; overlap {
				return false
			}
		}
		for _, root := range task.RequestRootRefs {
			seenRoots[root] = struct{}{}
		}
	}
	return true
}

// IndependentTaskPair checks whether two distinct tasks are mutually independent root tasks.
func IndependentTaskPair(tasks map[model.TaskID]TaskRecord, leftID, rightID model.TaskID) bool {
	if leftID == rightID {
		return false
	}
	left, okL := tasks[leftID]
	right, okR := tasks[rightID]
	if !okL || !okR {
		return false
	}
	if left.ContinuationOfTaskID != nil || left.SplitFromTaskID != nil ||
		right.ContinuationOfTaskID != nil || right.SplitFromTaskID != nil {
		return false
	}
	rightRoots := make(map[string]struct{}, len(right.RequestRootRefs))
	for _, r := range right.RequestRootRefs {
		rightRoots[r] = struct{}{}
	}
	for _, r := range left.RequestRootRefs {
		if _, dup := rightRoots[r]; dup {
			return false
		}
	}
	return true
}

// ValidatePromotionThreshold checks threshold ∈ [3..=256].
func ValidatePromotionThreshold(threshold uint32) error {
	if threshold < MinPromotionThreshold || threshold > MaxPromotionThreshold {
		return fmt.Errorf("%w: promotion threshold %d out of [3..=256]", ErrInvalidInput, threshold)
	}
	return nil
}

// PhysicalContext supplies the indexed evidence required by ValidatePhysicalUsage.
type PhysicalContext struct {
	ExposureWatermark         uint64
	FirstReturnedTimeUS       int64
	Operations                map[model.OperationID]OperationWithSeq
	InputObsByOp              map[model.OperationID][]InputObsTiming
	Bindings                  map[model.WorkBindingRevisionID]WorkBindingRecord
	CurrentBindingByOperation map[model.OperationID]model.WorkBindingRevisionID
	Attempts                  map[model.AttemptID]AttemptRecord
	Episodes                  map[model.RevisionID]model.WorkEpisode
	ScopeEffects              map[model.ScopeEffectID]ScopeEffectRecord
	Results                   map[model.RevisionID]ResultWithSeq
}

type OperationWithSeq struct {
	Operation OperationRecord
	Seq       uint64
}

type ResultWithSeq struct {
	Result ResultEvidenceRecord
	Seq    uint64
}

// ValidatePhysicalUsage verifies full physical alignment for a ProcedureUsageRevision:
//   - post-return operation timing (OperationAfterReturn)
//   - resolved current WorkBinding with unbroken lineage back to generation 1
//   - Paired + Exact correlation + no NormalizationConflicted + no duplicate group
//   - scope effects matching local_context.{RepositoryID, WorktreeID}
//   - single adopted attempt matching AcceptsAdoptedAttempt
func ValidatePhysicalUsage(
	pctx PhysicalContext,
	usage model.ProcedureUsageRevision,
) (resolved bool, adoptedAttempt *model.AttemptID, err error) {
	opSet := make(map[model.OperationID]struct{}, len(usage.ActionOperationRefs)+len(usage.VerificationOperationRefs))
	ops := make([]model.OperationID, 0, len(usage.ActionOperationRefs)+len(usage.VerificationOperationRefs))
	for _, id := range usage.ActionOperationRefs {
		if _, dup := opSet[id]; !dup {
			opSet[id] = struct{}{}
			ops = append(ops, id)
		}
	}
	for _, id := range usage.VerificationOperationRefs {
		if _, dup := opSet[id]; !dup {
			opSet[id] = struct{}{}
			ops = append(ops, id)
		}
	}
	slices.Sort(ops)

	for _, opID := range ops {
		opEntry, ok := pctx.Operations[opID]
		if !ok {
			return false, adoptedAttempt, ErrInvalidInput
		}
		if !OperationAfterReturn(pctx.ExposureWatermark, pctx.FirstReturnedTimeUS, opEntry.Seq, pctx.InputObsByOp[opID]) {
			return false, adoptedAttempt, nil
		}
		binding, ok := resolveUsageBinding(pctx, usage, opID)
		if !ok {
			return false, adoptedAttempt, nil
		}
		currentBindID, ok := pctx.CurrentBindingByOperation[opID]
		if !ok {
			return false, adoptedAttempt, ErrInvalidInput
		}

		attemptAligned := false
		if binding.PrimaryBinding.AttemptID != nil {
			if att, ok := pctx.Attempts[*binding.PrimaryBinding.AttemptID]; ok && AcceptsAdoptedAttempt(usage, att) {
				attemptAligned = true
				if adoptedAttempt != nil && *adoptedAttempt != att.AttemptID {
					return false, nil, nil
				}
				id := att.AttemptID
				adoptedAttempt = &id
			}
		}

		episodeAligned := false
		if binding.PrimaryBinding.EpisodeID != nil {
			epID := *binding.PrimaryBinding.EpisodeID
			matchesEp := func(rev model.RevisionID) bool {
				ep, ok := pctx.Episodes[rev]
				return ok && ep.EpisodeID == epID && ep.TaskID == usage.TaskID && ep.WorkstreamID == usage.WorkstreamID
			}
			actionOK := !slices.Contains(usage.ActionOperationRefs, opID) || slices.ContainsFunc(usage.ActionEpisodeRevisionIDs, matchesEp)
			verifyOK := !slices.Contains(usage.VerificationOperationRefs, opID) || slices.ContainsFunc(usage.VerificationEpisodeRevIDs, matchesEp)
			episodeAligned = actionOK && verifyOK
		}

		scopeEffectsValid := true
		for _, seID := range binding.ScopeEffectRefs {
			if !slices.Contains(opEntry.Operation.ScopeEffectIDs, seID) {
				scopeEffectsValid = false
				break
			}
			if _, ok := pctx.ScopeEffects[seID]; !ok {
				scopeEffectsValid = false
				break
			}
		}

		op := opEntry.Operation
		if binding.AssignmentStatus != "resolved" ||
			currentBindID != binding.WorkBindingRevisionID ||
			binding.PrimaryBinding.TaskID == nil || *binding.PrimaryBinding.TaskID != usage.TaskID ||
			binding.PrimaryBinding.WorkstreamID == nil || *binding.PrimaryBinding.WorkstreamID != usage.WorkstreamID ||
			!attemptAligned ||
			!episodeAligned ||
			op.PairingState != "paired" ||
			op.CorrelationStrength != model.CorrelationExact ||
			op.NormalizationState == "normalization_conflicted" ||
			op.PossibleDuplicateGroupID != nil ||
			!scopeEffectsValid {
			return false, adoptedAttempt, nil
		}
	}

	for _, seID := range usage.ScopeEffectRefs {
		eff, ok := pctx.ScopeEffects[seID]
		if !ok {
			return false, adoptedAttempt, nil
		}
		if _, inOps := opSet[eff.OperationID]; !inOps ||
			!equalPtr(usage.LocalContext.RepositoryID, eff.RepositoryID) ||
			!equalPtr(usage.LocalContext.WorktreeID, eff.WorktreeID) {
			return false, adoptedAttempt, nil
		}
		b, ok := resolveUsageBinding(pctx, usage, eff.OperationID)
		if !ok || !slices.Contains(b.ScopeEffectRefs, seID) {
			return false, adoptedAttempt, nil
		}
	}

	if adoptedAttempt == nil || len(usage.AttemptIDs) != 1 || usage.AttemptIDs[0] != *adoptedAttempt {
		return false, adoptedAttempt, nil
	}
	return len(ops) > 0, adoptedAttempt, nil
}

// resolveUsageBinding verifies that the current binding for opID is referenced by usage
// and has an unbroken resolved lineage back to revision_generation == 1.
func resolveUsageBinding(
	pctx PhysicalContext,
	usage model.ProcedureUsageRevision,
	opID model.OperationID,
) (WorkBindingRecord, bool) {
	curID, ok := pctx.CurrentBindingByOperation[opID]
	if !ok {
		return WorkBindingRecord{}, false
	}
	cur, ok := pctx.Bindings[curID]
	if !ok || !slices.Contains(usage.WorkBindingRevisionRefs, cur.WorkBindingRevisionID) {
		return WorkBindingRecord{}, false
	}

	refs := make(map[model.WorkBindingRevisionID]struct{})
	for _, id := range usage.WorkBindingRevisionRefs {
		if b, exists := pctx.Bindings[id]; exists && b.OperationID == opID {
			refs[id] = struct{}{}
		}
	}

	binding := cur
	seen := make(map[model.WorkBindingRevisionID]struct{}, len(pctx.Bindings)+1)
	for {
		if _, cyc := seen[binding.WorkBindingRevisionID]; cyc {
			return WorkBindingRecord{}, false
		}
		seen[binding.WorkBindingRevisionID] = struct{}{}

		if len(refs) > 0 {
			if binding.AssignmentStatus != "resolved" ||
				!equalPtr(binding.PrimaryBinding.TaskID, cur.PrimaryBinding.TaskID) ||
				!equalPtr(binding.PrimaryBinding.WorkstreamID, cur.PrimaryBinding.WorkstreamID) ||
				!equalPtr(binding.PrimaryBinding.AttemptID, cur.PrimaryBinding.AttemptID) ||
				!equalPtr(binding.PrimaryBinding.EpisodeID, cur.PrimaryBinding.EpisodeID) {
				return WorkBindingRecord{}, false
			}
		}
		delete(refs, binding.WorkBindingRevisionID)
		if binding.PredecessorRevisionID == nil {
			if len(refs) == 0 && binding.RevisionGeneration == 1 {
				return cur, true
			}
			return WorkBindingRecord{}, false
		}
		pred, ok := pctx.Bindings[*binding.PredecessorRevisionID]
		if !ok || pred.OperationID != opID || pred.RevisionGeneration+1 != binding.RevisionGeneration {
			return WorkBindingRecord{}, false
		}
		binding = pred
	}
}

func verifiedResultRefs(
	pctx PhysicalContext,
	usage model.ProcedureUsageRevision,
	attemptID model.AttemptID,
	attempt AttemptRecord,
) bool {
	found := false
	for _, ref := range usage.EvidenceRefs {
		revID, err := model.ParseRevisionID(ref)
		if err != nil {
			continue
		}
		resEntry, ok := pctx.Results[revID]
		if !ok {
			continue
		}
		if resEntry.Seq <= pctx.ExposureWatermark {
			return false
		}
		if resEntry.Result.AttemptID != attemptID ||
			resEntry.Result.VerifierReceipt == nil ||
			resEntry.Result.VerifierReceipt.Status != VerifierStatusPassed ||
			!slices.Contains(attempt.OutcomeRefs, ref) {
			return false
		}
		found = true
	}
	return found
}

// --- Service: SQLite-backed Procedure Router, Usage Lifecycle, Promotion & Harm ---

type Option func(*Service)

func WithClock(fn func() int64) Option {
	return func(s *Service) {
		if fn != nil {
			s.clock = fn
		}
	}
}

func WithStableMinOutcomeSupported(n uint32) Option {
	return func(s *Service) {
		if n >= MinPromotionThreshold && n <= MaxPromotionThreshold {
			s.stableMinOutcomeSupported = n
		}
	}
}

func WithIncludeProbationary(include bool) Option {
	return func(s *Service) {
		s.includeProbationary = include
	}
}

type procedureLiveConfig struct {
	includeProbationary       bool
	stableMinOutcomeSupported uint32
}

// Service implements Router and full procedure usage, promotion, harm, quarantine,
// review-hold, and rollback persistence against internal/store.
type Service struct {
	store                     *store.Store
	clock                     func() int64
	stableMinOutcomeSupported uint32
	includeProbationary       bool
	liveCfg                   atomic.Pointer[procedureLiveConfig]
}

var _ Router = (*Service)(nil)

func NewService(st *store.Store, opts ...Option) *Service {
	s := &Service{
		store:                     st,
		clock:                     func() int64 { return time.Now().UnixMicro() },
		stableMinOutcomeSupported: DefaultPromotionThreshold,
		includeProbationary:       true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// UpdateLiveConfig atomically updates the hot-reloaded procedure routing and
// promotion threshold settings without mutating startup fields.
func (s *Service) UpdateLiveConfig(includeProbationary bool, stableMinOutcomeSupported uint32) {
	if s == nil {
		return
	}
	threshold := stableMinOutcomeSupported
	if threshold < MinPromotionThreshold || threshold > MaxPromotionThreshold {
		threshold = s.liveStableMinOutcomeSupported()
		if threshold < MinPromotionThreshold || threshold > MaxPromotionThreshold {
			threshold = DefaultPromotionThreshold
		}
	}
	s.liveCfg.Store(&procedureLiveConfig{
		includeProbationary:       includeProbationary,
		stableMinOutcomeSupported: threshold,
	})
}

func (s *Service) liveIncludeProbationary() bool {
	if s == nil {
		return false
	}
	if snap := s.liveCfg.Load(); snap != nil {
		return snap.includeProbationary
	}
	return s.includeProbationary
}

func (s *Service) liveStableMinOutcomeSupported() uint32 {
	if s == nil {
		return DefaultPromotionThreshold
	}
	if snap := s.liveCfg.Load(); snap != nil {
		return snap.stableMinOutcomeSupported
	}
	return s.stableMinOutcomeSupported
}

// LiveIncludeProbationary returns the active include_probationary setting.
func (s *Service) LiveIncludeProbationary() bool {
	return s.liveIncludeProbationary()
}

// LiveStableMinOutcomeSupported returns the active stable_min_outcome_supported threshold.
func (s *Service) LiveStableMinOutcomeSupported() uint32 {
	return s.liveStableMinOutcomeSupported()
}

func (s *Service) nowUS(override int64) int64 {
	if override > 0 {
		return override
	}
	return s.clock()
}

// routeCommandAuditPayload records the exact Routed usage revisions committed by
// an MCP search request so ConfirmReturn (McpReturned) advances ONLY that request's usages.
type routeCommandAuditPayload struct {
	AlgorithmRevision string                `json:"algorithm_revision"`
	RoutedUsages      []routedUsageAuditRef `json:"routed_usages"`
}

type routedUsageAuditRef struct {
	ProcedureUsageID    model.ProcedureUsageID `json:"procedure_usage_id"`
	UsageRevisionID     model.RevisionID       `json:"usage_revision_id"`
	ProcedureRevisionID model.RevisionID       `json:"procedure_revision_id"`
}

// RouteTracked executes tracked procedure routing (with StageTrace alignment and
// localized quarantine enforcement) and optionally records Routed usages atomically.
func (s *Service) RouteTracked(ctx context.Context, req TrackedRouteRequest) (RouteResult, error) {
	if req.Context.Intent == IntentHistoryLookup {
		return RouteResult{Status: StatusHistoryLookupBypass}, nil
	}
	if len(req.CandidateRevisions) > MaxCandidates {
		return emptyRouteResult(), nil
	}
	if s.store == nil {
		return RouteResult{}, ErrInvalidInput
	}

	now := s.nowUS(req.NowUS)
	var result RouteResult

	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		ep, ok, err := loadEpisodeByRevision(tx.ReadTx, req.EpisodeRevisionID.String())
		if err != nil {
			return err
		}
		if !ok || ep.LifecycleStatus != model.EpisodeOpen ||
			ep.WorkstreamID != req.WorkstreamID ||
			(req.Context.TaskID != nil && ep.TaskID != *req.Context.TaskID) {
			result = RouteResult{Status: StatusInsufficientContext}
			return nil
		}

		// Anchor repository/worktree from the open episode (matching usage.rs:342-344).
		routeCtx := req.Context
		taskID := ep.TaskID
		routeCtx.TaskID = &taskID
		routeCtx.RepositoryID = ep.RepositoryInstanceID
		routeCtx.WorktreeID = ep.WorktreeInstanceID

		trace, err := CompileStageTraceFromStore(tx.ReadTx, ep, nil)
		if err != nil {
			return err
		}
		if req.ActiveAttempt == nil {
			trace.ClearAttemptState()
		} else if !hasBindingField(req.Constraints, model.FieldVerifierState) {
			trace.ClearCurrentVerifierState()
		}
		searchCurrent := trace.CurrentForSearch(req.Constraints)

		procs, err := loadCurrentProceduresByRevIDs(tx.ReadTx, req.CandidateRevisions)
		if err != nil {
			return err
		}
		quarantines, err := loadActiveQuarantines(tx.ReadTx)
		if err != nil {
			return err
		}

		mode := GuidanceNormal
		if !req.ScenarioFresh || (!req.ExplicitReuse && (req.UnresolvedCompeting || req.SiblingExploration)) {
			mode = GuidanceGuardrailOnly
		}

		includeProbationary := s.liveIncludeProbationary()
		routedItems := make([]RoutedProcedure, 0, len(req.CandidateRevisions))
		for rank, revStr := range req.CandidateRevisions {
			procRow, ok := procs[revStr]
			if !ok {
				continue
			}
			pub := model.ProcedurePublicationState(procRow.PublicationState)
			if !includeProbationary && pub == model.ProcedureActiveProbationary {
				continue
			}
			var rev model.ProcedureRevision
			if err := json.Unmarshal([]byte(procRow.PayloadJSON), &rev); err != nil {
				return ErrStoreCorrupt
			}
			var gs *GlobalSupportState
			if procRow.SupportState != nil {
				v := GlobalSupportState(*procRow.SupportState)
				gs = &v
			}

			alignedPhase, alignedActions, hasAligned := trace.Align(rev.Draft)
			rel := compileRelativeContext(tx.ReadTx, rev, ep, req.ActiveAttempt, req.Constraints)
			if rev.Draft.StageAlignment != nil {
				if hasAligned {
					p := alignedPhase
					rel.Phase = &p
				} else {
					rel.Phase = nil
				}
			}

			cand := Candidate{
				Revision:      rev,
				Publication:   pub,
				GlobalSupport: gs,
				Phase:         rel.Phase,
				LexicalRank:   uint32(rank),
			}
			evalCur := req.Constraints
			var evalPrev *model.ConstraintState
			if hasAligned {
				if searchCurrent != nil {
					evalCur = *searchCurrent
				}
				evalPrev = trace.Previous()
			} else {
				evalPrev = req.PreviousConstraints
			}

			item, ok := EvaluateCandidate(routeCtx, cand, evalCur, evalPrev, req.ScenarioFresh, mode)
			if !ok {
				continue
			}
			if item.Actions != nil && hasAligned {
				cp := cloneProcedureActions(alignedActions)
				item.Actions = &cp
			}
			if qList := quarantines[rev.RevisionID]; len(qList) > 0 {
				ApplyQuarantineOverride(&item, qList, rel, routeCtx.RepositoryID, routeCtx.WorktreeID)
			}
			routedItems = append(routedItems, item)
		}

		result = SelectRouteResult(routedItems)
		if !req.RecordUsage || len(result.Items) == 0 {
			return nil
		}

		reqID := req.RequestID
		if reqID == "" {
			reqID = model.NewRequestID()
		}
		auditRefs := make([]routedUsageAuditRef, 0, len(result.Items))
		for _, item := range result.Items {
			usage, createdOrUpdated, err := s.beginOrRerouteUsageTx(tx, item, ep, req.WorkstreamID, now)
			if err != nil {
				return err
			}
			if createdOrUpdated && usage != nil {
				auditRefs = append(auditRefs, routedUsageAuditRef{
					ProcedureUsageID:    usage.ProcedureUsageID,
					UsageRevisionID:     usage.UsageRevisionID,
					ProcedureRevisionID: usage.ProcedureRevisionID,
				})
			}
		}
		if len(auditRefs) > 0 {
			payloadBytes, err := json.Marshal(routeCommandAuditPayload{
				AlgorithmRevision: AlgorithmRouteV1,
				RoutedUsages:      auditRefs,
			})
			if err != nil {
				return err
			}
			_, err = tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
				AuditID:      model.NewRevisionID().String(),
				RequestID:    "proc-route:" + reqID.String(),
				Actor:        "mcp_client",
				Action:       "procedure_route",
				TargetKind:   "procedure",
				TargetID:     auditRefs[0].ProcedureRevisionID.String(),
				OccurredAtUS: now,
				PayloadJSON:  string(payloadBytes),
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return RouteResult{}, err
	}
	return result, nil
}

func (s *Service) beginOrRerouteUsageTx(
	tx *store.Tx,
	item RoutedProcedure,
	ep model.WorkEpisode,
	workstreamID model.WorkstreamID,
	nowUS int64,
) (*model.ProcedureUsageRevision, bool, error) {
	if item.RouteProof.Phase == nil || item.RouteProof.TaskID == nil {
		return nil, false, nil // UnprovenContext: may be presented, no new usage eligibility
	}
	localCtx := model.ProcedureLocalContext{
		RepositoryID:     item.RouteProof.RepositoryID,
		WorktreeID:       item.RouteProof.WorktreeID,
		Phase:            item.RouteProof.Phase.ToUsagePhase(),
		FailureSignature: item.RouteProof.FailureSignature,
	}
	expectedDecision := model.RouteDecisionApply
	if item.Decision == DecisionDefer {
		expectedDecision = model.RouteDecisionDefer
	}

	existing, err := findUsageByRevTaskEpisode(tx.ReadTx, item.RevisionID.String(), ep.TaskID.String(), ep.RevisionID.String())
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		if existing.WorkstreamID != workstreamID || existing.DecisionBoundaryRef != ep.PhaseContract.AcceptanceBoundary {
			return nil, false, ErrInvalidInput
		}
		if existing.RouteDecision != expectedDecision || !existing.LocalContext.Equal(localCtx) {
			// HistoricalRouteMismatch: presentable, no new usage/return eligibility.
			return nil, false, nil
		}
		if existing.Stage != model.UsageStageRouted {
			return existing, false, nil
		}
		// Reroute pending Routed usage with fresh revision_id & watermark.
		next := *existing
		next.UsageRevisionID = model.NewRevisionID()
		pred := existing.UsageRevisionID
		next.PredecessorRevisionID = &pred
		next.RevisionGeneration = existing.RevisionGeneration + 1
		next.SourceWatermark = uint64(tx.Seq())
		next.CreatedAtUS = nowUS
		if err := existing.ValidateSuccessor(next); err != nil {
			return nil, false, ErrInvalidInput
		}
		if err := saveProcedureUsageTx(tx, next); err != nil {
			return nil, false, err
		}
		return &next, true, nil
	}

	if existing == nil {
		// Enforce task active & workstream non-terminal when present in store.
		if taskRow, err := tx.GetCurrentTask(ep.TaskID.String()); err == nil {
			if taskRow.Lifecycle != string(TaskLifecycleActive) {
				return nil, false, ErrInvalidInput
			}
		}
		if wsStatus, ok, err := loadWorkstreamStatus(tx.ReadTx, workstreamID.String()); err != nil {
			return nil, false, err
		} else if ok && WorkstreamStatus(wsStatus).IsTerminal() {
			return nil, false, ErrInvalidInput
		}
	}

	var eligible model.ProcedureTruth
	switch item.RouteProof.Eligibility {
	case model.TruthTrue:
		eligible = model.ProcTruthTrue
	case model.TruthUnknown:
		eligible = model.ProcTruthUnknown
	default:
		return nil, false, ErrInvalidInput
	}

	usage := model.ProcedureUsageRevision{
		ProcedureUsageID:          model.NewProcedureUsageID(),
		UsageRevisionID:           model.NewRevisionID(),
		PredecessorRevisionID:     nil,
		RevisionGeneration:        1,
		ProcedureRevisionID:       item.RevisionID,
		TaskID:                    ep.TaskID,
		WorkstreamID:              workstreamID,
		ExposureEpisodeRevisionID: ep.RevisionID,
		DecisionBoundaryRef:       ep.PhaseContract.AcceptanceBoundary,
		RouteDecision:             expectedDecision,
		Stage:                     model.UsageStageRouted,
		AttemptIDs:                codec.NonNilSlice[model.AttemptID]{},
		ActionEpisodeRevisionIDs:  codec.NonNilSlice[model.RevisionID]{},
		VerificationEpisodeRevIDs: codec.NonNilSlice[model.RevisionID]{},
		ActionOperationRefs:       codec.NonNilSlice[model.OperationID]{},
		VerificationOperationRefs: codec.NonNilSlice[model.OperationID]{},
		WorkBindingRevisionRefs:   codec.NonNilSlice[model.WorkBindingRevisionID]{},
		ScopeEffectRefs:           codec.NonNilSlice[model.ScopeEffectID]{},
		CorrelationState:          model.ProcCorrelationResolved,
		Eligible:                  eligible,
		ActionAligned:             model.ProcTruthFalse,
		VerifierAligned:           model.ProcTruthUnknown,
		OutcomeSupported:          model.ProcTruthUnknown,
		LocalContext:              localCtx,
		SourceWatermark:           uint64(tx.Seq()),
		EvidenceRefs:              codec.NonNilSlice[string]{ep.RevisionID.String()},
		CreatedAtUS:               nowUS,
	}
	if err := usage.Validate(); err != nil {
		return nil, false, err
	}
	if err := saveProcedureUsageTx(tx, usage); err != nil {
		return nil, false, err
	}
	return &usage, true, nil
}

// MatchUntracked executes untracked skill delivery (commit 05cdbcfe):
//   - Requires NO workstream/episode anchor and writes ZERO procedure_usages rows.
//   - Independent of search_token_budget=0 tracking cap.
//   - Returns up to 2 matched ProcedureRevisions.
func (s *Service) MatchUntracked(ctx context.Context, req UntrackedMatchRequest) ([]model.ProcedureRevision, error) {
	if req.Context.Intent == IntentHistoryLookup || len(req.CandidateRevisions) == 0 {
		return nil, nil
	}
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	var out []model.ProcedureRevision
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		procs, err := loadCurrentProceduresByRevIDs(rx, req.CandidateRevisions)
		if err != nil {
			return err
		}
		includeProbationary := s.liveIncludeProbationary()
		cands := make([]UntrackedCandidate, 0, len(req.CandidateRevisions))
		for rank, revStr := range req.CandidateRevisions {
			row, ok := procs[revStr]
			if !ok {
				continue
			}
			pub := model.ProcedurePublicationState(row.PublicationState)
			if !includeProbationary && pub == model.ProcedureActiveProbationary {
				continue
			}
			var rev model.ProcedureRevision
			if err := json.Unmarshal([]byte(row.PayloadJSON), &rev); err != nil {
				return ErrStoreCorrupt
			}
			var gs *GlobalSupportState
			if row.SupportState != nil {
				v := GlobalSupportState(*row.SupportState)
				gs = &v
			}
			cands = append(cands, UntrackedCandidate{
				Revision:      rev,
				Publication:   pub,
				GlobalSupport: gs,
				LexicalRank:   uint32(rank),
			})
		}
		out = MatchUntrackedCandidates(req.Context, cands)
		return nil
	})
	return out, err
}

// BridgeFromDigests returns up to limit active authorized procedures whose evidence_refs
// overlap digestRefs, ranked by (overlap DESC, ActiveStable first, revision_id ASC).
func (s *Service) BridgeFromDigests(ctx context.Context, authRevs, digestRefs map[string]struct{}, limit int) []string {
	if s.store == nil || limit <= 0 || len(authRevs) == 0 || len(digestRefs) == 0 {
		return nil
	}
	revIDs := make([]string, 0, len(authRevs))
	for id := range authRevs {
		revIDs = append(revIDs, id)
	}
	var out []string
	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		procs, err := loadCurrentProceduresByRevIDs(rx, revIDs)
		if err != nil {
			return err
		}
		includeProbationary := s.liveIncludeProbationary()
		cands := make([]BridgeCandidate, 0, len(procs))
		for _, row := range procs {
			pub := model.ProcedurePublicationState(row.PublicationState)
			if !includeProbationary && pub == model.ProcedureActiveProbationary {
				continue
			}
			var rev model.ProcedureRevision
			if err := json.Unmarshal([]byte(row.PayloadJSON), &rev); err != nil {
				continue
			}
			cands = append(cands, BridgeCandidate{
				Revision:    rev,
				Publication: pub,
			})
		}
		out = BridgeFromDigests(cands, authRevs, digestRefs, limit)
		return nil
	})
	return out
}

// ConfirmReturn implements the real-stdout McpReturned post-delivery confirmation gate:
// advances ONLY originalReqID's still-current Routed usages whose procedure_revision_id
// is listed in returnedRevs from stage Routed -> Returned, idempotently keyed by ackReqID.
func (s *Service) ConfirmReturn(ctx context.Context, originalReqID, ackReqID string, returnedRevs []string) error {
	if s.store == nil || originalReqID == "" || ackReqID == "" {
		return ErrInvalidInput
	}
	if len(returnedRevs) == 0 || len(returnedRevs) > 2 {
		return ErrInvalidInput
	}
	seen := make(map[model.RevisionID]struct{}, len(returnedRevs))
	parsedRevs := make([]model.RevisionID, 0, len(returnedRevs))
	for _, raw := range returnedRevs {
		rev, err := model.ParseRevisionID(raw)
		if err != nil {
			return ErrInvalidInput
		}
		if _, dup := seen[rev]; dup {
			return ErrInvalidInput
		}
		seen[rev] = struct{}{}
		parsedRevs = append(parsedRevs, rev)
	}

	// Fast read-only pre-check: skip acquiring a write TX (and never write a
	// governance_audit_events row) when originalReqID has no matching tracked
	// route audit (e.g. untracked skill search or unproven-context DEFER).
	var hasMatch bool
	if err := s.store.WithReadTx(ctx, func(r *store.ReadTx) error {
		routePayload, found, err := loadRouteAudit(r, "proc-route:"+originalReqID)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		matches, err := matchRoutedAuditRefs(routePayload, parsedRevs)
		if err != nil {
			return err
		}
		hasMatch = len(matches) > 0
		return nil
	}); err != nil {
		return err
	}
	if !hasMatch {
		return nil
	}

	now := s.nowUS(0)
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Re-verify exact Routed usages committed by originalReqID BEFORE inserting
		// any governance_audit_events row so untracked/unproven requests never
		// pollute governance_audit_events.
		routePayload, found, err := loadRouteAudit(tx.ReadTx, "proc-route:"+originalReqID)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		matches, err := matchRoutedAuditRefs(routePayload, parsedRevs)
		if err != nil {
			return err
		}
		if len(matches) == 0 {
			return nil
		}

		// Check idempotency for ackReqID.
		ackPayloadBytes, err := json.Marshal(struct {
			OriginalRequestID string   `json:"original_request_id"`
			ReturnedRevs      []string `json:"returned_revs"`
			AlgorithmRevision string   `json:"algorithm_revision"`
		}{
			OriginalRequestID: originalReqID,
			ReturnedRevs:      returnedRevs,
			AlgorithmRevision: AlgorithmReturnV1,
		})
		if err != nil {
			return err
		}
		replayed, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      model.NewRevisionID().String(),
			RequestID:    "proc-return:" + ackReqID,
			Actor:        "mcp_client",
			Action:       "procedure_return",
			TargetKind:   "procedure",
			TargetID:     matches[0].ProcedureRevisionID.String(),
			OccurredAtUS: now,
			PayloadJSON:  string(ackPayloadBytes),
		})
		if err != nil {
			if errors.Is(err, store.ErrConflict) {
				return ErrConflict
			}
			return err
		}
		if replayed {
			return nil
		}

		for _, match := range matches {
			cur, err := loadCurrentProcedureUsage(tx.ReadTx, match.ProcedureUsageID.String())
			if err != nil {
				return err
			}
			if cur.UsageRevisionID != match.UsageRevisionID || cur.Stage != model.UsageStageRouted {
				return ErrInvalidInput
			}

			next := *cur
			next.UsageRevisionID = model.NewRevisionID()
			pred := cur.UsageRevisionID
			next.PredecessorRevisionID = &pred
			next.RevisionGeneration = cur.RevisionGeneration + 1
			next.Stage = model.UsageStageReturned
			next.SourceWatermark = uint64(tx.Seq())
			if now < cur.CreatedAtUS {
				now = cur.CreatedAtUS
			}
			next.CreatedAtUS = now
			next.CorrelationState = model.ProcCorrelationAmbiguous
			next.ActionAligned = model.ProcTruthFalse
			next.VerifierAligned = model.ProcTruthUnknown
			next.OutcomeSupported = model.ProcTruthFalse

			if err := cur.ValidateSuccessor(next); err != nil {
				return ErrInvalidInput
			}
			if err := saveProcedureUsageTx(tx, next); err != nil {
				return err
			}
		}
		return nil
	})
}

func matchRoutedAuditRefs(routePayload routeCommandAuditPayload, parsedRevs []model.RevisionID) ([]routedUsageAuditRef, error) {
	if len(routePayload.RoutedUsages) == 0 || len(routePayload.RoutedUsages) > 2 {
		return nil, nil
	}
	matches := make([]routedUsageAuditRef, 0, len(parsedRevs))
	for _, rev := range parsedRevs {
		var match *routedUsageAuditRef
		matchCount := 0
		for i := range routePayload.RoutedUsages {
			if routePayload.RoutedUsages[i].ProcedureRevisionID == rev {
				match = &routePayload.RoutedUsages[i]
				matchCount++
			}
		}
		if matchCount == 0 {
			continue
		}
		if matchCount > 1 {
			return nil, ErrInvalidInput
		}
		matches = append(matches, *match)
	}
	return matches, nil
}

// AdvanceUsageRequest advances an already-Returned ProcedureUsageRevision using
// physically aligned operations, bindings, attempts, and verified result evidence.
type AdvanceUsageRequest struct {
	UsageID                   model.ProcedureUsageID
	Stage                     model.ProcedureUsageStage
	AttemptIDs                []model.AttemptID
	ActionEpisodeRevisionIDs  []model.RevisionID
	VerificationEpisodeRevIDs []model.RevisionID
	ActionOperationRefs       []model.OperationID
	VerificationOperationRefs []model.OperationID
	WorkBindingRevisionRefs   []model.WorkBindingRevisionID
	ScopeEffectRefs           []model.ScopeEffectID
	EvidenceRefs              []string
	Constraints               model.ConstraintState
	PreviousConstraints       *model.ConstraintState
	Physical                  PhysicalContext
	StableMinOutcomeSupported uint32 // 0 -> service default (3)
	InlinePromotion           bool
	NowUS                     int64
}

// AdvanceUsageResult reports the updated usage revision and any inline promotion event.
type AdvanceUsageResult struct {
	Usage          model.ProcedureUsageRevision
	PromotionEvent *model.ProcedureStateEvent
}

// AdvanceUsage validates post-return timing and physical alignment, advances the
// usage revision monotonically, and optionally promotes ActiveProbationary -> ActiveStable
// when >= 3 strictly independent root tasks have Outcome + OutcomeSupported == True.
func (s *Service) AdvanceUsage(ctx context.Context, req AdvanceUsageRequest) (AdvanceUsageResult, error) {
	if s.store == nil {
		return AdvanceUsageResult{}, ErrInvalidInput
	}
	threshold := req.StableMinOutcomeSupported
	if threshold == 0 {
		threshold = s.liveStableMinOutcomeSupported()
	}
	if err := ValidatePromotionThreshold(threshold); err != nil {
		return AdvanceUsageResult{}, err
	}
	now := s.nowUS(req.NowUS)

	var out AdvanceUsageResult
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		cur, err := loadCurrentProcedureUsage(tx.ReadTx, req.UsageID.String())
		if err != nil {
			return err
		}
		if cur.Stage.Rank() < model.UsageStageReturned.Rank() {
			return fmt.Errorf(
				"%w: usage %s has not passed ConfirmReturn (stage=%s)",
				ErrInvalidInput, req.UsageID, cur.Stage,
			)
		}
		procRow, err := loadProcedureByRevision(tx.ReadTx, cur.ProcedureRevisionID.String())
		if err != nil {
			return err
		}
		var procRev model.ProcedureRevision
		if err := json.Unmarshal([]byte(procRow.PayloadJSON), &procRev); err != nil {
			return ErrStoreCorrupt
		}

		// Always enforce the persisted ConfirmReturn boundary so caller-supplied
		// Physical watermarks can never bypass OperationAfterReturn.
		wm, firstRet, err := loadUsageReturnBoundary(tx.ReadTx, req.UsageID.String())
		if err != nil {
			return err
		}
		if wm == 0 || firstRet <= 0 {
			return fmt.Errorf("%w: usage %s missing persisted return boundary", ErrInvalidInput, req.UsageID)
		}
		pctx := req.Physical
		pctx.ExposureWatermark = wm
		pctx.FirstReturnedTimeUS = firstRet

		// Gate every incoming operation through OperationAfterReturn!
		for _, opID := range append(slices.Clone(req.ActionOperationRefs), req.VerificationOperationRefs...) {
			opEntry, ok := pctx.Operations[opID]
			if !ok {
				return ErrInvalidInput
			}
			if !OperationAfterReturn(pctx.ExposureWatermark, pctx.FirstReturnedTimeUS, opEntry.Seq, pctx.InputObsByOp[opID]) {
				return fmt.Errorf("%w: operation %s occurred before return gate", ErrInvalidInput, opID)
			}
		}

		if now < cur.CreatedAtUS {
			return ErrInvalidInput
		}

		next := *cur
		next.UsageRevisionID = model.NewRevisionID()
		pred := cur.UsageRevisionID
		next.PredecessorRevisionID = &pred
		next.RevisionGeneration = cur.RevisionGeneration + 1
		if req.Stage.Rank() > next.Stage.Rank() {
			next.Stage = req.Stage
		}
		mergeSortedUnique(&next.AttemptIDs, req.AttemptIDs)
		mergeSortedUnique(&next.ActionEpisodeRevisionIDs, req.ActionEpisodeRevisionIDs)
		mergeSortedUnique(&next.VerificationEpisodeRevIDs, req.VerificationEpisodeRevIDs)
		mergeSortedUnique(&next.ActionOperationRefs, req.ActionOperationRefs)
		mergeSortedUnique(&next.VerificationOperationRefs, req.VerificationOperationRefs)
		mergeSortedUnique(&next.WorkBindingRevisionRefs, req.WorkBindingRevisionRefs)
		mergeSortedUnique(&next.ScopeEffectRefs, req.ScopeEffectRefs)
		mergeSortedUnique(&next.EvidenceRefs, req.EvidenceRefs)
		next.SourceWatermark = uint64(tx.Seq())
		next.CreatedAtUS = now

		resolved, adoptedAttempt, err := ValidatePhysicalUsage(pctx, next)
		if err != nil {
			return err
		}
		if adoptedAttempt != nil && next.Stage.Rank() < model.UsageStageAdopted.Rank() {
			next.Stage = model.UsageStageAdopted
		}
		if resolved {
			next.CorrelationState = model.ProcCorrelationResolved
		} else {
			next.CorrelationState = model.ProcCorrelationAmbiguous
		}
		if len(next.ActionOperationRefs) == 0 {
			next.ActionAligned = model.ProcTruthFalse
		} else if resolved {
			next.ActionAligned = model.ProcTruthTrue
		} else {
			next.ActionAligned = model.ProcTruthAmbiguous
		}

		if len(next.VerificationOperationRefs) == 0 {
			next.VerifierAligned = model.ProcTruthUnknown
		} else if resolved && adoptedAttempt != nil {
			att, ok := pctx.Attempts[*adoptedAttempt]
			if ok && att.Verification == model.VerifierPassed &&
				len(att.OutcomeRefs) > 0 &&
				verifiedResultRefs(pctx, next, *adoptedAttempt, att) &&
				procRev.Draft.CompletionExpr.Evaluate(req.Constraints, req.PreviousConstraints) == model.TruthTrue {
				next.VerifierAligned = model.ProcTruthTrue
			} else {
				next.VerifierAligned = model.ProcTruthFalse
			}
		} else {
			next.VerifierAligned = model.ProcTruthFalse
		}

		if next.Stage == model.UsageStageOutcome &&
			next.ActionAligned == model.ProcTruthTrue &&
			next.VerifierAligned == model.ProcTruthTrue &&
			next.CorrelationState == model.ProcCorrelationResolved {
			next.OutcomeSupported = model.ProcTruthTrue
		} else {
			next.OutcomeSupported = model.ProcTruthFalse
		}

		if err := cur.ValidateSuccessor(next); err != nil {
			return ErrInvalidInput
		}
		if err := saveProcedureUsageTx(tx, next); err != nil {
			return err
		}
		out.Usage = next

		if req.InlinePromotion && next.OutcomeSupported == model.ProcTruthTrue {
			ev, err := s.tryPromoteProcedureTx(tx, procRow, procRev, threshold, now)
			if err != nil {
				return err
			}
			out.PromotionEvent = ev
		}
		return nil
	})
	return out, err
}

// PromotionCohort describes a qualifying cohort of independent-task usages for stable promotion.
type PromotionCohort struct {
	ProcedureRevisionID model.RevisionID
	UsageRevisionRefs   []model.RevisionID
}

// FindPromotionCohorts finds procedures in ActiveProbationary that satisfy >= threshold
// Outcome+OutcomeSupported usages across strictly independent root tasks, with zero
// active local quarantines and zero active harm.
func (s *Service) FindPromotionCohorts(
	ctx context.Context,
	threshold uint32,
	occurredAtUS int64,
	target *model.RevisionID,
	limit int,
) ([]PromotionCohort, error) {
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	if err := ValidatePromotionThreshold(threshold); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	var selected []PromotionCohort
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		tasks, err := loadCurrentTasks(rx)
		if err != nil {
			return err
		}
		usages, err := loadCurrentOutcomeSupportedUsages(rx, target, MaxPromotionUsageScan)
		if err != nil {
			return err
		}
		groups := make(map[model.RevisionID][]model.ProcedureUsageRevision)
		for _, u := range usages {
			if u.CreatedAtUS > occurredAtUS {
				continue
			}
			if !IndependentTasks(tasks, []model.ProcedureUsageRevision{u}) {
				continue
			}
			groups[u.ProcedureRevisionID] = append(groups[u.ProcedureRevisionID], u)
		}

		revIDs := make([]model.RevisionID, 0, len(groups))
		for revID := range groups {
			revIDs = append(revIDs, revID)
		}
		slices.Sort(revIDs)

		for _, revID := range revIDs {
			allowed, err := promotionAllowed(rx, revID, occurredAtUS)
			if err != nil {
				return err
			}
			if !allowed {
				continue
			}
			cands := groups[revID]
			slices.SortFunc(cands, func(a, b model.ProcedureUsageRevision) int {
				if c := cmp.Compare(len(tasks[a.TaskID].RequestRootRefs), len(tasks[b.TaskID].RequestRootRefs)); c != 0 {
					return c
				}
				if c := cmp.Compare(a.TaskID, b.TaskID); c != 0 {
					return c
				}
				return cmp.Compare(a.UsageRevisionID, b.UsageRevisionID)
			})

			cohort := make([]model.ProcedureUsageRevision, 0, threshold)
			for _, u := range cands {
				cohort = append(cohort, u)
				if !IndependentTasks(tasks, cohort) {
					cohort = cohort[:len(cohort)-1]
				}
				if uint32(len(cohort)) == threshold {
					break
				}
			}
			if uint32(len(cohort)) == threshold {
				refs := make([]model.RevisionID, len(cohort))
				for i, u := range cohort {
					refs[i] = u.UsageRevisionID
				}
				selected = append(selected, PromotionCohort{
					ProcedureRevisionID: revID,
					UsageRevisionRefs:   refs,
				})
				if len(selected) == limit {
					break
				}
			}
		}
		return nil
	})
	return selected, err
}

// PromoteProcedureFromCohort validates a caller-specified cohort of current usages
// and atomically promotes the procedure from ActiveProbationary -> ActiveStable.
func (s *Service) PromoteProcedureFromCohort(
	ctx context.Context,
	procRevID model.RevisionID,
	threshold uint32,
	usageRevRefs []model.RevisionID,
	nowUS int64,
) (*model.ProcedureStateEvent, error) {
	if s.store == nil || len(usageRevRefs) > int(MaxPromotionThreshold) {
		return nil, ErrInvalidInput
	}
	if err := ValidatePromotionThreshold(threshold); err != nil {
		return nil, err
	}
	now := s.nowUS(nowUS)

	var promoted *model.ProcedureStateEvent
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		procRow, err := loadProcedureByRevision(tx.ReadTx, procRevID.String())
		if err != nil {
			return err
		}
		if !procRow.IsCurrent {
			return ErrInvalidInput
		}
		tasks, err := loadCurrentTasks(tx.ReadTx)
		if err != nil {
			return err
		}
		cohort := make([]model.ProcedureUsageRevision, 0, len(usageRevRefs))
		for _, ref := range usageRevRefs {
			u, err := loadCurrentUsageByRevID(tx.ReadTx, ref.String())
			if err != nil {
				return ErrInvalidInput
			}
			if u.ProcedureRevisionID != procRevID ||
				u.Stage != model.UsageStageOutcome ||
				u.OutcomeSupported != model.ProcTruthTrue ||
				u.CreatedAtUS > now {
				return ErrInvalidInput
			}
			cohort = append(cohort, *u)
		}
		if !IndependentTasks(tasks, cohort) {
			return ErrInvalidInput
		}
		if uint32(len(cohort)) < threshold {
			return nil
		}
		allowed, err := promotionAllowed(tx.ReadTx, procRevID, now)
		if err != nil {
			return err
		}
		if !allowed {
			return nil
		}
		ev, err := commitPromotionTx(tx, procRow, cohort, now)
		if err != nil {
			return err
		}
		promoted = ev
		return nil
	})
	return promoted, err
}

func (s *Service) tryPromoteProcedureTx(
	tx *store.Tx,
	procRow *store.Procedure,
	procRev model.ProcedureRevision,
	threshold uint32,
	nowUS int64,
) (*model.ProcedureStateEvent, error) {
	allowed, err := promotionAllowed(tx.ReadTx, procRev.RevisionID, nowUS)
	if err != nil || !allowed {
		return nil, err
	}
	tasks, err := loadCurrentTasks(tx.ReadTx)
	if err != nil {
		return nil, err
	}
	target := procRev.RevisionID
	usages, err := loadCurrentOutcomeSupportedUsages(tx.ReadTx, &target, MaxPromotionUsageScan)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(usages, func(a, b model.ProcedureUsageRevision) int {
		if c := cmp.Compare(len(tasks[a.TaskID].RequestRootRefs), len(tasks[b.TaskID].RequestRootRefs)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TaskID, b.TaskID); c != 0 {
			return c
		}
		return cmp.Compare(a.UsageRevisionID, b.UsageRevisionID)
	})
	cohort := make([]model.ProcedureUsageRevision, 0, threshold)
	for _, u := range usages {
		if u.CreatedAtUS > nowUS {
			continue
		}
		cohort = append(cohort, u)
		if !IndependentTasks(tasks, cohort) {
			cohort = cohort[:len(cohort)-1]
		}
		if uint32(len(cohort)) == threshold {
			return commitPromotionTx(tx, procRow, cohort, nowUS)
		}
	}
	return nil, nil
}

func commitPromotionTx(
	tx *store.Tx,
	procRow *store.Procedure,
	cohort []model.ProcedureUsageRevision,
	nowUS int64,
) (*model.ProcedureStateEvent, error) {
	refs := make([]string, len(cohort))
	for i, u := range cohort {
		refs[i] = u.UsageRevisionID.String()
	}
	slices.Sort(refs)
	from := model.ProcedureActiveProbationary
	ev := model.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID(),
		ProcedureRevisionID: model.RevisionID(procRow.RevisionID),
		FromState:           &from,
		ToState:             model.ProcedureActiveStable,
		Reason:              model.ProcReasonObjectiveSuccesses,
		ResumeState:         nil,
		EvidenceRefs:        codec.NonNilSlice[string](refs),
		CreatedAtUS:         nowUS,
	}
	if err := ev.Validate(); err != nil {
		return nil, err
	}
	if err := persistProcedureStateEventTx(tx, procRow, ev); err != nil {
		return nil, err
	}
	return &ev, nil
}

func promotionAllowed(r *store.ReadTx, revID model.RevisionID, occurredAtUS int64) (bool, error) {
	procRow, err := loadProcedureByRevision(r, revID.String())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if !procRow.IsCurrent || procRow.PublicationState != string(model.ProcedureActiveProbationary) {
		return false, nil
	}
	if procRow.ScopeKind == string(model.ScopeGlobal) &&
		(procRow.SupportState == nil || *procRow.SupportState != string(GlobalSupportValid)) {
		return false, nil
	}
	if ev, ok, err := loadCurrentProcedureStateEvent(r, revID.String()); err != nil {
		return false, err
	} else if ok && ev.CreatedAtUS > occurredAtUS {
		return false, nil
	}
	hasQ, err := hasActiveLocalQuarantine(r, revID.String())
	if err != nil || hasQ {
		return false, err
	}
	hasH, err := hasActiveHarm(r, revID.String())
	if err != nil || hasH {
		return false, err
	}
	return true, nil
}

// UsageFeedbackForRevision aggregates routed/executed/positive/negative/quarantine
// telemetry for distillation and AutoDream prioritization.
func (s *Service) UsageFeedbackForRevision(ctx context.Context, revID model.RevisionID) (*UsageFeedbackSummary, error) {
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	var out *UsageFeedbackSummary
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		summary := UsageFeedbackSummary{}
		if procRow, err := loadProcedureByRevision(rx, revID.String()); err == nil {
			pub := model.ProcedurePublicationState(procRow.PublicationState)
			summary.PublicationState = &pub
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}

		usages, err := loadCurrentUsagesByProcRev(rx, revID.String())
		if err != nil {
			return err
		}
		for _, u := range usages {
			summary.RoutedCount++
			if u.Stage.Rank() >= model.UsageStageAction.Rank() {
				summary.ExecutedCount++
			}
			if u.OutcomeSupported == model.ProcTruthTrue {
				summary.PositiveCount++
			}
		}

		negs, err := loadNegativesByProcRev(rx, revID.String())
		if err != nil {
			return err
		}
		for _, negRow := range negs {
			status := model.ProcedureNegativeReviewStatus(negRow.ReviewStatus)
			switch status {
			case "", model.ProcNegReviewPending:
				summary.NegativePendingCount++
			case model.ProcNegReviewUpheld:
				summary.NegativeUpheldCount++
			case model.ProcNegReviewDismissed, model.ProcNegReviewSuperseded:
				continue
			}
			if model.ProcedureNegativeLevel(negRow.Level) == model.ProcNegativeIneffective {
				summary.IneffectiveCount++
			} else {
				summary.HarmfulCount++
			}
			var neg model.ProcedureNegativeEvidence
			if err := json.Unmarshal([]byte(negRow.PayloadJSON), &neg); err == nil &&
				neg.Level == model.ProcNegativeSuspectedHarm && neg.LocalContext != nil {
				summary.QuarantinedContexts++
			}
			if negRow.UpdatedSeq > summary.LatestNegativeSeq {
				summary.LatestNegativeSeq = negRow.UpdatedSeq
			}
		}

		if summary.PublicationState != nil || summary.RoutedCount > 0 || summary.HasActiveNegativeSignal() {
			cp := summary
			out = &cp
		}
		return nil
	})
	return out, err
}

// SearchableProcedureRevisions returns current active procedure revision IDs.
//
// Deprecated: test-only helper retained through Wave 2 for
// tests/procedures_and_semantics; retire in Wave 3.
func (s *Service) SearchableProcedureRevisions(ctx context.Context, includeProbationary bool) (map[string]struct{}, error) {
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	out := make(map[string]struct{})
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		q := `SELECT revision_id FROM procedures WHERE is_current = 1 AND publication_state = 'active_stable'`
		if includeProbationary {
			q = `SELECT revision_id FROM procedures WHERE is_current = 1 AND publication_state IN ('active_stable', 'active_probationary')`
		}
		return sqliteutil.ForEach(rx.Conn(), q, func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = struct{}{}
			return nil
		})
	})
	return out, err
}

// --- Internal SQLite Helpers ---

func compileRelativeContext(
	r *store.ReadTx,
	rev model.ProcedureRevision,
	ep model.WorkEpisode,
	attempt *AttemptRecord,
	constraints model.ConstraintState,
) CompiledRelativeContext {
	completion := rev.Draft.CompletionExpr.Evaluate(constraints, nil)
	aligned := false
	if attempt != nil {
		usages, err := loadCurrentUsagesByProcRev(r, rev.RevisionID.String())
		if err == nil {
			for _, u := range usages {
				if u.TaskID == ep.TaskID && u.WorkstreamID == ep.WorkstreamID &&
					u.ActionAligned == model.ProcTruthTrue && len(u.ActionOperationRefs) > 0 &&
					slices.Contains(u.AttemptIDs, attempt.AttemptID) {
					aligned = true
					break
				}
			}
		}
	}
	var phase *ProcedurePhase
	if completion == model.TruthTrue {
		p := PhaseAlreadyCompleted
		phase = &p
	} else if completion == model.TruthFalse && aligned &&
		len(rev.Draft.Actions.Stages) == 1 && len(rev.Draft.Actions.Branches) == 0 {
		if attempt != nil && attempt.Verification == model.VerifierFailed {
			p := PhaseRecoverableDeviation
			phase = &p
		} else {
			p := PhaseInProgress
			phase = &p
		}
	}
	rel := CompiledRelativeContext{Phase: phase}
	if attempt != nil {
		rel.FailureSignatureKnown = true
		rel.FailureSignature = attempt.FailureSignature
	}
	return rel
}

func saveProcedureUsageTx(tx *store.Tx, u model.ProcedureUsageRevision) error {
	payload, err := json.Marshal(u)
	if err != nil {
		return err
	}
	var repoID, wtID *string
	if u.LocalContext.RepositoryID != nil {
		v := u.LocalContext.RepositoryID.String()
		repoID = &v
	}
	if u.LocalContext.WorktreeID != nil {
		v := u.LocalContext.WorktreeID.String()
		wtID = &v
	}
	return tx.UpsertProcedureUsage(store.ProcedureUsage{
		UsageRevisionID:     u.UsageRevisionID.String(),
		ProcedureUsageID:    u.ProcedureUsageID.String(),
		ProcedureRevisionID: u.ProcedureRevisionID.String(),
		IsCurrent:           true,
		TaskID:              u.TaskID.String(),
		WorkstreamID:        u.WorkstreamID.String(),
		RepositoryID:        repoID,
		WorktreeID:          wtID,
		OutcomeSupported:    string(u.OutcomeSupported),
		PayloadJSON:         string(payload),
	})
}

func persistProcedureStateEventTx(tx *store.Tx, procRow *store.Procedure, ev model.ProcedureStateEvent) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	var fromStr, resumeStr *string
	if ev.FromState != nil {
		v := string(*ev.FromState)
		fromStr = &v
	}
	if ev.ResumeState != nil {
		v := string(*ev.ResumeState)
		resumeStr = &v
	}
	if err := tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
		StateEventID:        ev.StateEventID.String(),
		ProcedureRevisionID: ev.ProcedureRevisionID.String(),
		FromState:           fromStr,
		ToState:             string(ev.ToState),
		Reason:              string(ev.Reason),
		ResumeState:         resumeStr,
		IsCurrent:           true,
		CreatedAtUS:         ev.CreatedAtUS,
		PayloadJSON:         string(payload),
	}); err != nil {
		return err
	}
	updated := *procRow
	updated.PublicationState = string(ev.ToState)
	updated.UpdatedSeq = 0 // let UpsertProcedure assign tx.Seq()
	if err := tx.UpsertProcedure(updated); err != nil {
		return err
	}
	return syncProcedureSearchDocTx(tx, updated)
}

func procedureSearchCurrentness(isCurrent bool) string {
	if isCurrent {
		return "current"
	}
	return "historical"
}

func procedureSearchLifecycle(pubState model.ProcedurePublicationState) string {
	switch pubState {
	case model.ProcedureSuperseded, model.ProcedureRolledBack, model.ProcedureSuspended:
		return "terminal"
	default:
		return "active"
	}
}

func findProcedureSearchDocIDs(r *store.ReadTx, revID string) ([]string, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT doc_id
		FROM search_docs
		WHERE doc_id = ?
		   OR (object_kind = 'procedure_revision' AND candidate_id = ?)
		ORDER BY doc_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID)
	stmt.BindText(2, revID)
	var ids []string
	for stmt.Step() {
		ids = append(ids, stmt.ColumnText(0))
	}
	return ids, stmt.Err()
}

// BuildProcedureSearchDoc builds the canonical search_docs object-projection
// row for a model.ProcedureRevision at the given publication state and currentness.
func BuildProcedureSearchDoc(
	rev model.ProcedureRevision,
	pubState model.ProcedurePublicationState,
	isCurrent bool,
	occurredAtUS int64,
	seq int64,
) store.SearchDoc {
	revID := rev.RevisionID.String()
	procID := rev.ProcedureID.String()
	objKind := "procedure_revision"
	cur := procedureSearchCurrentness(isCurrent)
	lifecycle := procedureSearchLifecycle(pubState)
	var repoID, wtID *string
	if rev.Draft.Scope.RepositoryID != "" {
		v := rev.Draft.Scope.RepositoryID.String()
		repoID = &v
	}
	if rev.Draft.Scope.WorktreeID != "" {
		v := rev.Draft.Scope.WorktreeID.String()
		wtID = &v
	}
	ts := rev.CreatedAtUS
	if occurredAtUS > 0 {
		ts = occurredAtUS
	}
	parts := []string{rev.Draft.Title, rev.Draft.Summary}
	parts = append(parts, rev.Draft.Actions.Stages...)
	parts = append(parts, rev.Draft.When.Goals...)
	return store.SearchDoc{
		DocID:                 revID,
		RowVariant:            "object",
		CandidateID:           &revID,
		SourceRef:             &procID,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          repoID,
		WorktreeID:            wtID,
		EventTimeUS:           ts,
		RecordedAtUS:          ts,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  strings.Join(parts, "\n"),
		UpdatedSeq:            seq,
	}
}

// SyncProcedureSearchDocTx atomically projects rev into search_docs (marking any
// parent revision search_docs historical when isCurrent is true, and preserving
// existing metadata columns and legacy `search:object:` text on existing rows).
// Shared by both internal/procedure and internal/governance.
func SyncProcedureSearchDocTx(
	tx *store.Tx,
	rev model.ProcedureRevision,
	pubState model.ProcedurePublicationState,
	isCurrent bool,
	occurredAtUS int64,
) error {
	if tx == nil {
		return ErrInvalidInput
	}
	if isCurrent && rev.ParentRevisionID != nil {
		parentIDs, err := findProcedureSearchDocIDs(tx.ReadTx, rev.ParentRevisionID.String())
		if err != nil {
			return err
		}
		for _, docID := range parentIDs {
			prevDoc, err := tx.GetSearchDoc(docID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				return err
			}
			hist := "historical"
			prevDoc.Currentness = &hist
			prevDoc.UpdatedSeq = tx.Seq()
			if _, err := tx.UpsertSearchDoc(*prevDoc); err != nil {
				return err
			}
		}
	}
	doc := BuildProcedureSearchDoc(rev, pubState, isCurrent, occurredAtUS, tx.Seq())
	return upsertProcedureSearchDocTx(tx, doc)
}

func upsertProcedureSearchDocTx(tx *store.Tx, doc store.SearchDoc) error {
	docIDs, err := findProcedureSearchDocIDs(tx.ReadTx, doc.DocID)
	if err != nil {
		return err
	}
	if len(docIDs) == 0 {
		_, err := tx.UpsertSearchDoc(doc)
		return err
	}
	for _, existingID := range docIDs {
		existing, err := tx.GetSearchDoc(existingID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return err
		}
		updated := doc
		updated.DocID = existing.DocID
		if updated.SourceKind == nil {
			updated.SourceKind = existing.SourceKind
		}
		if updated.SuppressionRefHash == nil {
			updated.SuppressionRefHash = existing.SuppressionRefHash
		}
		if updated.SourceRole == nil {
			updated.SourceRole = existing.SourceRole
		}
		if updated.ContentTrust == nil {
			updated.ContentTrust = existing.ContentTrust
		}
		if updated.CaptureCompleteness == nil {
			updated.CaptureCompleteness = existing.CaptureCompleteness
		}
		if updated.SourceSequence == 0 {
			updated.SourceSequence = existing.SourceSequence
		}
		if existing.Text != "" && strings.HasPrefix(existing.DocID, "search:object:") {
			updated.Text = existing.Text
		}
		updated.UpdatedSeq = tx.Seq()
		if _, err := tx.UpsertSearchDoc(updated); err != nil {
			return err
		}
	}
	return nil
}

func syncProcedureSearchDocTx(tx *store.Tx, proc store.Procedure) error {
	var pr model.ProcedureRevision
	if err := json.Unmarshal([]byte(proc.PayloadJSON), &pr); err == nil && pr.RevisionID.String() == proc.RevisionID {
		doc := BuildProcedureSearchDoc(
			pr, model.ProcedurePublicationState(proc.PublicationState), proc.IsCurrent, proc.CreatedAtUS, tx.Seq(),
		)
		return upsertProcedureSearchDocTx(tx, doc)
	}
	cur := procedureSearchCurrentness(proc.IsCurrent)
	lifecycle := procedureSearchLifecycle(model.ProcedurePublicationState(proc.PublicationState))
	revID := proc.RevisionID
	procID := proc.ProcedureID
	objKind := "procedure_revision"
	doc := store.SearchDoc{
		DocID:                 revID,
		RowVariant:            "object",
		CandidateID:           &revID,
		SourceRef:             &procID,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          proc.RepositoryID,
		WorktreeID:            proc.WorktreeID,
		EventTimeUS:           proc.CreatedAtUS,
		RecordedAtUS:          proc.CreatedAtUS,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  strings.Join([]string{proc.Title, proc.Summary}, "\n"),
		UpdatedSeq:            tx.Seq(),
	}
	return upsertProcedureSearchDocTx(tx, doc)
}

func loadEpisodeByRevision(r *store.ReadTx, revID string) (model.WorkEpisode, bool, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT payload_json FROM work_episodes WHERE revision_id = ? AND is_current = 1`)
	if err != nil {
		return model.WorkEpisode{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID)
	if !stmt.Step() {
		return model.WorkEpisode{}, false, stmt.Err()
	}
	var ep model.WorkEpisode
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ep); err != nil {
		return model.WorkEpisode{}, false, ErrStoreCorrupt
	}
	return ep, true, nil
}

func loadCurrentProceduresByRevIDs(r *store.ReadTx, revIDs []string) (map[string]store.Procedure, error) {
	out := make(map[string]store.Procedure, len(revIDs))
	if len(revIDs) == 0 {
		return out, nil
	}
	unique := make([]string, 0, len(revIDs))
	seen := make(map[string]struct{}, len(revIDs))
	for _, id := range revIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	for start := 0; start < len(unique); start += procQueryBatchSize {
		chunk := unique[start:min(start+procQueryBatchSize, len(unique))]
		q := `SELECT revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
		             publication_state, support_state, title, summary,
		             created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		      FROM procedures
		      WHERE is_current = 1 AND revision_id IN (` + sqliteutil.Placeholders(len(chunk)) + `)`
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		if err := sqliteutil.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			row := scanProcRow(stmt)
			out[row.RevisionID] = row
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func loadProcedureByRevision(r *store.ReadTx, revID string) (*store.Procedure, error) {
	row, err := r.GetProcedureByRef(revID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return row, nil
}
