package procedure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type InputObsTiming struct {
	ObservationID       model.SourceObservationID
	ObsSeq              uint64
	ReceiptRecordedAtUS int64
}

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

func ValidatePromotionThreshold(threshold uint32) error {
	if threshold < MinPromotionThreshold || threshold > MaxPromotionThreshold {
		return fmt.Errorf("%w: promotion threshold %d out of [3..=256]", ErrInvalidInput, threshold)
	}
	return nil
}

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

func (s *Service) LiveIncludeProbationary() bool {
	return s.liveIncludeProbationary()
}

func (s *Service) LiveStableMinOutcomeSupported() uint32 {
	return s.liveStableMinOutcomeSupported()
}

func (s *Service) nowUS(override int64) int64 {
	if override > 0 {
		return override
	}
	return s.clock()
}

type routeCommandAuditPayload struct {
	AlgorithmRevision string                `json:"algorithm_revision"`
	RoutedUsages      []routedUsageAuditRef `json:"routed_usages"`
}

type routedUsageAuditRef struct {
	ProcedureUsageID    model.ProcedureUsageID `json:"procedure_usage_id"`
	UsageRevisionID     model.RevisionID       `json:"usage_revision_id"`
	ProcedureRevisionID model.RevisionID       `json:"procedure_revision_id"`
}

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
		return nil, false, nil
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
			return nil, false, nil
		}
		if existing.Stage != model.UsageStageRouted {
			return existing, false, nil
		}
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

// ConfirmReturn idempotently (by ackReqID) advances originalReqID's still-current Routed usages
// matching returnedRevs to Returned; no-ops without audit writes if no tracked route audit exists.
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
	StableMinOutcomeSupported uint32
	InlinePromotion           bool
	NowUS                     int64
}

type AdvanceUsageResult struct {
	Usage          model.ProcedureUsageRevision
	PromotionEvent *model.ProcedureStateEvent
}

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

type PromotionCohort struct {
	ProcedureRevisionID model.RevisionID
	UsageRevisionRefs   []model.RevisionID
}
