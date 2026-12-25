package procedure

import (
	"cmp"
	"slices"

	"evertrace/internal/model"
)

// CompiledRelativeContext holds the phase and optional failure signature inferred
// for a procedure candidate, supporting fail-safe unknown-context quarantine checks.
type CompiledRelativeContext struct {
	Phase                 *ProcedurePhase
	FailureSignatureKnown bool
	FailureSignature      *string
}

// QuarantineRelevant reports whether a stored local quarantine context applies to
// the current execution context. Missing repository/worktree/phase/failure_signature
// fail-safe to TRUE so unknown contexts never bypass a localized quarantine.
func (c CompiledRelativeContext) QuarantineRelevant(
	prior model.ProcedureLocalContext,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
) bool {
	if repoID != nil && (prior.RepositoryID == nil || *prior.RepositoryID != *repoID) {
		return false
	}
	if wtID != nil && (prior.WorktreeID == nil || *prior.WorktreeID != *wtID) {
		return false
	}
	if c.Phase != nil && prior.Phase != c.Phase.ToUsagePhase() {
		return false
	}
	if c.FailureSignatureKnown && !equalStringPtr(prior.FailureSignature, c.FailureSignature) {
		return false
	}
	return true
}

// LocalContextCompatible checks exact equality of two ProcedureLocalContexts.
func LocalContextCompatible(a, b model.ProcedureLocalContext) bool {
	return a.Equal(b)
}

func equalStringPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// Route evaluates up to MaxCandidates tracked procedure candidates against Kleene
// 3-valued constraint logic, enforcing <= 1 Apply + <= 1 Defer and NEVER two
// ActiveProbationary procedures simultaneously.
func Route(
	ctx RouteContext,
	candidates []Candidate,
	current model.ConstraintState,
	previous *model.ConstraintState,
	scenarioFresh bool,
	unresolvedCompeting bool,
	siblingExploration bool,
	explicitReuse bool,
) RouteResult {
	if ctx.Intent == IntentHistoryLookup {
		return RouteResult{Status: StatusHistoryLookupBypass}
	}
	if len(candidates) > MaxCandidates {
		return emptyRouteResult()
	}
	mode := GuidanceNormal
	if !explicitReuse && (unresolvedCompeting || siblingExploration) {
		mode = GuidanceGuardrailOnly
	}
	routed := make([]RoutedProcedure, 0, len(candidates))
	for _, cand := range candidates {
		if item, ok := EvaluateCandidate(ctx, cand, current, previous, scenarioFresh, mode); ok {
			routed = append(routed, item)
		}
	}
	return SelectRouteResult(routed)
}

// RouteWithQuarantines runs tracked routing while applying localized quarantine
// demotions (including fail-safe quarantine_context_unknown when phase or
// failure_signature is unknown) BEFORE final slot selection so <= 1 Apply + <= 1 Defer
// and double-probationary prevention hold after demotion.
func RouteWithQuarantines(
	ctx RouteContext,
	candidates []Candidate,
	current model.ConstraintState,
	previous *model.ConstraintState,
	scenarioFresh bool,
	unresolvedCompeting bool,
	siblingExploration bool,
	explicitReuse bool,
	quarantines map[model.RevisionID][]model.ProcedureLocalContext,
	relContexts map[model.RevisionID]CompiledRelativeContext,
) RouteResult {
	if ctx.Intent == IntentHistoryLookup {
		return RouteResult{Status: StatusHistoryLookupBypass}
	}
	if len(candidates) > MaxCandidates {
		return emptyRouteResult()
	}
	mode := GuidanceNormal
	if !explicitReuse && (unresolvedCompeting || siblingExploration) {
		mode = GuidanceGuardrailOnly
	}
	routed := make([]RoutedProcedure, 0, len(candidates))
	for _, cand := range candidates {
		item, ok := EvaluateCandidate(ctx, cand, current, previous, scenarioFresh, mode)
		if !ok {
			continue
		}
		if qList := quarantines[cand.Revision.RevisionID]; len(qList) > 0 {
			rel, hasRel := relContexts[cand.Revision.RevisionID]
			if !hasRel {
				rel = CompiledRelativeContext{
					Phase:                 cand.Phase,
					FailureSignatureKnown: false,
				}
				if sig := extractFailureSignature(current); sig != nil {
					rel.FailureSignatureKnown = true
					rel.FailureSignature = sig
				}
			}
			if ApplyQuarantineOverride(&item, qList, rel, ctx.RepositoryID, ctx.WorktreeID) {
				// Demoted to Defer + GuardrailOnly.
			}
		}
		routed = append(routed, item)
	}
	return SelectRouteResult(routed)
}

// ApplyQuarantineOverride demotes item in-place to Defer + GuardrailOnly if any
// localized quarantine context applies (or if phase/failure_signature is unknown).
func ApplyQuarantineOverride(
	item *RoutedProcedure,
	quarantines []model.ProcedureLocalContext,
	rel CompiledRelativeContext,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
) bool {
	if item == nil || len(quarantines) == 0 {
		return false
	}
	matched := false
	for _, prior := range quarantines {
		if rel.QuarantineRelevant(prior, repoID, wtID) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	item.Decision = DecisionDefer
	item.RouteProof.Decision = DecisionDefer
	item.Mode = GuidanceGuardrailOnly
	if rel.Phase == nil || !rel.FailureSignatureKnown {
		item.Reason = ReasonQuarantineContextUnknown
	} else {
		item.Reason = ReasonLocalQuarantine
	}
	item.Actions = nil
	if item.Done != nil {
		item.Done.Success = []string{}
	}
	return true
}

// EvaluateCandidate evaluates a single procedure candidate under Kleene 3-valued logic.
func EvaluateCandidate(
	ctx RouteContext,
	cand Candidate,
	current model.ConstraintState,
	previous *model.ConstraintState,
	scenarioFresh bool,
	mode GuidanceMode,
) (RoutedProcedure, bool) {
	if !scopeMatches(cand.Revision.Draft.Scope, ctx) {
		return RoutedProcedure{}, false
	}
	if cand.Publication != model.ProcedureActiveProbationary && cand.Publication != model.ProcedureActiveStable {
		return RoutedProcedure{}, false
	}
	if cand.Revision.Draft.Scope.Kind == model.ScopeGlobal {
		if cand.GlobalSupport == nil || *cand.GlobalSupport != GlobalSupportValid {
			return RoutedProcedure{}, false
		}
	}
	if cand.Phase != nil && (*cand.Phase == PhaseAlreadyCompleted || *cand.Phase == PhaseIncompatible) {
		return RoutedProcedure{}, false
	}

	app := cand.Revision.Draft.ApplicabilityExpr.Evaluate(current, previous)
	avoid := cand.Revision.Draft.AvoidExpr.Evaluate(current, previous)
	completion := cand.Revision.Draft.CompletionExpr.Evaluate(current, previous)
	if app == model.TruthFalse || avoid == model.TruthTrue || completion == model.TruthTrue {
		return RoutedProcedure{}, false
	}

	recoverable := cand.Phase == nil ||
		*cand.Phase != PhaseRecoverableDeviation ||
		len(cand.Revision.Draft.Actions.Branches) > 0 ||
		len(cand.Revision.Draft.Done.Abort) > 0

	var decision Decision
	var reason string
	switch {
	case !scenarioFresh:
		decision = DecisionDefer
		reason = ReasonInsufficientContext
	case cand.Phase == nil ||
		app == model.TruthUnknown ||
		avoid == model.TruthUnknown ||
		completion == model.TruthUnknown ||
		!recoverable:
		decision = DecisionDefer
		reason = ReasonUnknownCondition
	default:
		decision = DecisionApply
		reason = ReasonApplicable
	}

	guardrail := mode == GuidanceGuardrailOnly
	var actions *model.ProcedureActions
	if !guardrail && decision == DecisionApply {
		cp := cloneProcedureActions(cand.Revision.Draft.Actions)
		actions = &cp
	}
	var done *model.ProcedureDone
	if guardrail {
		done = &model.ProcedureDone{
			Success: []string{},
			Abort:   slices.Clone(cand.Revision.Draft.Done.Abort),
			Verify:  slices.Clone(cand.Revision.Draft.Done.Verify),
		}
	} else if decision == DecisionApply {
		done = &model.ProcedureDone{
			Success: slices.Clone(cand.Revision.Draft.Done.Success),
			Abort:   slices.Clone(cand.Revision.Draft.Done.Abort),
			Verify:  slices.Clone(cand.Revision.Draft.Done.Verify),
		}
	}

	var phaseCopy *ProcedurePhase
	if cand.Phase != nil {
		v := *cand.Phase
		phaseCopy = &v
	}

	return RoutedProcedure{
		ProcedureID: cand.Revision.ProcedureID,
		RevisionID:  cand.Revision.RevisionID,
		Decision:    decision,
		Publication: cand.Publication,
		Mode:        mode,
		Reason:      reason,
		Phase:       phaseCopy,
		LexicalRank: cand.LexicalRank,
		Actions:     actions,
		Avoid:       slices.Clone(cand.Revision.Draft.Actions.Avoid),
		Done:        done,
		Excludes:    slices.Clone(cand.Revision.Draft.When.Excludes),
		Pitfalls:    slices.Clone(cand.Revision.Draft.Pitfalls),
		RouteProof: RouteProof{
			ProcedureID:      cand.Revision.ProcedureID,
			RevisionID:       cand.Revision.RevisionID,
			Decision:         decision,
			Publication:      cand.Publication,
			TaskID:           ctx.TaskID,
			RepositoryID:     ctx.RepositoryID,
			WorktreeID:       ctx.WorktreeID,
			Phase:            phaseCopy,
			FailureSignature: extractFailureSignature(current),
			Eligibility:      app,
		},
	}, true
}

// SelectRouteResult enforces deterministic ranking, <= 1 Apply + <= 1 Defer,
// and NEVER returns two ActiveProbationary items simultaneously.
func SelectRouteResult(routed []RoutedProcedure) RouteResult {
	if len(routed) == 0 {
		return emptyRouteResult()
	}
	sorted := slices.Clone(routed)
	slices.SortFunc(sorted, compareRouteRank)

	var applyItem *RoutedProcedure
	applyIdx := -1
	for i := range sorted {
		if sorted[i].Decision == DecisionApply {
			cp := sorted[i]
			applyItem = &cp
			applyIdx = i
			break
		}
	}
	if applyIdx >= 0 {
		sorted = append(sorted[:applyIdx], sorted[applyIdx+1:]...)
	}

	applyProbationary := applyItem != nil && applyItem.Publication == model.ProcedureActiveProbationary
	var deferItem *RoutedProcedure
	for i := range sorted {
		if sorted[i].Decision != DecisionDefer {
			continue
		}
		if applyProbationary && sorted[i].Publication == model.ProcedureActiveProbationary {
			continue
		}
		cp := sorted[i]
		deferItem = &cp
		break
	}

	items := make([]RoutedProcedure, 0, 2)
	if applyItem != nil {
		items = append(items, *applyItem)
	}
	if deferItem != nil {
		items = append(items, *deferItem)
	}
	if len(items) == 0 {
		return emptyRouteResult()
	}
	return RouteResult{
		Status: StatusOK,
		Items:  items,
	}
}

func compareRouteRank(a, b RoutedProcedure) int {
	if c := cmp.Compare(a.Decision.rank(), b.Decision.rank()); c != 0 {
		return c
	}
	if c := cmp.Compare(pubRank(a.Publication), pubRank(b.Publication)); c != 0 {
		return c
	}
	if c := cmp.Compare(phaseOptOrder(a.Phase), phaseOptOrder(b.Phase)); c != 0 {
		return c
	}
	if c := cmp.Compare(a.LexicalRank, b.LexicalRank); c != 0 {
		return c
	}
	return cmp.Compare(a.ProcedureID, b.ProcedureID)
}

func pubRank(p model.ProcedurePublicationState) int {
	if p == model.ProcedureActiveStable {
		return 0
	}
	return 1
}

func phaseOptOrder(p *ProcedurePhase) int {
	if p == nil {
		return 0
	}
	return p.order()
}

func scopeMatches(scope model.Scope, ctx RouteContext) bool {
	switch scope.Kind {
	case model.ScopeGlobal:
		return true
	case model.ScopeRepository:
		return ctx.RepositoryID != nil && *ctx.RepositoryID == scope.RepositoryID
	case model.ScopeWorktree:
		return ctx.RepositoryID != nil && *ctx.RepositoryID == scope.RepositoryID &&
			ctx.WorktreeID != nil && *ctx.WorktreeID == scope.WorktreeID
	default:
		return false
	}
}

func extractFailureSignature(state model.ConstraintState) *string {
	for _, b := range state.Bindings {
		if b.Field == model.FieldFailureSignature && b.Value.Kind == model.ConstraintValueText {
			v := b.Value.Text
			return &v
		}
	}
	return nil
}

func emptyRouteResult() RouteResult {
	return RouteResult{
		Status: StatusNoApplicable,
		Items:  nil,
	}
}

func cloneProcedureActions(a model.ProcedureActions) model.ProcedureActions {
	branches := make([]model.ProcedureBranch, len(a.Branches))
	for i, br := range a.Branches {
		branches[i] = model.ProcedureBranch{
			Label:     br.Label,
			Condition: br.Condition,
			Stages:    slices.Clone(br.Stages),
		}
	}
	return model.ProcedureActions{
		Stages:   slices.Clone(a.Stages),
		Branches: branches,
		Avoid:    slices.Clone(a.Avoid),
	}
}

// --- Untracked Skill Delivery (Commit 05cdbcfe) ---

// UntrackedCandidate represents a candidate revision for untracked skill delivery.
type UntrackedCandidate struct {
	Revision      model.ProcedureRevision
	Publication   model.ProcedurePublicationState
	GlobalSupport *GlobalSupportState
	LexicalRank   uint32
}

// MatchUntrackedCandidates implements the untracked skill delivery contract (05cdbcfe):
//   - Evaluates expressions against minimal baseline {revision_active: true}
//   - Requires matching scope, active publication (probationary or stable), valid global support
//   - Rejects only app == False || avoid == True || done == True (Unknown passes!)
//   - Ranks (ActiveStable first, lexical_rank ASC, procedure_id ASC)
//   - Caps to max 2 deliveries, independent of search_token_budget=0 tracking cap
func MatchUntrackedCandidates(ctx RouteContext, candidates []UntrackedCandidate) []model.ProcedureRevision {
	if ctx.Intent == IntentHistoryLookup || len(candidates) == 0 {
		return nil
	}
	baseline := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
		},
	}
	type ranked struct {
		stability int
		lexRank   uint32
		rev       model.ProcedureRevision
	}
	matched := make([]ranked, 0, len(candidates))
	for _, cand := range candidates {
		if cand.Publication != model.ProcedureActiveProbationary && cand.Publication != model.ProcedureActiveStable {
			continue
		}
		if !scopeMatches(cand.Revision.Draft.Scope, ctx) {
			continue
		}
		if cand.Revision.Draft.Scope.Kind == model.ScopeGlobal {
			if cand.GlobalSupport == nil || *cand.GlobalSupport != GlobalSupportValid {
				continue
			}
		}
		app := cand.Revision.Draft.ApplicabilityExpr.Evaluate(baseline, nil)
		avoid := cand.Revision.Draft.AvoidExpr.Evaluate(baseline, nil)
		done := cand.Revision.Draft.CompletionExpr.Evaluate(baseline, nil)
		if app == model.TruthFalse || avoid == model.TruthTrue || done == model.TruthTrue {
			continue
		}
		matched = append(matched, ranked{
			stability: pubRank(cand.Publication),
			lexRank:   cand.LexicalRank,
			rev:       cand.Revision,
		})
	}
	slices.SortFunc(matched, func(a, b ranked) int {
		if c := cmp.Compare(a.stability, b.stability); c != 0 {
			return c
		}
		if c := cmp.Compare(a.lexRank, b.lexRank); c != 0 {
			return c
		}
		return cmp.Compare(a.rev.ProcedureID, b.rev.ProcedureID)
	})
	if len(matched) > MaxUntrackedDeliveries {
		matched = matched[:MaxUntrackedDeliveries]
	}
	out := make([]model.ProcedureRevision, len(matched))
	for i, m := range matched {
		out[i] = m.rev
	}
	return out
}

// --- Digest-to-Procedure Bridging ---

// CollectDigestBridgeRefs collects each semantic_digest_id plus up to 12 selected_direct_refs
// per matched digest for bridging into overlapping procedures.
func CollectDigestBridgeRefs(digests []model.SemanticDigest) map[string]struct{} {
	refs := make(map[string]struct{})
	for _, d := range digests {
		if d.SemanticDigestID != "" {
			refs[d.SemanticDigestID.String()] = struct{}{}
		}
		limit := len(d.SelectedDirectRefs)
		if limit > MaxDigestBridgeDirectRefs {
			limit = MaxDigestBridgeDirectRefs
		}
		for _, r := range d.SelectedDirectRefs[:limit] {
			refs[r] = struct{}{}
		}
	}
	return refs
}

// BridgeCandidate represents an active authorized procedure revision eligible for digest bridging.
type BridgeCandidate struct {
	Revision    model.ProcedureRevision
	Publication model.ProcedurePublicationState
}

// BridgeFromDigests selects up to limit active authorized procedures whose evidence_refs
// overlap digestRefs, ranked by (overlap DESC, ActiveStable first, revision_id ASC).
func BridgeFromDigests(candidates []BridgeCandidate, authRevs, digestRefs map[string]struct{}, limit int) []string {
	if limit <= 0 || len(authRevs) == 0 || len(digestRefs) == 0 {
		return nil
	}
	type hit struct {
		overlap   int
		stability int
		revID     string
	}
	hits := make([]hit, 0)
	for _, cand := range candidates {
		revStr := cand.Revision.RevisionID.String()
		if _, authorized := authRevs[revStr]; !authorized {
			continue
		}
		if cand.Publication != model.ProcedureActiveProbationary && cand.Publication != model.ProcedureActiveStable {
			continue
		}
		overlap := 0
		for _, r := range cand.Revision.Draft.EvidenceRefs {
			if _, ok := digestRefs[r]; ok {
				overlap++
			}
		}
		if overlap > 0 {
			hits = append(hits, hit{
				overlap:   overlap,
				stability: pubRank(cand.Publication),
				revID:     revStr,
			})
		}
	}
	slices.SortFunc(hits, func(a, b hit) int {
		if c := cmp.Compare(b.overlap, a.overlap); c != 0 {
			return c
		}
		if c := cmp.Compare(a.stability, b.stability); c != 0 {
			return c
		}
		return cmp.Compare(a.revID, b.revID)
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.revID
	}
	return out
}
