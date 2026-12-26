package dream

import (
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/textguard"
)

// groupIndices partitions items using Union-Find with path compression.
func groupIndices[T any](items []T, edge func(a, b T) bool) [][]int {
	n := len(items)
	if n == 0 {
		return nil
	}
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	find := func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			if edge(items[i], items[j]) {
				ra, rb := find(i), find(j)
				if ra != rb {
					parent[rb] = ra
				}
			}
		}
	}
	// Preserve deterministic root order (ascending root index).
	order := make([]int, 0)
	byRoot := make(map[int][]int)
	for i := 0; i < n; i++ {
		r := find(i)
		if _, seen := byRoot[r]; !seen {
			order = append(order, r)
		}
		byRoot[r] = append(byRoot[r], i)
	}
	groups := make([][]int, 0, len(order))
	for _, r := range order {
		groups = append(groups, byRoot[r])
	}
	return groups
}

func formatReviewReason(shortReason *string) string {
	if shortReason == nil {
		return Kind
	}
	clean := textguard.SanitizeSingleLine(*shortReason, 120)
	if clean == "" {
		return Kind
	}
	return Kind + ":" + clean
}

func digestFeatureSet(d model.SemanticDigest) map[string]struct{} {
	var sb strings.Builder
	if d.Application.KeyInsight != nil {
		sb.WriteString(*d.Application.KeyInsight)
		sb.WriteByte(' ')
	}
	if d.Application.Approach != nil {
		sb.WriteString(*d.Application.Approach)
	}
	return textguard.FeatureSet(sb.String())
}

func mergeBoundedRefs(existing, added []string, capLen int) codec.NonNilSlice[string] {
	seen := make(map[string]struct{}, len(existing)+len(added))
	for _, r := range existing {
		if r == "" {
			continue
		}
		seen[r] = struct{}{}
	}
	for _, r := range added {
		if len(seen) >= capLen {
			break
		}
		if r == "" {
			continue
		}
		seen[r] = struct{}{}
	}
	out := make(codec.NonNilSlice[string], 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	slices.Sort(out)
	if len(out) > capLen {
		out = out[:capLen]
	}
	return out
}

func sortedUniqueStrings(vals []string) codec.NonNilSlice[string] {
	if len(vals) == 0 {
		return codec.NonNilSlice[string]{}
	}
	cp := make([]string, 0, len(vals))
	for _, v := range vals {
		if v != "" {
			cp = append(cp, v)
		}
	}
	slices.Sort(cp)
	cp = slices.Compact(cp)
	if cp == nil {
		return codec.NonNilSlice[string]{}
	}
	return codec.NonNilSlice[string](cp)
}

func sortedUniqueRevisions(revs []model.RevisionID) codec.NonNilSlice[model.RevisionID] {
	if len(revs) == 0 {
		return codec.NonNilSlice[model.RevisionID]{}
	}
	cp := slices.Clone(revs)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	return codec.NonNilSlice[model.RevisionID](cp)
}

func buildRefinedAtomDraft(base model.AtomDraft, refined llm.DeepDreamRefinedAtom, mergedEvidenceRefs codec.NonNilSlice[string]) (model.AtomDraft, bool) {
	if base.Kind.IsNormative() && !refined.AtomKind.IsNormative() {
		return model.AtomDraft{}, false
	}
	val := refined.Value.ToModelAtomValue()
	textguard.NormalizeAtomValue(&val)
	if !textguard.ValidateAtomValueQuality(val) {
		return model.AtomDraft{}, false
	}
	appExpr := base.ApplicabilityExpr
	if refined.ApplicabilityExpr != nil {
		appExpr = model.SanitizeLLMApplicability(*refined.ApplicabilityExpr)
	}
	epistemic := base.EpistemicStatus
	if refined.AtomKind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	} else if base.EpistemicStatus == model.EpistemicNotApplicable && refined.AtomKind != model.AtomKindAnnotation {
		epistemic = model.EpistemicUnverified
	}
	draft := base
	draft.Kind = refined.AtomKind
	draft.EpistemicStatus = epistemic
	draft.Value = val
	draft.ApplicabilityExpr = appExpr
	draft.EvidenceRefs = mergedEvidenceRefs
	if err := draft.ValidateUnprivileged(); err != nil {
		return model.AtomDraft{}, false
	}
	return draft, true
}

func buildRefinedProcedureDraft(base model.ProcedureDraft, refined llm.ProviderProcedureContent, mergedEvidenceRefs codec.NonNilSlice[string]) (model.ProcedureDraft, bool) {
	if refined.StageAlignment != nil {
		return model.ProcedureDraft{}, false
	}
	pitfalls := make(codec.NonNilSlice[string], len(refined.Pitfalls))
	copy(pitfalls, refined.Pitfalls)
	draft := model.ProcedureDraft{
		Scope:               base.Scope,
		Title:               refined.Title,
		Summary:             refined.Summary,
		Kind:                refined.ProcedureKind,
		When:                refined.When,
		ConditionIRVersion:  1,
		ApplicabilityExpr:   refined.ApplicabilityExpr,
		AvoidExpr:           refined.AvoidExpr,
		CompletionExpr:      refined.CompletionExpr,
		StageAlignment:      nil,
		Actions:             refined.Actions,
		Done:                refined.Done,
		Pitfalls:            pitfalls,
		EvidenceRefs:        mergedEvidenceRefs,
		SupportRevisionRefs: slices.Clone(base.SupportRevisionRefs),
	}
	textguard.NormalizeProcedureDraft(&draft)
	if !textguard.ValidateProcedureContentQuality(draft) {
		return model.ProcedureDraft{}, false
	}
	if err := draft.Validate(); err != nil {
		return model.ProcedureDraft{}, false
	}
	return draft, true
}

func procedureContentFromDraft(d model.ProcedureDraft) llm.ProviderProcedureContent {
	pitfalls := make([]string, len(d.Pitfalls))
	copy(pitfalls, d.Pitfalls)
	return llm.ProviderProcedureContent{
		Title:             d.Title,
		Summary:           d.Summary,
		ProcedureKind:     d.Kind,
		When:              d.When,
		ApplicabilityExpr: d.ApplicabilityExpr,
		AvoidExpr:         d.AvoidExpr,
		CompletionExpr:    d.CompletionExpr,
		StageAlignment:    d.StageAlignment,
		Actions:           d.Actions,
		Done:              d.Done,
		Pitfalls:          pitfalls,
	}
}

func normalizeConflictText(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// atomConflictsWithActive mirrors Rust AtomDraft::conflicts_with_active_atom.
func atomConflictsWithActive(draft model.AtomDraft, existing model.Atom) bool {
	if existing.LifecycleStatus != model.AtomLifecycleActive ||
		!(existing.Scope.Contains(draft.Scope) || draft.Scope.Contains(existing.Scope)) {
		return false
	}
	if normalizeConflictText(existing.Value.Text) == normalizeConflictText(draft.Value.Text) {
		return true
	}
	return (existing.Kind == draft.Kind || existing.Kind.IsNormative()) &&
		normalizeConflictText(existing.Value.Subject) == normalizeConflictText(draft.Value.Subject) &&
		normalizeConflictText(existing.Value.Predicate) == normalizeConflictText(draft.Value.Predicate)
}

// DeepDreamAtomConflicts checks exact/subject+predicate conflict plus >= 0.45
// lexical overlap against any active normative atom in an overlapping scope.
func DeepDreamAtomConflicts(draft model.AtomDraft, existing model.Atom) bool {
	if atomConflictsWithActive(draft, existing) {
		return true
	}
	if existing.LifecycleStatus == model.AtomLifecycleActive &&
		existing.Kind.IsNormative() &&
		(existing.Scope.Contains(draft.Scope) || draft.Scope.Contains(existing.Scope)) {
		draftFeats := textguard.FeatureSet(textguard.AtomSearchText(draft.Value))
		existingFeats := textguard.FeatureSet(textguard.AtomSearchText(existing.Value))
		return textguard.LexicalSimilarity(draftFeats, existingFeats) >= NormativeConflictLexicalThreshold
	}
	return false
}

func proposalAlreadyOpenForAtom(p model.RevisionProposal, atom model.Atom) bool {
	if !p.Status.IsOpen() {
		return false
	}
	if p.TargetID != nil && p.TargetID.Kind == model.ProposalTargetAtom && p.TargetID.AtomID == atom.AtomID {
		return true
	}
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Operation == model.ProposalOpMerge {
		return slices.Contains(p.Payload.Atom.MergedRevisionRefs, atom.RevisionID)
	}
	return false
}

func proposalAlreadyOpenForProcedure(p model.RevisionProposal, proc model.ProcedureRevision) bool {
	if !p.Status.IsOpen() {
		return false
	}
	if p.TargetID != nil && p.TargetID.Kind == model.ProposalTargetProcedure && p.TargetID.ProcedureID == proc.ProcedureID {
		return true
	}
	if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Operation == model.ProposalOpMerge {
		return slices.Contains(p.Payload.Procedure.MergedRevisionRefs, proc.RevisionID)
	}
	return false
}

func pushNegativePairs[T any](
	out *[]NegativePair,
	scopeKind string,
	items []T,
	include func(a, b T) bool,
	idRev func(item T) (string, string),
) {
	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			if !include(items[i], items[j]) {
				continue
			}
			idA, revA := idRev(items[i])
			idB, revB := idRev(items[j])
			if pair, ok := NewNegativePair(scopeKind, idA, revA, idB, revB); ok {
				*out = append(*out, pair)
			}
		}
	}
}

func scopeRepoAndWorktree(scope model.Scope) (model.RepositoryID, *model.WorktreeID, bool) {
	switch scope.Kind {
	case model.ScopeRepository:
		return scope.RepositoryID, nil, true
	case model.ScopeWorktree:
		wt := scope.WorktreeID
		return scope.RepositoryID, &wt, true
	default:
		return "", nil, false
	}
}

func scopeLabel(scope model.Scope) string {
	switch scope.Kind {
	case model.ScopeRepository:
		return "repository"
	case model.ScopeWorktree:
		return "worktree:" + scope.WorktreeID.String()
	case model.ScopeGlobal:
		return "global"
	case model.ScopeTask:
		return "task:" + scope.TaskID.String()
	default:
		return string(scope.Kind)
	}
}
