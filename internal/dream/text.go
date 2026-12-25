package dream

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/textguard"
)

func isCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0x3040 && r <= 0x30FF) ||
		(r >= 0xAC00 && r <= 0xD7AF)
}

// FeatureSet extracts lowercase ASCII [a-z0-9_-] tokens (len >= 2) and CJK
// overlapping bigrams (unigram for len == 1), matching Rust reconcile.rs:feature_set.
func FeatureSet(text string) map[string]struct{} {
	out := make(map[string]struct{})
	var asciiBuf strings.Builder
	var cjkRun []rune

	flushASCII := func() {
		if asciiBuf.Len() >= 2 {
			out[asciiBuf.String()] = struct{}{}
		}
		asciiBuf.Reset()
	}
	flushCJK := func() {
		if len(cjkRun) == 1 {
			out[string(cjkRun[0])] = struct{}{}
		} else if len(cjkRun) >= 2 {
			for i := 0; i+1 < len(cjkRun); i++ {
				out[string([]rune{cjkRun[i], cjkRun[i+1]})] = struct{}{}
			}
		}
		cjkRun = cjkRun[:0]
	}

	for _, r := range text {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			flushCJK()
			if r >= 'A' && r <= 'Z' {
				r = r - 'A' + 'a'
			}
			asciiBuf.WriteRune(r)
		} else if isCJK(r) {
			flushASCII()
			cjkRun = append(cjkRun, r)
		} else {
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()
	return out
}

// LexicalSimilarity computes 0.5*Jaccard + 0.5*OverlapCoefficient, matching Rust.
func LexicalSimilarity(left, right map[string]struct{}) float64 {
	if len(left) == 0 || len(right) == 0 {
		return 0
	}
	small, big := left, right
	if len(small) > len(big) {
		small, big = big, small
	}
	inter := 0
	for k := range small {
		if _, ok := big[k]; ok {
			inter++
		}
	}
	if inter == 0 {
		return 0
	}
	fInter := float64(inter)
	union := float64(len(left)+len(right)) - fInter
	minLen := float64(len(small))
	return 0.5*(fInter/union) + 0.5*(fInter/minLen)
}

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

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func sanitizeSingleLine(raw string, maxBytes int) string {
	var cleaned strings.Builder
	cleaned.Grow(len(raw))
	for _, r := range raw {
		if unicode.IsControl(r) {
			cleaned.WriteByte(' ')
		} else {
			cleaned.WriteRune(r)
		}
	}
	compact := strings.Join(strings.Fields(cleaned.String()), " ")
	if len(compact) <= maxBytes {
		return compact
	}
	return strings.TrimRightFunc(truncateUTF8(compact, maxBytes), unicode.IsSpace)
}

func formatReviewReason(shortReason *string) string {
	if shortReason == nil {
		return Kind
	}
	clean := sanitizeSingleLine(*shortReason, 120)
	if clean == "" {
		return Kind
	}
	return Kind + ":" + clean
}

func atomSearchText(v model.AtomValue) string {
	obj := ""
	if v.Object != nil {
		obj = *v.Object
	}
	return v.Subject + " " + v.Predicate + " " + obj + " " + v.Text
}

func procedureSearchText(d model.ProcedureDraft) string {
	return d.Title + " " + d.Summary + " " + strings.Join(d.Actions.Stages, " ") + " " + strings.Join(d.Pitfalls, " ")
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
	return FeatureSet(sb.String())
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

func normalizeAtomValue(v *model.AtomValue) {
	v.Text = sanitizeSingleLine(v.Text, model.MaxAtomValueTextBytes)
	v.Subject = sanitizeSingleLine(v.Subject, model.MaxAtomShortTextBytes)
	v.Predicate = sanitizeSingleLine(v.Predicate, model.MaxAtomShortTextBytes)
	if v.Object != nil {
		clean := sanitizeSingleLine(*v.Object, model.MaxAtomShortTextBytes)
		if clean == "" {
			v.Object = nil
		} else {
			v.Object = &clean
		}
	}
	kept := make(codec.NonNilSlice[model.SemanticQualifier], 0, len(v.Qualifiers))
	for _, q := range v.Qualifiers {
		q.Name = sanitizeSingleLine(q.Name, model.MaxAtomShortTextBytes)
		q.Value = sanitizeSingleLine(q.Value, model.MaxAtomShortTextBytes)
		if q.Name != "" && q.Value != "" {
			kept = append(kept, q)
		}
	}
	slices.SortFunc(kept, func(a, b model.SemanticQualifier) int { return a.Compare(b) })
	kept = slices.Compact(kept)
	if len(kept) > model.MaxAtomQualifiers {
		kept = kept[:model.MaxAtomQualifiers]
	}
	v.Qualifiers = kept
	if v.CriticalRevisionRefs == nil {
		v.CriticalRevisionRefs = codec.NonNilSlice[model.RevisionID]{}
	}
}

func normalizeTextList(items []string, maxBytes int) codec.NonNilSlice[string] {
	out := make(codec.NonNilSlice[string], 0, len(items))
	for _, item := range items {
		clean := sanitizeSingleLine(item, maxBytes)
		if clean != "" {
			out = append(out, clean)
		}
	}
	if len(out) > model.MaxProcedureItems {
		out = out[:model.MaxProcedureItems]
	}
	return out
}

func normalizeProcedureDraft(d *model.ProcedureDraft) {
	d.Title = sanitizeSingleLine(d.Title, model.MaxProcedureTextBytes)
	d.Summary = sanitizeSingleLine(d.Summary, model.MaxProcedureTextBytes)
	d.When.Stage = sanitizeSingleLine(d.When.Stage, model.MaxProcedureTextBytes)
	d.When.Goals = normalizeTextList(d.When.Goals, model.MaxProcedureTextBytes)
	d.When.Targets = normalizeTextList(d.When.Targets, model.MaxProcedureTextBytes)
	d.When.Signals = normalizeTextList(d.When.Signals, model.MaxProcedureTextBytes)
	d.When.Requires = normalizeTextList(d.When.Requires, model.MaxProcedureTextBytes)
	d.When.Excludes = normalizeTextList(d.When.Excludes, model.MaxProcedureTextBytes)
	d.Actions.Stages = normalizeTextList(d.Actions.Stages, model.MaxProcedureTextBytes)
	d.Actions.Avoid = normalizeTextList(d.Actions.Avoid, model.MaxProcedureTextBytes)
	keptBranches := make(codec.NonNilSlice[model.ProcedureBranch], 0, len(d.Actions.Branches))
	for _, br := range d.Actions.Branches {
		br.Label = sanitizeSingleLine(br.Label, model.MaxProcedureTextBytes)
		br.Stages = normalizeTextList(br.Stages, model.MaxProcedureTextBytes)
		br.Condition = model.SanitizeLLMProcedureConstraint(br.Condition, true)
		if br.Label != "" && len(br.Stages) > 0 {
			keptBranches = append(keptBranches, br)
		}
	}
	if len(keptBranches) > model.MaxProcedureItems {
		keptBranches = keptBranches[:model.MaxProcedureItems]
	}
	d.Actions.Branches = keptBranches
	d.Done.Success = normalizeTextList(d.Done.Success, model.MaxProcedureTextBytes)
	d.Done.Abort = normalizeTextList(d.Done.Abort, model.MaxProcedureTextBytes)
	d.Done.Verify = normalizeTextList(d.Done.Verify, model.MaxProcedureTextBytes)
	d.Pitfalls = normalizeTextList(d.Pitfalls, model.MaxProcedureTextBytes)
	d.ApplicabilityExpr = model.SanitizeLLMProcedureConstraint(d.ApplicabilityExpr, true)
	d.AvoidExpr = model.SanitizeLLMProcedureConstraint(d.AvoidExpr, false)
	d.CompletionExpr = model.SanitizeLLMProcedureConstraint(d.CompletionExpr, false)
	if d.SupportRevisionRefs == nil {
		d.SupportRevisionRefs = codec.NonNilSlice[model.RevisionID]{}
	}
}

func buildRefinedAtomDraft(base model.AtomDraft, refined llm.DeepDreamRefinedAtom, mergedEvidenceRefs codec.NonNilSlice[string]) (model.AtomDraft, bool) {
	if base.Kind.IsNormative() && !refined.AtomKind.IsNormative() {
		return model.AtomDraft{}, false
	}
	val := refined.Value.ToModelAtomValue()
	normalizeAtomValue(&val)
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
	normalizeProcedureDraft(&draft)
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
		draftFeats := FeatureSet(atomSearchText(draft.Value))
		existingFeats := FeatureSet(atomSearchText(existing.Value))
		return LexicalSimilarity(draftFeats, existingFeats) >= NormativeConflictLexicalThreshold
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

func repositoryDisplayName(currentPath string) *string {
	trimmed := strings.TrimRight(currentPath, "/\\")
	if trimmed == "" {
		return nil
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' })
	base := trimmed
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "" {
			base = parts[i]
			break
		}
	}
	clean := sanitizeSingleLine(base, 128)
	if clean == "" {
		return nil
	}
	return &clean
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
