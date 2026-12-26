package synthesis

import (
	"log/slog"
	"maps"
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
)

// HasExternalOutcomeSignal reports whether the episode trajectory contains
// corroboration beyond pure assistant claims:
//  1. any entry with Role == RoleToolResult, OR
//  2. any entry with HasObjectiveGrounding (SourceRole ∈ {Tool, Host} && ContentTrust == Observed), OR
//  3. any RoleUser entry appearing strictly AFTER a RoleAssistant or RoleToolCall entry.
func HasExternalOutcomeSignal(entries []TrajectoryEntry) bool {
	sawAgentAction := false
	for i := range entries {
		e := &entries[i]
		if e.HasObjectiveGrounding || e.Role == segment.RoleToolResult {
			return true
		}
		switch e.Role {
		case segment.RoleAssistant, segment.RoleToolCall:
			sawAgentAction = true
		case segment.RoleUser:
			if sawAgentAction {
				return true
			}
		}
	}
	return false
}

// ResolveIndicesToObsRefs maps integer message indices to validated obs: references
// strictly whitelisted against allowed (selected_direct_refs), sorted, deduplicated,
// and capped at maxRefs. Eliminates UUID hallucination.
func ResolveIndicesToObsRefs(
	indices []uint32,
	entries []TrajectoryEntry,
	allowed map[string]struct{},
	maxRefs int,
) []string {
	if len(indices) == 0 || maxRefs <= 0 {
		return []string{}
	}
	out := make([]string, 0, min(len(indices), maxRefs))
	for _, idx := range indices {
		i := int(idx)
		if i < 0 || i >= len(entries) {
			continue
		}
		ref := entries[i].Reference
		if ref == "" {
			continue
		}
		if allowed != nil {
			if _, ok := allowed[ref]; !ok {
				continue
			}
		}
		out = append(out, ref)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > maxRefs {
		out = out[:maxRefs]
	}
	return out
}

// NormalizeAtomValue sanitizes single-line fields, bounds lengths, and sorts/dedups qualifiers.
func NormalizeAtomValue(v *model.AtomValue) {
	v.Text = SanitizeSingleLineText(v.Text, model.MaxAtomValueTextBytes)
	v.Subject = SanitizeSingleLineText(v.Subject, model.MaxAtomShortTextBytes)
	v.Predicate = SanitizeSingleLineText(v.Predicate, model.MaxAtomShortTextBytes)
	if v.Object != nil {
		clean := SanitizeSingleLineText(*v.Object, model.MaxAtomShortTextBytes)
		if clean == "" {
			v.Object = nil
		} else {
			v.Object = &clean
		}
	}
	quals := make(codec.NonNilSlice[model.SemanticQualifier], 0, len(v.Qualifiers))
	for _, q := range v.Qualifiers {
		name := SanitizeSingleLineText(q.Name, model.MaxAtomShortTextBytes)
		val := SanitizeSingleLineText(q.Value, model.MaxAtomShortTextBytes)
		if name != "" && val != "" {
			quals = append(quals, model.SemanticQualifier{Name: name, Value: val})
		}
	}
	slices.SortFunc(quals, func(a, b model.SemanticQualifier) int {
		return a.Compare(b)
	})
	quals = slices.Compact(quals)
	if len(quals) > model.MaxAtomQualifiers {
		quals = quals[:model.MaxAtomQualifiers]
	}
	v.Qualifiers = quals
	if v.CriticalRevisionRefs == nil {
		v.CriticalRevisionRefs = codec.NonNilSlice[model.RevisionID]{}
	}
}

// BuildExtractedAtomDraft builds and validates a single-hop AtomDraft from a
// provider-extracted atom, enforcing closed applicability whitelist sanitization.
func BuildExtractedAtomDraft(
	atom llm.ProviderExtractedAtom,
	scope model.Scope,
	evidenceRefs []string,
	occurredAtUS int64,
) (model.AtomDraft, bool) {
	value := atom.Value.ToModelAtomValue()
	NormalizeAtomValue(&value)
	applicability := model.SanitizeLLMApplicability(atom.ApplicabilityExpr)

	epistemic := model.EpistemicUnverified
	if atom.AtomKind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	}

	evRefs := make(codec.NonNilSlice[string], len(evidenceRefs))
	copy(evRefs, evidenceRefs)
	slices.Sort(evRefs)
	evRefs = slices.Compact(evRefs)

	draft := model.AtomDraft{
		Kind:                    atom.AtomKind,
		EpistemicStatus:         epistemic,
		Value:                   value,
		Scope:                   scope,
		ApplicabilityExpr:       applicability,
		FutureCueLifecycleExprs: nil,
		ValidityInterval: model.ValidityInterval{
			ValidFromUS:  occurredAtUS,
			ValidUntilUS: nil,
		},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            evRefs,
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := draft.ValidateUnprivileged(); err != nil {
		return model.AtomDraft{}, false
	}
	return draft, true
}

// MaterializeSingleHopCandidates converts up to 2 single-hop v2 LLM atoms into
// validated model.SemanticCandidate AtomProposal::Create entries scoped to Repository.
func MaterializeSingleHopCandidates(
	atoms []llm.ProviderExtractedAtom,
	ep model.WorkEpisode,
	entries []TrajectoryEntry,
	allowed map[string]struct{},
	occurredAtUS int64,
) []model.SemanticCandidate {
	if ep.RepositoryInstanceID == nil || len(atoms) == 0 {
		return []model.SemanticCandidate{}
	}
	scope := model.RepositoryScope(*ep.RepositoryInstanceID)

	// Build fallback refs: up to 4 sorted unique User obs: refs in allowed,
	// falling back to first 4 sorted allowed refs.
	var userFallback []string
	for i := range entries {
		if entries[i].Role == segment.RoleUser {
			if _, ok := allowed[entries[i].Reference]; ok {
				userFallback = append(userFallback, entries[i].Reference)
			}
		}
	}
	slices.Sort(userFallback)
	userFallback = slices.Compact(userFallback)
	if len(userFallback) > 4 {
		userFallback = userFallback[:4]
	}
	if len(userFallback) == 0 {
		allAllowed := slices.Sorted(maps.Keys(allowed))
		if len(allAllowed) > 4 {
			allAllowed = allAllowed[:4]
		}
		userFallback = allAllowed
	}

	limit := min(len(atoms), MaxSingleHopAtoms)
	candidates := make([]model.SemanticCandidate, 0, limit)
	for _, atom := range atoms[:limit] {
		refs := ResolveIndicesToObsRefs(atom.EvidenceIndices, entries, allowed, MaxProposalSourceRefs)
		if len(refs) == 0 {
			refs = slices.Clone(userFallback)
		}
		if len(refs) == 0 {
			continue
		}
		draft, ok := BuildExtractedAtomDraft(atom, scope, refs, occurredAtUS)
		if !ok {
			continue
		}
		draftCopy := draft
		cand := model.SemanticCandidate{
			Kind: model.CandidateKindAtomProposal,
			AtomPayload: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft:     &draftCopy,
			},
		}
		if err := cand.Validate(); err == nil {
			candidates = append(candidates, cand)
		}
	}
	return candidates
}

func convertDeltas(
	items []llm.ProviderSummaryDelta,
	entries []TrajectoryEntry,
	allowed map[string]struct{},
) codec.NonNilSlice[model.SemanticStructuredDelta] {
	out := make(codec.NonNilSlice[model.SemanticStructuredDelta], 0, min(len(items), MaxDeltaItems))
	for _, item := range items {
		if len(out) >= MaxDeltaItems {
			break
		}
		label := SanitizeSingleLineText(item.Label, MaxTextBytes)
		value := SanitizeMultiline(item.Value, MaxDeltaValueBytes)
		if label == "" || value == "" {
			continue
		}
		directRefs := ResolveIndicesToObsRefs(item.EvidenceIndices, entries, allowed, MaxProposalSourceRefs)
		out = append(out, model.SemanticStructuredDelta{
			Label:      label,
			Value:      value,
			DirectRefs: codec.NonNilSlice[string](directRefs),
		})
	}
	return out
}

// MaterializeEpisodeSummary converts a parsed ProviderEpisodeSummary into a domain
// SemanticDigestApplication enforcing AGENT_ONLY_MAX_OUTCOME_SCORE = 59,
// evidence_indices -> obs: grounding, exploration/correction rules, and single-hop
// Atom candidate materialization.
func MaterializeEpisodeSummary(
	summary llm.EpisodeSummary,
	ep model.WorkEpisode,
	entries []TrajectoryEntry,
	selectedDirectRefs []string,
	userMsgCount int,
	toolCallRounds int,
	occurredAtUS int64,
	inputOmission *model.SemanticOmission,
) model.SemanticDigestApplication {
	allowed := make(map[string]struct{}, len(selectedDirectRefs))
	for _, r := range selectedDirectRefs {
		allowed[r] = struct{}{}
	}

	var approach *string
	if summary.Approach != nil {
		if clean := SanitizeMultiline(*summary.Approach, MaxApproachBytes); clean != "" {
			approach = &clean
		}
	}

	var keyInsight *string
	if summary.KeyInsight != nil {
		if clean := SanitizeMultiline(*summary.KeyInsight, MaxTextBytes); clean != "" {
			keyInsight = &clean
		}
	}

	var outcomeScore *uint8
	if summary.OutcomeScore != nil {
		score := min(*summary.OutcomeScore, 100)
		if !HasExternalOutcomeSignal(entries) && score > AgentOnlyMaxOutcomeScore {
			slog.Debug(
				"capped agent-only L1 outcome_score without tool/host or post-action user signal",
				"raw_score", score,
				"capped_score", AgentOnlyMaxOutcomeScore,
			)
			score = AgentOnlyMaxOutcomeScore
		}
		outcomeScore = &score
	}

	hasUserCorrection := summary.HasUserCorrection && userMsgCount >= 2
	hasExploration := summary.HasExploration || toolCallRounds > 20

	omissions := make(codec.NonNilSlice[model.SemanticOmission], 0, min(len(summary.Omissions)+1, MaxDeltaItems))
	for _, om := range summary.Omissions {
		if len(omissions) >= MaxDeltaItems {
			break
		}
		cat := SanitizeSingleLineText(om.Category, MaxTextBytes)
		reason := SanitizeSingleLineText(om.Reason, MaxTextBytes)
		if cat == "" || reason == "" {
			continue
		}
		omissions = append(omissions, model.SemanticOmission{
			Category:   cat,
			Reason:     reason,
			DirectRefs: codec.NonNilSlice[string]{},
		})
	}

	completeness := summary.Completeness
	if completeness == model.CompletenessUnknown || completeness == "" {
		completeness = model.CompletenessPartial
	}
	if inputOmission != nil {
		if len(omissions) == MaxDeltaItems {
			omissions = omissions[:MaxDeltaItems-1]
		}
		omissions = append(omissions, *inputOmission)
		if completeness == model.CompletenessComplete {
			completeness = model.CompletenessPartial
		}
	}

	candidates := MaterializeSingleHopCandidates(summary.Atoms, ep, entries, allowed, occurredAtUS)

	return model.SemanticDigestApplication{
		ProgressDelta:     convertDeltas(summary.ProgressDelta, entries, allowed),
		DecisionDelta:     convertDeltas(summary.DecisionDelta, entries, allowed),
		FailedRoutes:      convertDeltas(summary.FailedRoutes, entries, allowed),
		ResolvedItems:     convertDeltas(summary.ResolvedItems, entries, allowed),
		OpenLoops:         convertDeltas(summary.OpenLoops, entries, allowed),
		OutcomeDelta:      convertDeltas(summary.OutcomeDelta, entries, allowed),
		Omissions:         omissions,
		Candidates:        codec.NonNilSlice[model.SemanticCandidate](candidates),
		Completeness:      completeness,
		Approach:          approach,
		KeyInsight:        keyInsight,
		OutcomeScore:      outcomeScore,
		HasExploration:    &hasExploration,
		HasUserCorrection: &hasUserCorrection,
	}
}

// BuildEpisodeSuccessor produces the next WorkEpisode revision advancing
// semantic_watermark to source_watermark, clearing pending_semantic_delta,
// linking digestID, and appending bounded open_loops (<= 64 x 4 KiB).
func BuildEpisodeSuccessor(
	ep model.WorkEpisode,
	digestID model.SemanticDigestID,
	app model.SemanticDigestApplication,
) (model.WorkEpisode, error) {
	succ := ep
	prevRev := ep.RevisionID
	succ.RevisionID = model.NewRevisionID()
	succ.PredecessorRevisionID = &prevRev
	succ.RevisionGeneration = ep.RevisionGeneration + 1
	succ.SemanticWatermark = ep.SourceWatermark
	succ.PendingSemanticDelta = nil

	digestRefs := make(codec.NonNilSlice[string], len(ep.SemanticDigestRefs), len(ep.SemanticDigestRefs)+1)
	copy(digestRefs, ep.SemanticDigestRefs)
	digestRefs = append(digestRefs, digestID.String())
	slices.Sort(digestRefs)
	digestRefs = slices.Compact(digestRefs)
	if len(digestRefs) > model.MaxEpisodeRefs {
		digestRefs = digestRefs[len(digestRefs)-model.MaxEpisodeRefs:]
	}
	succ.SemanticDigestRefs = digestRefs

	openLoops := make(codec.NonNilSlice[string], len(ep.OpenLoops), len(ep.OpenLoops)+len(app.OpenLoops))
	copy(openLoops, ep.OpenLoops)
	for _, item := range app.OpenLoops {
		var text string
		if strings.TrimSpace(item.Label) == "" {
			text = strings.TrimSpace(item.Value)
		} else {
			text = strings.TrimSpace(item.Label) + ": " + strings.TrimSpace(item.Value)
		}
		bounded, _ := segment.BoundedProtectedTextWithLimit(text, model.MaxEpisodeTextBytes)
		if strings.TrimSpace(bounded) != "" {
			openLoops = append(openLoops, bounded)
		}
	}
	slices.Sort(openLoops)
	openLoops = slices.Compact(openLoops)
	if len(openLoops) > model.MaxEpisodeRefs {
		openLoops = openLoops[:model.MaxEpisodeRefs]
	}
	succ.OpenLoops = openLoops

	if err := succ.Validate(); err != nil {
		return model.WorkEpisode{}, ErrInvalidInput
	}
	return succ, nil
}
