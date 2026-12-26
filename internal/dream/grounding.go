package dream

import (
	"encoding/json"
	"slices"
	"sort"

	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/textguard"
)

func digestToSummary(d model.SemanticDigest) llm.DeepDreamDigestSummary {
	directRefs := sortedUniqueStrings(d.SelectedDirectRefs)
	if len(directRefs) > MaxProposalSourceRefs {
		directRefs = directRefs[:MaxProposalSourceRefs]
	}
	var approach *string
	if d.Application.Approach != nil {
		s := textguard.TruncateUTF8(*d.Application.Approach, 800)
		approach = &s
	}
	var keyInsight *string
	if d.Application.KeyInsight != nil {
		s := *d.Application.KeyInsight
		keyInsight = &s
	}
	var outcomeScore *uint8
	if d.Application.OutcomeScore != nil {
		v := *d.Application.OutcomeScore
		outcomeScore = &v
	}

	decisions := make([]string, 0, min(len(d.Application.DecisionDelta), 6))
	for i, item := range d.Application.DecisionDelta {
		if i >= 6 {
			break
		}
		decisions = append(decisions, item.Label+": "+item.Value)
	}
	failedRoutes := make([]string, 0, min(len(d.Application.FailedRoutes), 6))
	for i, item := range d.Application.FailedRoutes {
		if i >= 6 {
			break
		}
		failedRoutes = append(failedRoutes, item.Label+": "+item.Value)
	}

	return llm.DeepDreamDigestSummary{
		DigestID:           d.SemanticDigestID.String(),
		CreatedAtUS:        d.CreatedAtUS,
		KeyInsight:         keyInsight,
		Approach:           approach,
		OutcomeScore:       outcomeScore,
		DecisionHighlights: decisions,
		FailedRoutes:       failedRoutes,
		DirectRefs:         []string(directRefs),
	}
}

// DigestHasSuppressedDirectRef performs a FULL scan of EVERY element in
// digest.SelectedDirectRefs (NEVER truncated to the first 4!) to block any
// digest referencing a suppressed/missing/blocked-repo/blocked-session
// SourceObservationId or SourceReceiptId (`src:`), a blocked digest scope,
// or a tombstoned RevisionID.
func DigestHasSuppressedDirectRef(snap *repoSnapshot, digest model.SemanticDigest) bool {
	if snap == nil {
		return false
	}
	if digest.RepositoryID != nil && snap.IsRepoBlocked(*digest.RepositoryID) {
		return true
	}
	if digest.WorktreeID != nil && snap.IsWorktreeBlocked(digest.WorktreeID.String()) {
		return true
	}
	if digest.TaskID != nil && snap.IsTaskBlocked(digest.TaskID.String()) {
		return true
	}
	for _, direct := range digest.SelectedDirectRefs {
		if snap.IsDirectRefExfilBlocked(direct) {
			return true
		}
	}
	return false
}

// appendAdmissionSourceRef records any direct obs:, EvidenceCandidateRef, or
// src: receipt ref into dst without dropping refs lacking SurfaceText or
// belonging to secondary repositories.
func appendAdmissionSourceRef(dst map[string]struct{}, ref string) {
	if ref == "" {
		return
	}
	if _, err := model.ParseSourceObservationID(ref); err == nil {
		dst[ref] = struct{}{}
		return
	}
	if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		dst[ev.ObservationID.String()] = struct{}{}
		return
	}
	if _, err := model.ParseSourceReceiptID(ref); err == nil {
		dst[ref] = struct{}{}
	}
}

func appendAdmissionSourceRefs(dst map[string]struct{}, refs []string) {
	for _, r := range refs {
		appendAdmissionSourceRef(dst, r)
	}
}

func appendAdmissionSourceRefsWithDigests(snap *repoSnapshot, dst map[string]struct{}, refs []string) {
	for _, r := range refs {
		appendAdmissionSourceRef(dst, r)
		if snap == nil {
			continue
		}
		if digID, err := model.ParseSemanticDigestID(r); err == nil {
			if entry, ok := snap.Digests[digID]; ok && !DigestHasSuppressedDirectRef(snap, entry.Digest) {
				appendAdmissionSourceRefs(dst, entry.Digest.SelectedDirectRefs)
			}
		}
	}
}

func collectGroundedDigestsAndSnippets(
	snap *repoSnapshot,
	citedRefs map[string]struct{},
	clusterFeatures map[string]struct{},
	repoID model.RepositoryID,
) ([]llm.DeepDreamDigestSummary, []llm.DeepDreamEvidenceSnippet, []string) {
	type rankedDigest struct {
		cited  bool
		sim    float64
		seq    int64
		digest model.SemanticDigest
	}

	ranked := make([]rankedDigest, 0, len(snap.Digests))
	for _, entry := range snap.Digests {
		d := entry.Digest
		// Pre-filter tombstoned exact revisions across ALL selected_direct_refs.
		hasDeletedRev := false
		for _, direct := range d.SelectedDirectRefs {
			if rev, err := model.ParseRevisionID(direct); err == nil {
				if _, del := snap.DeletedExactRevs[rev]; del {
					hasDeletedRev = true
					break
				}
			}
		}
		if hasDeletedRev {
			continue
		}
		_, directlyCited := citedRefs[d.SemanticDigestID.String()]
		sim := textguard.LexicalSimilarity(clusterFeatures, digestFeatureSet(d))
		if directlyCited || sim >= 0.12 {
			ranked = append(ranked, rankedDigest{
				cited:  directlyCited,
				sim:    sim,
				seq:    entry.Seq,
				digest: d,
			})
		}
	}

	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].cited != ranked[j].cited {
			return ranked[i].cited
		}
		if ranked[i].sim != ranked[j].sim {
			return ranked[i].sim > ranked[j].sim
		}
		if ranked[i].seq != ranked[j].seq {
			return ranked[i].seq > ranked[j].seq
		}
		return ranked[i].digest.SemanticDigestID < ranked[j].digest.SemanticDigestID
	})

	snippetCandidates := make([]string, 0)
	seenCandidates := make(map[string]struct{})
	admittedRefSet := make(map[string]struct{})
	// Deterministic iteration over citedRefs.
	citedList := make([]string, 0, len(citedRefs))
	for r := range citedRefs {
		citedList = append(citedList, r)
	}
	slices.Sort(citedList)
	for _, r := range citedList {
		appendAdmissionSourceRef(admittedRefSet, r)
		if digID, err := model.ParseSemanticDigestID(r); err == nil {
			if entry, ok := snap.Digests[digID]; ok && !DigestHasSuppressedDirectRef(snap, entry.Digest) {
				appendAdmissionSourceRefs(admittedRefSet, entry.Digest.SelectedDirectRefs)
			}
		}
		if obsID, ok := snap.ResolveDirectObsRef(r); ok {
			if _, seen := seenCandidates[obsID]; !seen {
				seenCandidates[obsID] = struct{}{}
				snippetCandidates = append(snippetCandidates, obsID)
			}
		}
	}

	selectedDigests := make([]llm.DeepDreamDigestSummary, 0, MaxDigestsPerPrompt)
	for _, item := range ranked {
		// FULL scan of item.digest.SelectedDirectRefs for any suppressed obs/src or tombstoned rev!
		if DigestHasSuppressedDirectRef(snap, item.digest) {
			continue
		}
		selectedDigests = append(selectedDigests, digestToSummary(item.digest))
		for i, direct := range item.digest.SelectedDirectRefs {
			appendAdmissionSourceRef(admittedRefSet, direct)
			if i >= 4 {
				continue
			}
			if obsID, ok := snap.ResolveDirectObsRef(direct); ok {
				if _, seen := seenCandidates[obsID]; !seen {
					seenCandidates[obsID] = struct{}{}
					snippetCandidates = append(snippetCandidates, obsID)
				}
			}
		}
		if len(selectedDigests) >= MaxDigestsPerPrompt {
			break
		}
	}

	snippets := make([]llm.DeepDreamEvidenceSnippet, 0, MaxSnippetsPerPrompt)
	for _, obsRef := range snippetCandidates {
		if snap.IsDirectRefExfilBlocked(obsRef) {
			continue
		}
		rec, ok := snap.SourceByObs[obsRef]
		if !ok || rec.RepositoryID == nil || *rec.RepositoryID != repoID {
			continue
		}
		text, valid := validatedSurfaceText(rec)
		if !valid {
			continue
		}
		if len(snippets) < MaxSnippetsPerPrompt {
			snippets = append(snippets, llm.DeepDreamEvidenceSnippet{
				ObservationID: obsRef,
				Text:          textguard.TruncateUTF8(text, MaxSnippetBytes),
			})
		}
	}

	admittedObs := make([]string, 0, len(admittedRefSet))
	for ref := range admittedRefSet {
		admittedObs = append(admittedObs, ref)
	}
	admittedObs = []string(sortedUniqueStrings(admittedObs))
	return selectedDigests, snippets, admittedObs
}

func validatedSurfaceText(rec sourceRecordInfo) (string, bool) {
	if rec.SurfaceJSON != nil && *rec.SurfaceJSON != "" {
		var surf model.EvidenceSurface
		if err := json.Unmarshal([]byte(*rec.SurfaceJSON), &surf); err == nil {
			if err := surf.Validate(); err != nil {
				return "", false
			}
			return surf.ProtectedText, true
		}
	}
	if rec.SurfaceText != nil && *rec.SurfaceText != "" && len(*rec.SurfaceText) <= model.MaxEvidenceSurfaceBytes {
		return *rec.SurfaceText, true
	}
	return "", false
}

func episodeEventTimeUS(snap *repoSnapshot, digest model.SemanticDigest, fallbackUS int64) int64 {
	var maxTime int64
	found := false
	for _, ref := range digest.SelectedDirectRefs {
		obsID, ok := snap.ResolveDirectObsRef(ref)
		if !ok {
			continue
		}
		if rec, ok := snap.SourceByObs[obsID]; ok {
			if !found || rec.EventTimeUS > maxTime {
				maxTime = rec.EventTimeUS
				found = true
			}
		}
	}
	if found {
		return maxTime
	}
	if digest.CreatedAtUS < fallbackUS {
		return digest.CreatedAtUS
	}
	return fallbackUS
}

func sourceRefEventTimeInRepo(snap *repoSnapshot, repoID model.RepositoryID, ref string) (int64, bool) {
	if snap.IsDirectRefExfilBlocked(ref) {
		return 0, false
	}
	obsID, ok := snap.ResolveDirectObsRef(ref)
	if !ok {
		return 0, false
	}
	rec, ok := snap.SourceByObs[obsID]
	if !ok || rec.RepositoryID == nil || *rec.RepositoryID != repoID || snap.IsSourceRecordBlocked(rec) {
		return 0, false
	}
	return rec.EventTimeUS, true
}
