package extract

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"evertrace/internal/textguard"
	"github.com/ncruces/go-sqlite3"
)

const (
	MaxProposalSourceRefs         = 12
	FallbackDirectRefs            = 4
	MaxReconcileCandidates        = 8
	SmallSameKindPool             = 12
	MinCandidateSimilarity        = 0.12
	HighSimilarityFallbackSkip    = 0.55
	IntraBatchDuplicateSimilarity = 0.72
	MaxCandidateEvidenceSnippets  = 2
	MaxCandidateSnippetBytes      = 320
	MaxDomainRefs                 = 256
)

// PreparedDraft holds a validated AtomDraft and its bounded supporting source refs.
type PreparedDraft struct {
	Draft      model.AtomDraft
	SourceRefs []string
}

func (d PreparedDraft) AssetKind() string  { return "atom" }
func (d PreparedDraft) KindLabel() string  { return strings.ToLower(string(d.Draft.Kind)) }
func (d PreparedDraft) SearchText() string { return AtomSearchText(d.Draft.Value) }

func (d PreparedDraft) ToReconcileDraft(idx int, episodeTimeUS int64) llm.AssetReconcileDraft {
	pred := d.Draft.Value.Predicate
	return llm.AssetReconcileDraft{
		DraftIdx:      idx,
		AssetKind:     "atom",
		Kind:          d.KindLabel(),
		Title:         d.Draft.Value.Subject,
		Predicate:     &pred,
		Text:          d.Draft.Value.Text,
		EpisodeTimeUS: episodeTimeUS,
	}
}

// CandidateTargetKind identifies whether a reconcile candidate is an ActiveAtom or PendingProposal.
type CandidateTargetKind uint8

const (
	CandidateTargetActiveAtom CandidateTargetKind = iota + 1
	CandidateTargetPendingProposal
)

// CandidateTarget binds a CandidateEntry to its concrete domain object.
type CandidateTarget struct {
	Kind     CandidateTargetKind
	Atom     *model.Atom
	Proposal *model.RevisionProposal
}

// CandidateEntry is a repository-scoped reconcile candidate with precomputed lexical
// features and up to 2x320B grounded observation snippets.
type CandidateEntry struct {
	CandidateID      string
	Source           string // "active_atom" | "pending_proposal"
	AssetKind        string // "atom"
	Kind             string
	Title            string
	Text             string
	CreatedAtUS      int64
	Features         map[string]struct{}
	EvidenceSnippets []string
	Target           CandidateTarget
}

func (c CandidateEntry) ToReconcileCandidate(episodeTimeUS int64) llm.AssetReconcileCandidate {
	temporal := "same_time"
	switch {
	case c.CreatedAtUS < episodeTimeUS:
		temporal = "older_than_draft"
	case c.CreatedAtUS > episodeTimeUS:
		temporal = "newer_than_draft"
	}
	return llm.AssetReconcileCandidate{
		CandidateID:      c.CandidateID,
		Source:           c.Source,
		AssetKind:        c.AssetKind,
		Kind:             c.Kind,
		Title:            c.Title,
		Text:             c.Text,
		CreatedAtUS:      c.CreatedAtUS,
		TemporalRelation: temporal,
		EvidenceSnippets: slices.Clone(c.EvidenceSnippets),
	}
}

// RankedCandidate pairs a CandidateEntry with its blended hybrid lexical+vector score.
type RankedCandidate struct {
	CandidateID string
	Entry       CandidateEntry
	Score       float64
}

// GroundedSnippet holds a single repo-scoped, non-suppressed observation snippet.
type GroundedSnippet struct {
	ObsRef string
	Text   string
}

// ReconcilePlanResult summarizes proposals applied and corroboration signals emitted.
type ReconcilePlanResult struct {
	AppliedCount          int
	CorroboratedAtoms     []model.AtomID
	CorroboratedProposals []CorroboratedProposal
}

// AtomSearchText concatenates subject, predicate, optional object, and text for feature indexing.
func AtomSearchText(value model.AtomValue) string {
	obj := ""
	if value.Object != nil {
		obj = *value.Object
	}
	return value.Subject + " " + value.Predicate + " " + obj + " " + value.Text
}

func isCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0x3040 && r <= 0x30FF) ||
		(r >= 0xAC00 && r <= 0xD7AF)
}

func isASCIIWordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
}

// FeatureSet extracts lowercased ASCII [a-z0-9_-] tokens (len >= 2) and CJK overlapping
// bigrams (unigram for single-char CJK runs), matching Rust reconcile.rs:feature_set.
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
		} else if len(cjkRun) > 1 {
			for i := 0; i+1 < len(cjkRun); i++ {
				out[string([]rune{cjkRun[i], cjkRun[i+1]})] = struct{}{}
			}
		}
		cjkRun = cjkRun[:0]
	}

	for _, r := range text {
		if isASCIIWordRune(r) {
			flushCJK()
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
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

// LexicalSimilarity computes balanced 0.5*Jaccard + 0.5*Overlap coefficient.
func LexicalSimilarity(left, right map[string]struct{}) float64 {
	if len(left) == 0 || len(right) == 0 {
		return 0
	}
	small, large := left, right
	if len(small) > len(large) {
		small, large = large, small
	}
	inter := 0
	for k := range small {
		if _, ok := large[k]; ok {
			inter++
		}
	}
	if inter == 0 {
		return 0
	}
	interF := float64(inter)
	unionF := float64(len(left) + len(right) - inter)
	minF := float64(len(small))
	return 0.5*(interF/unionF) + 0.5*(interF/minF)
}

// CosineSimilarity computes float64 cosine similarity between two equal-length float32 vectors.
func CosineSimilarity(left, right []float32) float64 {
	if len(left) == 0 || len(left) != len(right) {
		return 0
	}
	var dot, normL, normR float64
	for i := range left {
		a, b := float64(left[i]), float64(right[i])
		dot += a * b
		normL += a * a
		normR += b * b
	}
	denom := math.Sqrt(normL * normR)
	if denom > 0 {
		return dot / denom
	}
	return 0
}

// AtomScopeRepo extracts the RepositoryID from Repository or Worktree Atom scopes.
func AtomScopeRepo(scope model.Scope) (model.RepositoryID, bool) {
	if scope.Kind == model.ScopeRepository || scope.Kind == model.ScopeWorktree {
		if scope.RepositoryID != "" {
			return scope.RepositoryID, true
		}
	}
	return "", false
}

// ProcedureScopeRepo extracts the RepositoryID from Repository or Worktree Procedure scopes.
func ProcedureScopeRepo(scope model.Scope) (model.RepositoryID, bool) {
	return AtomScopeRepo(scope)
}

// SelectSupportingRefs resolves grounded obs:/src: supporting refs in priority order:
// (1) LLM-cited refs in valid set (cap 12) -> (2) decision_delta + failed_routes refs (cap 12)
// -> (3) first FallbackDirectRefs (4) of digest.SelectedDirectRefs.
func SelectSupportingRefs(digest model.SemanticDigest, cited []string) []string {
	validRefs := make(map[string]struct{}, len(digest.SelectedDirectRefs))
	for _, r := range digest.SelectedDirectRefs {
		validRefs[r] = struct{}{}
	}
	for _, list := range [][]model.SemanticStructuredDelta{
		digest.Application.DecisionDelta,
		digest.Application.FailedRoutes,
		digest.Application.OutcomeDelta,
		digest.Application.ResolvedItems,
		digest.Application.OpenLoops,
	} {
		for _, delta := range list {
			for _, ref := range delta.DirectRefs {
				if strings.HasPrefix(ref, "obs:") || strings.HasPrefix(ref, "src:") {
					validRefs[ref] = struct{}{}
				}
			}
		}
	}

	filterValid := func(refs []string, capN int) []string {
		out := make([]string, 0, min(len(refs), capN))
		for _, r := range refs {
			if _, ok := validRefs[r]; ok {
				out = append(out, r)
			}
		}
		out = sortedUniqueStrings(out)
		if len(out) > capN {
			out = out[:capN]
		}
		return out
	}

	if chosen := filterValid(cited, MaxProposalSourceRefs); len(chosen) > 0 {
		return chosen
	}
	deltaRefs := make([]string, 0)
	for _, d := range digest.Application.DecisionDelta {
		deltaRefs = append(deltaRefs, d.DirectRefs...)
	}
	for _, d := range digest.Application.FailedRoutes {
		deltaRefs = append(deltaRefs, d.DirectRefs...)
	}
	if fromDeltas := filterValid(deltaRefs, MaxProposalSourceRefs); len(fromDeltas) > 0 {
		return fromDeltas
	}
	return filterValid(digest.SelectedDirectRefs, FallbackDirectRefs)
}

// MergeBoundedRefs returns the sorted unique union of existing and added capped at capN.
func MergeBoundedRefs(existing, added []string, capN int) []string {
	merged := make(map[string]struct{}, len(existing)+len(added))
	for _, r := range existing {
		merged[r] = struct{}{}
	}
	for _, r := range added {
		if len(merged) >= capN {
			break
		}
		merged[r] = struct{}{}
	}
	out := slices.Sorted(maps.Keys(merged))
	if out == nil {
		return []string{}
	}
	return out
}

// LoadGroundedObsSnippets loads up to maxItems grounded EvidenceSurface snippets (<= maxBytes each)
// in caller priority order, enforcing exact repoID ownership and non-suppression.
func LoadGroundedObsSnippets(
	r store.Reader,
	orderedRefs []string,
	repoID model.RepositoryID,
	maxItems int,
	maxBytes int,
) ([]GroundedSnippet, error) {
	if len(orderedRefs) == 0 || maxItems <= 0 || maxBytes <= 0 {
		return nil, nil
	}
	blocked, err := IsRepositoryBlocked(r, repoID)
	if err != nil || blocked {
		return nil, err
	}

	// Preserve caller priority order while resolving src: -> obs: and deduplicating.
	resolved := make([]string, 0, len(orderedRefs))
	seen := make(map[string]struct{}, len(orderedRefs))
	for _, raw := range orderedRefs {
		obsRef, ok, err := resolveDirectObsRef(r, raw)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if _, dup := seen[obsRef]; dup {
			continue
		}
		seen[obsRef] = struct{}{}
		resolved = append(resolved, obsRef)
	}
	if len(resolved) == 0 {
		return nil, nil
	}

	suppressed, err := loadSuppressedObsSet(r, resolved)
	if err != nil {
		return nil, err
	}

	out := make([]GroundedSnippet, 0, maxItems)
	stmt, _, err := r.Conn().Prepare(`
		SELECT repository_id, surface_text, surface_span_hash, surface_json
		FROM source_records
		WHERE source_observation_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()

	wantRepo := repoID.String()
	for _, obsRef := range resolved {
		if len(out) >= maxItems {
			break
		}
		if _, isSupp := suppressed[obsRef]; isSupp {
			continue
		}
		obsID, err := model.ParseSourceObservationID(obsRef)
		if err != nil {
			continue
		}
		if err := stmt.Reset(); err != nil {
			return nil, err
		}
		stmt.BindText(1, obsRef)
		if !stmt.Step() {
			if err := stmt.Err(); err != nil {
				return nil, err
			}
			continue
		}
		if repoCol := sqliteutil.ScanNullText(stmt, 0); repoCol == nil || *repoCol != wantRepo {
			continue
		}
		var rawText string
		if surfCol := sqliteutil.ScanNullText(stmt, 3); surfCol != nil && strings.TrimSpace(*surfCol) != "" {
			var surf model.EvidenceSurface
			if err := json.Unmarshal([]byte(*surfCol), &surf); err != nil {
				continue
			}
			if surf.SourceObservationRef != obsID || surf.Validate() != nil {
				continue
			}
			rawText = surf.ProtectedText
		} else if textCol := sqliteutil.ScanNullText(stmt, 1); textCol != nil && *textCol != "" {
			rawText = *textCol
			if spanCol := sqliteutil.ScanNullText(stmt, 2); spanCol != nil && *spanCol != "" {
				sum, err := model.DeriveEvidenceSpanHash(obsID, 1, rawText)
				if err != nil || hex.EncodeToString(sum[:]) != *spanCol {
					continue
				}
			}
		} else {
			continue
		}
		clean := SanitizeSingleLine(rawText, maxBytes)
		if clean != "" {
			out = append(out, GroundedSnippet{ObsRef: obsRef, Text: clean})
		}
	}
	return out, nil
}

func resolveDirectObsRef(r store.Reader, raw string) (string, bool, error) {
	if _, err := model.ParseSourceObservationID(raw); err == nil {
		return raw, true, nil
	}
	if _, err := model.ParseSourceReceiptID(raw); err != nil {
		return "", false, nil
	}
	obsID, err := sqliteutil.QueryOne(r.Conn(),
		`SELECT source_observation_id FROM source_records WHERE source_receipt_id = ?`,
		func(stmt *sqlite3.Stmt) (string, error) { return stmt.ColumnText(0), nil },
		raw,
	)
	if err != nil {
		if errors.Is(err, sqliteutil.ErrNotFound) {
			return "", false, nil
		}
		return "", false, err
	}
	return obsID, true, nil
}

func loadSuppressedObsSet(r store.Reader, obsRefs []string) (map[string]struct{}, error) {
	suppressed := make(map[string]struct{})
	if len(obsRefs) == 0 {
		return suppressed, nil
	}
	sorted := sortedUniqueStrings(obsRefs)
	for start := 0; start < len(sorted); start += MaxDomainRefs {
		end := min(start+MaxDomainRefs, len(sorted))
		chunk := sorted[start:end]
		admission, err := LoadDeletionAdmission(r, chunk)
		if err != nil {
			for _, ref := range chunk {
				suppressed[ref] = struct{}{}
			}
			continue
		}
		for _, ref := range chunk {
			if admission.SourceRefsSuppressed([]string{ref}) {
				suppressed[ref] = struct{}{}
			}
		}
	}
	return suppressed, nil
}

func candidateSnippets(r store.Reader, refs []string, repoID model.RepositoryID) []string {
	loaded, err := LoadGroundedObsSnippets(r, refs, repoID, MaxCandidateEvidenceSnippets, MaxCandidateSnippetBytes)
	if err != nil || len(loaded) == 0 {
		return nil
	}
	out := make([]string, len(loaded))
	for i, item := range loaded {
		out[i] = item.Text
	}
	return out
}

// CollectRepoCandidates gathers all Active atoms and open Pending|Validating|Deferred
// Create|Replace atom proposals in repoID, attaching up to 2x320B grounded obs snippets.
func CollectRepoCandidates(r store.Reader, repoID model.RepositoryID) ([]CandidateEntry, error) {
	blocked, err := IsRepositoryBlocked(r, repoID)
	if err != nil || blocked {
		return nil, err
	}
	out := make([]CandidateEntry, 0)

	// 1. Active repository atoms.
	atoms, err := loadJSONRows[model.Atom](r, `
		SELECT a.payload_json
		FROM atoms a
		WHERE a.is_current = 1
		  AND a.lifecycle_status = 'active'
		  AND a.repository_id = ?
		  AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = a.repository_id)
		  AND NOT EXISTS (
		    SELECT 1 FROM repositories r
		    WHERE r.repository_id = a.repository_id
		      AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		  )
		  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'atom' AND od.target_id = a.atom_id)
		ORDER BY a.atom_id ASC
	`, repoID.String())
	if err != nil {
		return nil, err
	}

	for i := range atoms {
		atom := atoms[i]
		if atom.LifecycleStatus != model.AtomLifecycleActive {
			continue
		}
		if rID, ok := AtomScopeRepo(atom.Scope); !ok || rID != repoID {
			continue
		}
		atomBlocked, err := RefsBlockedInDB(r, nil, CollectAtomRefs(atom))
		if err != nil {
			return nil, err
		}
		if atomBlocked {
			continue
		}
		refs := make([]string, 0, len(atom.SourceObservationRefs)+len(atom.EvidenceRefs))
		for _, obs := range atom.SourceObservationRefs {
			refs = append(refs, obs.String())
		}
		refs = append(refs, atom.EvidenceRefs...)
		atomCopy := atom
		out = append(out, CandidateEntry{
			CandidateID:      atom.AtomID.String(),
			Source:           "active_atom",
			AssetKind:        "atom",
			Kind:             strings.ToLower(string(atom.Kind)),
			Title:            atom.Value.Subject,
			Text:             atom.Value.Text,
			CreatedAtUS:      atom.CreatedAtUS,
			Features:         FeatureSet(AtomSearchText(atom.Value)),
			EvidenceSnippets: candidateSnippets(r, refs, repoID),
			Target: CandidateTarget{
				Kind: CandidateTargetActiveAtom,
				Atom: &atomCopy,
			},
		})
	}

	// 2. Open/deferred atom proposals (Create | Replace) in repoID.
	props, err := loadJSONRows[model.RevisionProposal](r, `
		SELECT p.payload_json
		FROM proposals p
		WHERE p.is_current = 1
		  AND p.target_kind = 'atom'
		  AND p.status IN ('pending', 'validating', 'deferred')
		  AND (p.repository_id = ? OR p.repository_id IS NULL)
		  AND (p.repository_id IS NULL OR (
		    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = p.repository_id)
		    AND NOT EXISTS (
		      SELECT 1 FROM repositories r
		      WHERE r.repository_id = p.repository_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
		  AND (p.target_id IS NULL OR NOT EXISTS (
		    SELECT 1 FROM object_deletions od
		    WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id
		  ))
		ORDER BY p.proposal_id ASC
	`, repoID.String())
	if err != nil {
		return nil, err
	}

	for i := range props {
		prop := props[i]
		if prop.Payload.Kind != model.ProposalTargetAtom || prop.Payload.Atom == nil {
			continue
		}
		if prop.Payload.Atom.Operation != model.ProposalOpCreate && prop.Payload.Atom.Operation != model.ProposalOpReplace {
			continue
		}
		draft := prop.Payload.Atom.Draft
		if draft == nil {
			continue
		}
		if rID, ok := AtomScopeRepo(draft.Scope); !ok || rID != repoID {
			continue
		}
		propBlocked, err := RefsBlockedInDB(r, nil, CollectProposalRefs(prop))
		if err != nil {
			return nil, err
		}
		if propBlocked {
			continue
		}
		refs := make([]string, 0, len(draft.EvidenceRefs)+len(prop.SourceCohortRefs))
		refs = append(refs, draft.EvidenceRefs...)
		refs = append(refs, prop.SourceCohortRefs...)
		propCopy := prop
		out = append(out, CandidateEntry{
			CandidateID:      prop.ProposalID.String(),
			Source:           "pending_proposal",
			AssetKind:        "atom",
			Kind:             strings.ToLower(string(draft.Kind)),
			Title:            draft.Value.Subject,
			Text:             draft.Value.Text,
			CreatedAtUS:      prop.CreatedAtUS,
			Features:         FeatureSet(AtomSearchText(draft.Value)),
			EvidenceSnippets: candidateSnippets(r, refs, repoID),
			Target: CandidateTarget{
				Kind:     CandidateTargetPendingProposal,
				Proposal: &propCopy,
			},
		})
	}

	return out, nil
}

// RankCandidates applies hybrid lexical + vector ranking and returns up to Top 8 candidates.
// Score formula: max(lex, sem) + 0.25*min(lex, sem), where sem = 0.55 / (1 + 0.25*rank).
// Admits candidate if score >= 0.12 OR present in semanticRanks OR (sameKindCount <= 12 && sameKind).
func RankCandidates(
	draft PreparedDraft,
	candidates []CandidateEntry,
	semanticRanks map[string]int,
) []RankedCandidate {
	draftFeatures := FeatureSet(draft.SearchText())
	draftKind := draft.KindLabel()
	draftAsset := draft.AssetKind()

	sameAsset := make([]CandidateEntry, 0, len(candidates))
	sameKindCount := 0
	for _, cand := range candidates {
		if cand.AssetKind != draftAsset {
			continue
		}
		sameAsset = append(sameAsset, cand)
		if cand.Kind == draftKind {
			sameKindCount++
		}
	}
	includeSmallSameKind := sameKindCount <= SmallSameKindPool

	scored := make([]RankedCandidate, 0, len(sameAsset))
	for _, cand := range sameAsset {
		lex := LexicalSimilarity(draftFeatures, cand.Features)
		semRank, hasSem := semanticRanks[cand.CandidateID]
		var semBoost float64
		if hasSem {
			semBoost = 0.55 / (1.0 + float64(semRank)*0.25)
		}
		score := max(lex, semBoost) + 0.25*min(lex, semBoost)
		if score >= MinCandidateSimilarity || hasSem || (includeSmallSameKind && cand.Kind == draftKind) {
			scored = append(scored, RankedCandidate{
				CandidateID: cand.CandidateID,
				Entry:       cand,
				Score:       score,
			})
		}
	}

	slices.SortFunc(scored, func(a, b RankedCandidate) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Entry.CreatedAtUS, a.Entry.CreatedAtUS); c != 0 {
			return c
		}
		return strings.Compare(a.CandidateID, b.CandidateID)
	})
	if len(scored) > MaxReconcileCandidates {
		scored = scored[:MaxReconcileCandidates]
	}
	return scored
}

func findCandidate(cands []RankedCandidate, tid string) *CandidateEntry {
	for i := range cands {
		if cands[i].CandidateID == tid {
			return &cands[i].Entry
		}
	}
	return nil
}

func resolveMutableTarget(
	algorithmRevision string,
	cands []RankedCandidate,
	targetID *string,
	usedTargets map[string]struct{},
	episodeTimeUS int64,
	actionLabel string,
) (string, *CandidateEntry, bool) {
	if targetID == nil {
		return "", nil, false
	}
	tid := *targetID
	if _, used := usedTargets[tid]; used {
		return "", nil, false
	}
	cand := findCandidate(cands, tid)
	if cand == nil {
		return "", nil, false
	}
	if episodeTimeUS < cand.CreatedAtUS {
		slog.Warn("blocked asset reconcile mutation from older episode",
			"job_kind", algorithmRevision,
			"action", actionLabel,
			"target", tid,
			"episode_time_us", episodeTimeUS,
			"target_created_at_us", cand.CreatedAtUS,
		)
		return "", nil, false
	}
	return tid, cand, true
}

// ApplyReconcilePlan executes reconcile ops enforcing all 7 safety invariants:
//  1. Schema-error conservative fallback (>= 0.55 skip, else add)
//  2. Intra-batch duplicate suppression (>= 0.72) & omitted-op >= 0.72 auto-skip
//  3. Hard episode_time_us < target.created_at_us block on update & deprecate
//  4. Single target mutation lock (usedTargets)
//  5. textguard.ValidateAtomValueQuality & !AtomRefineStripsAllAnchors
//  6. Forbid normative (Constraint/Decision) downgrade to descriptive
//  7. In-place pending proposal evolution waking Deferred + ManualRequired routing
func ApplyReconcilePlan(
	emitter *ProposalEmitter,
	drafts []PreparedDraft,
	offered [][]RankedCandidate,
	ops []llm.AssetReconcileOp,
	reconcileFailed bool,
	episodeTimeUS int64,
) (ReconcilePlanResult, error) {
	opByIdx := make(map[int]llm.AssetReconcileOp, len(ops))
	for _, op := range ops {
		if _, exists := opByIdx[op.DraftIdx]; !exists {
			opByIdx[op.DraftIdx] = op
		}
	}

	var res ReconcilePlanResult
	usedTargets := make(map[string]struct{})
	type emittedFeature struct {
		kind     string
		features map[string]struct{}
	}
	emittedFeatures := make([]emittedFeature, 0, len(drafts))

	for idx, draft := range drafts {
		draftKind := draft.AssetKind()
		draftFeatures := FeatureSet(draft.SearchText())
		isDupInBatch := false
		for _, prev := range emittedFeatures {
			if prev.kind == draftKind && LexicalSimilarity(draftFeatures, prev.features) >= IntraBatchDuplicateSimilarity {
				isDupInBatch = true
				break
			}
		}
		if isDupInBatch {
			continue
		}

		var cands []RankedCandidate
		if idx < len(offered) {
			cands = offered[idx]
		}
		var topScore float64
		if len(cands) > 0 {
			topScore = cands[0].Score
		}

		op, hasOp := opByIdx[idx]
		var action llm.AssetReconcileAction
		var targetID *string
		if hasOp {
			action = op.Action
			targetID = op.TargetID
		} else if (reconcileFailed && topScore >= HighSimilarityFallbackSkip) || topScore >= IntraBatchDuplicateSimilarity {
			action = llm.ReconcileActionSkip
			if len(cands) > 0 {
				tid := cands[0].CandidateID
				targetID = &tid
			}
		} else {
			action = llm.ReconcileActionAdd
		}

		switch action {
		case llm.ReconcileActionSkip:
			if targetID == nil {
				continue
			}
			tid := *targetID
			if _, used := usedTargets[tid]; used {
				continue
			}
			matched := findCandidate(cands, tid)
			if matched == nil {
				continue
			}
			switch matched.Target.Kind {
			case CandidateTargetPendingProposal:
				existing := matched.Target.Proposal
				nextRev, err := emitter.EmitPendingSuccessor(existing.ProposalID, nil, emitter.EvidenceDigests, nil)
				if err != nil {
					return res, err
				}
				if nextRev != nil {
					res.CorroboratedProposals = append(res.CorroboratedProposals, CorroboratedProposal{
						ProposalID: existing.ProposalID,
						RevisionID: *nextRev,
					})
					usedTargets[tid] = struct{}{}
					res.AppliedCount++
				}
			case CandidateTargetActiveAtom:
				res.CorroboratedAtoms = append(res.CorroboratedAtoms, matched.Target.Atom.AtomID)
			}

		case llm.ReconcileActionUpdate:
			tid, cand, ok := resolveMutableTarget(emitter.AlgorithmRevision, cands, targetID, usedTargets, episodeTimeUS, "update")
			if !ok {
				continue
			}
			if cand.Target.Kind == CandidateTargetActiveAtom {
				res.CorroboratedAtoms = append(res.CorroboratedAtoms, cand.Target.Atom.AtomID)
			}
			var mergedVal *llm.ProviderAtomValue
			if hasOp {
				mergedVal = op.MergedValue
			}
			applied, err := applyUpdate(emitter, cand.Target, draft, mergedVal, &res.CorroboratedProposals)
			if err != nil {
				return res, err
			}
			if applied {
				usedTargets[tid] = struct{}{}
				emittedFeatures = append(emittedFeatures, emittedFeature{kind: draftKind, features: draftFeatures})
				res.AppliedCount++
			}

		case llm.ReconcileActionDeprecate:
			tid, cand, ok := resolveMutableTarget(emitter.AlgorithmRevision, cands, targetID, usedTargets, episodeTimeUS, "deprecate")
			if !ok {
				continue
			}
			var reason *string
			if hasOp {
				reason = op.Reason
			}
			applied, err := applyDeprecate(emitter, cand.Target, draft.SourceRefs, reason)
			if err != nil {
				return res, err
			}
			if applied {
				usedTargets[tid] = struct{}{}
				res.AppliedCount++
			}

		case llm.ReconcileActionAdd:
			applied, err := applyCreate(emitter, draft)
			if err != nil {
				return res, err
			}
			if applied {
				emittedFeatures = append(emittedFeatures, emittedFeature{kind: draftKind, features: draftFeatures})
				res.AppliedCount++
			}
		}
	}

	return res, nil
}

func applyMergedAtomValue(draft *PreparedDraft, merged *llm.ProviderAtomValue) bool {
	if merged == nil {
		return true
	}
	candidate := merged.ToModelAtomValue()
	NormalizeAtomValue(&candidate)
	if !textguard.ValidateAtomValueQuality(candidate) || candidate.Validate() != nil {
		return false
	}
	draft.Draft.Value = candidate
	return true
}

func existingAtomValue(target CandidateTarget) (*model.AtomValue, bool) {
	switch target.Kind {
	case CandidateTargetActiveAtom:
		if target.Atom != nil {
			return &target.Atom.Value, true
		}
	case CandidateTargetPendingProposal:
		if target.Proposal != nil && target.Proposal.Payload.Kind == model.ProposalTargetAtom && target.Proposal.Payload.Atom != nil {
			op := target.Proposal.Payload.Atom.Operation
			if (op == model.ProposalOpCreate || op == model.ProposalOpReplace) && target.Proposal.Payload.Atom.Draft != nil {
				return &target.Proposal.Payload.Atom.Draft.Value, true
			}
		}
	}
	return nil, false
}

func replacePendingPayload(existing model.ProposalPayload, draft PreparedDraft) (model.ProposalPayload, []string, bool) {
	if existing.Kind != model.ProposalTargetAtom || existing.Atom == nil {
		return model.ProposalPayload{}, nil, false
	}
	op := existing.Atom.Operation
	if (op != model.ProposalOpCreate && op != model.ProposalOpReplace) || existing.Atom.Draft == nil {
		return model.ProposalPayload{}, nil, false
	}
	if existing.Atom.Draft.Kind.IsNormative() && !draft.Draft.Kind.IsNormative() {
		return model.ProposalPayload{}, nil, false
	}
	draftCopy := CloneAtomDraft(draft.Draft)
	return model.ProposalPayload{
		Kind: model.ProposalTargetAtom,
		Atom: &model.AtomProposalPayload{
			Operation: op,
			Draft:     &draftCopy,
		},
	}, draft.SourceRefs, true
}

func applyUpdate(
	emitter *ProposalEmitter,
	target CandidateTarget,
	draft PreparedDraft,
	mergedVal *llm.ProviderAtomValue,
	corroboratedProposals *[]CorroboratedProposal,
) (bool, error) {
	draft.Draft = CloneAtomDraft(draft.Draft)
	if !applyMergedAtomValue(&draft, mergedVal) {
		return false, nil
	}
	if !textguard.ValidateAtomValueQuality(draft.Draft.Value) {
		return false, nil
	}
	if oldVal, ok := existingAtomValue(target); ok && textguard.AtomRefineStripsAllAnchors(*oldVal, draft.Draft.Value) {
		slog.Warn("rejected anchor-stripping asset reconcile update", "job_kind", emitter.AlgorithmRevision)
		return false, nil
	}

	switch target.Kind {
	case CandidateTargetPendingProposal:
		existing := target.Proposal
		nextPayload, refs, ok := replacePendingPayload(existing.Payload, draft)
		if !ok {
			return false, nil
		}
		nextRev, err := emitter.EmitPendingSuccessor(existing.ProposalID, &nextPayload, emitter.EvidenceDigests, refs)
		if err != nil {
			return false, err
		}
		if nextRev == nil {
			return false, nil
		}
		*corroboratedProposals = append(*corroboratedProposals, CorroboratedProposal{
			ProposalID: existing.ProposalID,
			RevisionID: *nextRev,
		})
		return true, nil

	case CandidateTargetActiveAtom:
		atom := target.Atom
		if atom.Scope != draft.Draft.Scope || (atom.Kind.IsNormative() && !draft.Draft.Kind.IsNormative()) {
			return false, nil
		}
		draft.Draft.EvidenceRefs = codec.NonNilSlice[string](
			MergeBoundedRefs(atom.EvidenceRefs, draft.Draft.EvidenceRefs, MaxDomainRefs),
		)
		if err := draft.Draft.ValidateUnprivileged(); err != nil {
			return false, nil
		}
		draftCopy := CloneAtomDraft(draft.Draft)
		atomPayload := &model.AtomProposalPayload{
			Operation: model.ProposalOpReplace,
			Draft:     &draftCopy,
		}
		if err := atomPayload.Validate(); err != nil {
			return false, nil
		}
		targetID := &model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID}
		baseRev := atom.RevisionID
		return emitter.SubmitProposal(
			emitter.EvidenceDigests,
			draft.SourceRefs,
			model.ProposalTargetAtom,
			targetID,
			&baseRev,
			model.ProposalOpReplace,
			model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: atomPayload},
		)
	default:
		return false, nil
	}
}

func applyDeprecate(
	emitter *ProposalEmitter,
	target CandidateTarget,
	sourceRefs []string,
	reason *string,
) (bool, error) {
	if target.Kind != CandidateTargetActiveAtom || target.Atom == nil {
		return false, nil
	}
	atom := target.Atom
	rawReason := ""
	if reason != nil {
		rawReason = *reason
	}
	clean := SanitizeSingleLine(rawReason, 1024)
	if clean == "" {
		clean = "Obsolete or refuted by newer repository evidence"
	}
	atomPayload := &model.AtomProposalPayload{
		Operation: model.ProposalOpDeprecate,
		Reason:    clean,
	}
	if err := atomPayload.Validate(); err != nil {
		return false, nil
	}
	targetID := &model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID}
	baseRev := atom.RevisionID
	return emitter.SubmitProposal(
		emitter.EvidenceDigests,
		sourceRefs,
		model.ProposalTargetAtom,
		targetID,
		&baseRev,
		model.ProposalOpDeprecate,
		model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: atomPayload},
	)
}

func applyCreate(emitter *ProposalEmitter, draft PreparedDraft) (bool, error) {
	draftCopy := CloneAtomDraft(draft.Draft)
	atomPayload := &model.AtomProposalPayload{
		Operation: model.ProposalOpCreate,
		Draft:     &draftCopy,
	}
	if err := atomPayload.Validate(); err != nil {
		return false, nil
	}
	return emitter.SubmitProposal(
		emitter.EvidenceDigests,
		draft.SourceRefs,
		model.ProposalTargetAtom,
		nil,
		nil,
		model.ProposalOpCreate,
		model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: atomPayload},
	)
}

// CloneAtomDraft returns a deep copy of AtomDraft so mutations never alias slices or pointers.
func CloneAtomDraft(d model.AtomDraft) model.AtomDraft {
	out := d
	out.Value.Object = clonePtr(d.Value.Object)
	out.Value.Qualifiers = nonNilClone(d.Value.Qualifiers)
	out.Value.CriticalRevisionRefs = nonNilClone(d.Value.CriticalRevisionRefs)
	if d.ApplicabilityExpr.Constraint != nil {
		c := cloneConstraintExpr(*d.ApplicabilityExpr.Constraint)
		out.ApplicabilityExpr.Constraint = &c
	}
	if d.FutureCueLifecycleExprs != nil {
		fc := model.FutureCueLifecycleExprs{
			SuppressExpr: cloneConstraintExpr(d.FutureCueLifecycleExprs.SuppressExpr),
			ResolveExpr:  cloneConstraintExpr(d.FutureCueLifecycleExprs.ResolveExpr),
		}
		out.FutureCueLifecycleExprs = &fc
	}
	out.ValidityInterval.ValidUntilUS = clonePtr(d.ValidityInterval.ValidUntilUS)
	out.Provenance = nonNilClone(d.Provenance)
	out.SourceObservationRefs = nonNilClone(d.SourceObservationRefs)
	out.EvidenceRefs = nonNilClone(d.EvidenceRefs)
	out.SupersedesRevisionRefs = nonNilClone(d.SupersedesRevisionRefs)
	out.SupportsRevisionRefs = nonNilClone(d.SupportsRevisionRefs)
	out.ContradictsRevisionRefs = nonNilClone(d.ContradictsRevisionRefs)
	return out
}

func cloneConstraintExpr(e model.ConstraintExpr) model.ConstraintExpr {
	out := e
	if e.Terms != nil {
		out.Terms = make([]model.ConstraintExpr, len(e.Terms))
		for i := range e.Terms {
			out.Terms[i] = cloneConstraintExpr(e.Terms[i])
		}
	}
	if e.Term != nil {
		t := cloneConstraintExpr(*e.Term)
		out.Term = &t
	}
	if e.Values != nil {
		out.Values = slices.Clone(e.Values)
	}
	return out
}

func nonNilClone[T any](in codec.NonNilSlice[T]) codec.NonNilSlice[T] {
	if len(in) == 0 {
		return codec.NonNilSlice[T]{}
	}
	return codec.NonNilSlice[T](slices.Clone(in))
}
