package search

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

// DefaultReadAuthorizer returns ErrDeadlineExhausted on deadline expiry; OnUntrusted is invoked
// inside the active ReadTx and must defer any revocation writes outside the transaction.
type DefaultReadAuthorizer struct {
	LiveTrustEval func(ctx context.Context, locator string) model.TrustState
	OnUntrusted   func(model.RepositoryID)
}

var _ ReadAuthorizer = (*DefaultReadAuthorizer)(nil)

func (a *DefaultReadAuthorizer) liveTrustEvaluator() func(context.Context, string) model.TrustState {
	if a == nil {
		return nil
	}
	return a.LiveTrustEval
}

func (a *DefaultReadAuthorizer) BlockedRepositories(
	ctx context.Context,
	rx *store.ReadTx,
	repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	blocked := make(map[model.RepositoryID]struct{})
	if len(repoIDs) == 0 {
		return blocked, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ErrDeadlineExhausted
	}
	if rx == nil {
		return nil, ErrStore
	}

	uniqueIDs := make([]model.RepositoryID, 0, len(repoIDs))
	idStrs := make([]string, 0, len(repoIDs))
	seen := make(map[model.RepositoryID]struct{}, len(repoIDs))
	for _, rid := range repoIDs {
		if _, dup := seen[rid]; dup {
			continue
		}
		seen[rid] = struct{}{}
		uniqueIDs = append(uniqueIDs, rid)
		idStrs = append(idStrs, rid.String())
	}

	if ctx != nil && ctx != rx.Context() && ctx.Done() != nil {
		old := rx.Conn().SetInterrupt(ctx)
		defer rx.Conn().SetInterrupt(old)
	}

	liveEval := a.liveTrustEvaluator()
	if liveEval == nil {
		blockedStrs, err := store.BlockedRepositories(rx, idStrs)
		if err != nil {
			return nil, checkClosureCtx(ctx, err)
		}
		if ctx != nil && ctx.Err() != nil {
			return nil, ErrDeadlineExhausted
		}
		for _, rid := range uniqueIDs {
			if _, ok := blockedStrs[rid.String()]; ok {
				blocked[rid] = struct{}{}
			}
		}
		return blocked, nil
	}

	states, err := store.GetRepositoryGateStates(rx, idStrs)
	if err != nil {
		return nil, checkClosureCtx(ctx, err)
	}
	for _, rid := range uniqueIDs {
		if ctx != nil && ctx.Err() != nil {
			return nil, ErrDeadlineExhausted
		}
		st := states[rid.String()]
		if st.Blocked() {
			blocked[rid] = struct{}{}
			continue
		}
		trust := liveEval(ctx, st.Repository.CurrentPath)
		if ctx != nil && ctx.Err() != nil {
			return nil, ErrDeadlineExhausted
		}
		if trust != model.TrustTrusted {
			blocked[rid] = struct{}{}
			if trust == model.TrustUntrusted && a != nil && a.OnUntrusted != nil {
				a.OnUntrusted(rid)
			}
		}
	}
	return blocked, nil
}

func (a *DefaultReadAuthorizer) AuthorizeCandidates(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	candidates []SearchCandidate,
) ([]SearchCandidate, map[string]struct{}, error) {
	if len(candidates) == 0 {
		return []SearchCandidate{}, map[string]struct{}{}, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, ErrDeadlineExhausted
	}

	closures, err := ResolveCandidateClosures(ctx, rx, candidates)
	if err != nil {
		return nil, nil, err
	}

	repoSet := make(map[model.RepositoryID]struct{}, len(candidates)+1)
	if repoCtx != nil {
		repoSet[*repoCtx] = struct{}{}
	}
	for _, cl := range closures {
		for rid := range cl.AllRepos {
			repoSet[rid] = struct{}{}
		}
	}
	blockedRepos, err := a.BlockedRepositories(ctx, rx, sortedRepoIDKeys(repoSet))
	if err != nil {
		return nil, nil, err
	}

	suppressedHashes := map[string]struct{}{}
	if rx != nil {
		if snap, sErr := LoadCurrentSuppression(rx); sErr == nil && snap.Available {
			suppressedHashes = snap.RefHashes
		}
	}

	authorized := make([]SearchCandidate, 0, len(candidates))
	blockedIDs := make(map[string]struct{})

	for i, c := range candidates {
		if ctx != nil && ctx.Err() != nil {
			return nil, nil, ErrDeadlineExhausted
		}
		if !ClosureAllowed(closures[i], repoCtx, blockedRepos) {
			blockedIDs[c.CandidateID] = struct{}{}
			continue
		}
		if c.SuppressionRefHash != "" {
			if _, sup := suppressedHashes[c.SuppressionRefHash]; sup {
				blockedIDs[c.CandidateID] = struct{}{}
				continue
			}
		}
		if rx != nil && isObjectDeleted(rx, c.ObjectKind, c.SourceRef) {
			blockedIDs[c.CandidateID] = struct{}{}
			continue
		}
		authorized = append(authorized, c)
	}
	return authorized, blockedIDs, nil
}

func (a *DefaultReadAuthorizer) AuthorizeObject(
	ctx context.Context,
	rx *store.ReadTx,
	repoCtx *model.RepositoryID,
	objectKind, objectID, revisionID string,
	docRepoID *string,
) (bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, ErrDeadlineExhausted
	}
	closure, err := ResolveObjectClosure(ctx, rx, objectKind, objectID, revisionID, docRepoID)
	if err != nil {
		return false, err
	}
	if closure.InvalidRepo {
		return false, nil
	}
	repoSet := make(map[model.RepositoryID]struct{}, len(closure.AllRepos)+1)
	if repoCtx != nil {
		repoSet[*repoCtx] = struct{}{}
	}
	for rid := range closure.AllRepos {
		repoSet[rid] = struct{}{}
	}
	blocked, err := a.BlockedRepositories(ctx, rx, sortedRepoIDKeys(repoSet))
	if err != nil {
		return false, err
	}
	if !ClosureAllowed(closure, repoCtx, blocked) {
		return false, nil
	}
	if rx != nil && isObjectDeleted(rx, objectKind, objectID) {
		return false, nil
	}
	return true, nil
}

func deletionTargetKind(objectKind string) string {
	switch objectKind {
	case "atom_revision", "atom":
		return "atom"
	case "procedure_revision", "procedure":
		return "procedure"
	case "core_membership":
		return "core_membership"
	default:
		return ""
	}
}

func isObjectDeleted(r store.Reader, objectKind, objectID string) bool {
	targetKind := deletionTargetKind(objectKind)
	if r == nil || objectID == "" || targetKind == "" {
		return false
	}
	deleted, err := store.IsObjectDeleted(r, targetKind, objectID)
	return err == nil && deleted
}

func isSuppressionHashPresent(conn *sqlite3.Conn, hash string) bool {
	if conn == nil || hash == "" {
		return false
	}
	found := false
	_ = sqlite.ForEach(conn, `SELECT 1 FROM suppression_hashes WHERE ref_hash = ? LIMIT 1`, func(*sqlite3.Stmt) error {
		found = true
		return nil
	}, hash)
	return found
}

var codeEditMarkers = []string{
	"edit_file",
	"write_file",
	"apply_patch",
	"replace_file_content",
	"multi_replace_file_content",
	"diff --git",
	"+++ b/",
	"*** update file:",
	"*** add file:",
}

var codeEditFailureMarkers = []string{
	"not found in the file",
	"no edits were applied",
	"failed to apply",
	"exit code 1",
	"command exited with code 1",
	"permission denied",
	"patch failed",
	"tool error",
}

func IsSuccessfulEditSurface(text, fileQueryLower string) bool {
	if fileQueryLower == "" {
		return false
	}
	lower := strings.ToLower(text)
	if !strings.Contains(lower, fileQueryLower) {
		return false
	}
	hasEdit := false
	for _, m := range codeEditMarkers {
		if strings.Contains(lower, m) {
			hasEdit = true
			break
		}
	}
	if !hasEdit {
		return false
	}
	for _, f := range codeEditFailureMarkers {
		if strings.Contains(lower, f) {
			return false
		}
	}
	return true
}

type CodeEvolutionStep struct {
	Step       int    `json:"step"`
	OccurredAt string `json:"occurred_at"`
	WorktreeID string `json:"worktree_id,omitempty"`
	ObsRef     string `json:"obs_ref"`
	Snippet    string `json:"snippet"`
}

func collectCodeEvolutionChain(
	ctx context.Context,
	rx *store.ReadTx,
	repoID *model.RepositoryID,
	fileQuery string,
	authorizer ReadAuthorizer,
	key *security.DeviceKey,
	limit int,
) ([]CodeEvolutionStep, error) {
	queryLower := strings.ToLower(strings.TrimSpace(fileQuery))
	if queryLower == "" || limit <= 0 || rx == nil {
		return nil, nil
	}
	if authorizer != nil && repoID != nil {
		blocked, bErr := authorizer.BlockedRepositories(ctx, rx, []model.RepositoryID{*repoID})
		if bErr != nil {
			return nil, bErr
		}
		if _, isBlocked := blocked[*repoID]; isBlocked {
			return nil, nil
		}
	}

	type rawStep struct {
		eventTimeUS int64
		sourceSeq   int64
		worktreeID  string
		obsRef      string
		repoID      *string
		text        string
	}
	seenObs := make(map[string]struct{})
	var raw []rawStep
	scanSteps := func(q string, args []any) error {
		return sqlite.ForEach(rx.Conn(), q, func(stmt *sqlite3.Stmt) error {
			obsRef := stmt.ColumnText(0)
			if _, dup := seenObs[obsRef]; dup {
				return nil
			}
			text := stmt.ColumnText(5)
			if !IsSuccessfulEditSurface(text, queryLower) {
				return nil
			}
			seenObs[obsRef] = struct{}{}
			raw = append(raw, rawStep{
				eventTimeUS: stmt.ColumnInt64(1),
				sourceSeq:   stmt.ColumnInt64(2),
				worktreeID:  derefStr(sqlite.ScanNullText(stmt, 3)),
				obsRef:      obsRef,
				repoID:      sqlite.ScanNullText(stmt, 4),
				text:        text,
			})
			return nil
		}, args...)
	}

	var repoFilterArgs []any
	srRepoCond, sdRepoCond := "", ""
	if repoID != nil {
		srRepoCond = ` AND sr.repository_id = ?`
		sdRepoCond = ` AND s.repository_id = ?`
		repoFilterArgs = []any{repoID.String()}
	}
	if err := scanSteps(`
		SELECT sr.source_observation_id, sr.event_time_us, sr.source_sequence,
		       sr.worktree_id, sr.repository_id, sr.surface_text
		FROM source_records sr
		WHERE sr.surface_text IS NOT NULL
		  AND (sr.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sr.suppression_ref_hash))
		  AND (sr.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = sr.repository_id))`+
		srRepoCond+`
		ORDER BY sr.event_time_us ASC, sr.source_sequence ASC, sr.source_observation_id ASC
	`, repoFilterArgs); err != nil {
		return nil, err
	}
	if err := scanSteps(`
		SELECT COALESCE(s.source_ref, s.doc_id), s.event_time_us, s.source_sequence,
		       s.worktree_id, s.repository_id, s.text
		FROM search_docs s
		WHERE s.row_variant = 'evidence_surface'
		  AND (s.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = s.suppression_ref_hash))
		  AND (s.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = s.repository_id))`+
		sdRepoCond+`
		ORDER BY s.event_time_us ASC, s.source_sequence ASC, s.doc_id ASC
	`, repoFilterArgs); err != nil {
		return nil, err
	}

	authorized := make([]rawStep, 0, len(raw))
	for _, r := range raw {
		if authorizer != nil {
			ok, authErr := authorizer.AuthorizeObject(ctx, rx, repoID, SearchEvidenceSurface, r.obsRef, r.obsRef, r.repoID)
			if authErr != nil {
				return nil, authErr
			}
			if !ok {
				continue
			}
		}
		authorized = append(authorized, r)
	}

	sort.Slice(authorized, func(i, j int) bool {
		if authorized[i].eventTimeUS != authorized[j].eventTimeUS {
			return authorized[i].eventTimeUS < authorized[j].eventTimeUS
		}
		if authorized[i].sourceSeq != authorized[j].sourceSeq {
			return authorized[i].sourceSeq < authorized[j].sourceSeq
		}
		return authorized[i].obsRef < authorized[j].obsRef
	})

	start := 0
	if len(authorized) > limit {
		start = len(authorized) - limit
	}
	window := authorized[start:]
	steps := make([]CodeEvolutionStep, len(window))
	for i, r := range window {
		clean := RedactOutputText(r.text, key)
		steps[i] = CodeEvolutionStep{
			Step:       i + 1,
			OccurredAt: llm.FormatPromptTimestamp(r.eventTimeUS),
			WorktreeID: r.worktreeID,
			ObsRef:     r.obsRef,
			Snippet:    textguard.TruncateUTF8Snippet(clean, CodeEvolutionSnippetBytes),
		}
	}
	return steps, nil
}

func collectAnchorObsRefs(rawRefs []string) ([]model.SourceObservationID, []string) {
	var obsIDs []model.SourceObservationID
	seen := make(map[model.SourceObservationID]struct{}, len(rawRefs))
	var extra []string
	for _, raw := range rawRefs {
		if obs, err := model.ParseSourceObservationID(raw); err == nil {
			if _, dup := seen[obs]; !dup {
				seen[obs] = struct{}{}
				obsIDs = append(obsIDs, obs)
			}
		} else if strings.HasPrefix(raw, "sdig:") || strings.HasPrefix(raw, "obs:") {
			extra = append(extra, raw)
		}
	}
	return obsIDs, extra
}

func extractAnchorObsFromAtom(atom model.Atom) ([]model.SourceObservationID, []string) {
	raw := make([]string, 0, len(atom.SourceObservationRefs)+len(atom.EvidenceRefs))
	for _, obs := range atom.SourceObservationRefs {
		raw = append(raw, obs.String())
	}
	raw = append(raw, atom.EvidenceRefs...)
	return collectAnchorObsRefs(raw)
}

func extractAnchorObsFromDigest(digest model.SemanticDigest) ([]model.SourceObservationID, []string) {
	var raw []string
	app := digest.Application
	for _, list := range [][]model.SemanticStructuredDelta{
		app.DecisionDelta, app.FailedRoutes, app.OutcomeDelta,
		app.ResolvedItems, app.OpenLoops, app.ProgressDelta,
	} {
		for _, delta := range list {
			raw = append(raw, delta.DirectRefs...)
		}
	}
	raw = append(raw, digest.SelectedDirectRefs[:min(len(digest.SelectedDirectRefs), 8)]...)
	return collectAnchorObsRefs(raw)
}

func expandGroundedEvidenceWindow(
	ctx context.Context,
	rx *store.ReadTx,
	repoID *model.RepositoryID,
	scopeLabel string,
	anchorObs []model.SourceObservationID,
	extraRefs []string,
	authorizer ReadAuthorizer,
	key *security.DeviceKey,
) ([]ServiceItem, []string, error) {
	if len(anchorObs) == 0 || repoID == nil || rx == nil {
		return nil, finalizeExtraRefs(extraRefs, nil), nil
	}

	type streamKey struct {
		inst string
		rev  string
	}
	type seqSlot struct {
		inst string
		rev  string
		seq  int64
	}
	type surfaceRec struct {
		obsID        string
		repoID       *string
		seq          int64
		role         string
		surfaceText  string
		contentTrust string
		completeness string
		suppressed   bool
	}

	targetSlots := make(map[seqSlot]struct{})
	streams := make(map[streamKey][2]int64)
	surfacesByObs := make(map[string]surfaceRec)

	recordSurface := func(obsID string, rID *string, seq int64, role, surfText string, suppHash *string) {
		if _, exists := surfacesByObs[obsID]; exists {
			return
		}
		surfacesByObs[obsID] = surfaceRec{
			obsID:        obsID,
			repoID:       rID,
			seq:          seq,
			role:         role,
			surfaceText:  surfText,
			contentTrust: string(model.ContentTrustObserved),
			completeness: "complete",
			suppressed:   suppHash != nil && isSuppressionHashPresent(rx.Conn(), *suppHash),
		}
	}

	anchorIDs := make([]string, len(anchorObs))
	for i, id := range anchorObs {
		anchorIDs[i] = id.String()
	}

	if err := sqlite.ForEach(rx.Conn(), `
		SELECT sr.source_observation_id, sr.source_instance_id, sr.source_revision,
		       sr.source_sequence, sr.observation_role, sr.repository_id,
		       sr.surface_text, sr.suppression_ref_hash
		FROM source_records sr
		WHERE sr.source_observation_id IN (`+sqlite.Placeholders(len(anchorIDs))+`)
	`, func(stmt *sqlite3.Stmt) error {
		obsID, inst, rev := stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2)
		seq, role := stmt.ColumnInt64(3), stmt.ColumnText(4)
		rID, surfText, suppHash := sqlite.ScanNullText(stmt, 5), sqlite.ScanNullText(stmt, 6), sqlite.ScanNullText(stmt, 7)

		lo, hi := max(seq-GetEvidenceWindowRadius, 0), seq+GetEvidenceWindowRadius
		for s := lo; s <= hi; s++ {
			targetSlots[seqSlot{inst: inst, rev: rev, seq: s}] = struct{}{}
		}
		sk := streamKey{inst: inst, rev: rev}
		if cur, exists := streams[sk]; !exists {
			streams[sk] = [2]int64{lo, hi}
		} else {
			streams[sk] = [2]int64{min(lo, cur[0]), max(hi, cur[1])}
		}
		if surfText != nil && rID != nil && *rID == repoID.String() {
			recordSurface(obsID, rID, seq, role, *surfText, suppHash)
		}
		return nil
	}, stringsToAny(anchorIDs)...); err != nil {
		return nil, nil, err
	}

	type neighborCandidate struct {
		seq   int64
		obsID string
	}
	var neighbors []neighborCandidate
	for sk, bounds := range streams {
		if err := sqlite.ForEach(rx.Conn(), `
			SELECT sr.source_observation_id, sr.source_sequence, sr.observation_role,
			       sr.repository_id, sr.surface_text, sr.suppression_ref_hash
			FROM source_records sr
			WHERE sr.source_instance_id = ? AND sr.source_revision = ?
			  AND sr.source_sequence >= ? AND sr.source_sequence <= ?
			  AND sr.surface_text IS NOT NULL AND sr.repository_id = ?
			ORDER BY sr.source_sequence ASC, sr.source_observation_id ASC
		`, func(stmt *sqlite3.Stmt) error {
			obsID, seq, role := stmt.ColumnText(0), stmt.ColumnInt64(1), stmt.ColumnText(2)
			rID, surfText, suppHash := sqlite.ScanNullText(stmt, 3), stmt.ColumnText(4), sqlite.ScanNullText(stmt, 5)
			if _, wanted := targetSlots[seqSlot{inst: sk.inst, rev: sk.rev, seq: seq}]; !wanted {
				return nil
			}
			recordSurface(obsID, rID, seq, role, surfText, suppHash)
			if role == string(model.ObservationRoleMessage) {
				neighbors = append(neighbors, neighborCandidate{seq: seq, obsID: obsID})
			}
			return nil
		}, sk.inst, sk.rev, bounds[0], bounds[1], repoID.String()); err != nil {
			return nil, nil, err
		}
	}

	orderedObs := make([]string, 0, len(anchorObs)+len(neighbors))
	seenOrdered := make(map[string]struct{}, len(anchorObs)+len(neighbors))
	for _, obs := range anchorObs {
		id := obs.String()
		if _, ok := surfacesByObs[id]; ok {
			if _, dup := seenOrdered[id]; !dup {
				seenOrdered[id] = struct{}{}
				orderedObs = append(orderedObs, id)
			}
		}
	}
	sort.Slice(neighbors, func(i, j int) bool {
		if neighbors[i].seq != neighbors[j].seq {
			return neighbors[i].seq < neighbors[j].seq
		}
		return neighbors[i].obsID < neighbors[j].obsID
	})
	for _, nb := range neighbors {
		if _, dup := seenOrdered[nb.obsID]; !dup {
			seenOrdered[nb.obsID] = struct{}{}
			orderedObs = append(orderedObs, nb.obsID)
		}
	}

	items := make([]ServiceItem, 0, GetMaxEvidenceItems)
	inlined := make(map[string]struct{}, GetMaxEvidenceItems)
	for _, obsID := range orderedObs {
		rec, ok := surfacesByObs[obsID]
		if !ok || rec.suppressed {
			continue
		}
		if authorizer != nil {
			allowed, err := authorizer.AuthorizeObject(ctx, rx, repoID, SearchEvidenceSurface, obsID, obsID, rec.repoID)
			if err != nil {
				return nil, nil, err
			}
			if !allowed {
				continue
			}
		}
		if len(items) < GetMaxEvidenceItems {
			clean := RedactOutputText(rec.surfaceText, key)
			snippet := textguard.TruncateUTF8Snippet(clean, GetEvidenceSnippetBytes)
			if snippet != "" {
				items = append(items, ServiceItem{
					Partition:            PartitionEvidence,
					Kind:                 SearchEvidenceSurface,
					ObjectRef:            obsID,
					ObjectRevisionRef:    obsID,
					SourceRevisionRef:    obsID,
					Scope:                scopeLabel,
					ContentTrust:         model.ContentTrust(rec.contentTrust),
					CaptureCompleteness:  rec.completeness,
					InstructionAuthority: model.InstructionAuthorityNone,
					Text:                 snippet,
				})
				inlined[obsID] = struct{}{}
				continue
			}
		}
		extraRefs = append(extraRefs, obsID)
	}

	return items, finalizeExtraRefs(extraRefs, inlined), nil
}

func finalizeExtraRefs(extra []string, inlined map[string]struct{}) []string {
	if len(extra) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(extra))
	out := make([]string, 0, len(extra))
	for _, r := range extra {
		if r == "" {
			continue
		}
		if inlined != nil {
			if _, ok := inlined[r]; ok {
				continue
			}
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	sort.Strings(out)
	if len(out) > GetMaxNextRefs {
		out = out[:GetMaxNextRefs]
	}
	return out
}

func FormatDraftProcedurePresentation(draft model.ProcedureDraft, updatedAtUS int64, reason string) (string, error) {
	m := map[string]any{
		"title":          draft.Title,
		"description":    draft.Summary,
		"kind":           string(draft.Kind),
		"decision":       "APPLY",
		"reason":         reason,
		"guardrail_only": false,
		"usage_tracked":  false,
		"actions":        &draft.Actions,
		"done":           &draft.Done,
	}
	if updatedAtUS > 0 {
		m["updated_at"] = llm.FormatPromptTimestamp(updatedAtUS)
	}
	when := make(map[string]any)
	if draft.When.Stage != "" {
		when["stage"] = draft.When.Stage
	}
	if len(draft.When.Goals) > 0 {
		when["goals"] = draft.When.Goals
	}
	if len(draft.When.Signals) > 0 {
		when["signals"] = draft.When.Signals
	}
	if len(draft.When.Targets) > 0 {
		when["targets"] = draft.When.Targets
	}
	if len(draft.When.Requires) > 0 {
		when["requires"] = draft.When.Requires
	}
	if len(draft.When.Excludes) > 0 {
		when["excludes"] = draft.When.Excludes
	}
	if len(when) > 0 {
		m["when"] = when
	}
	avoid := draft.Actions.Avoid
	if avoid == nil {
		avoid = []string{}
	}
	excludes := draft.When.Excludes
	if excludes == nil {
		excludes = []string{}
	}
	pitfalls := draft.Pitfalls
	if pitfalls == nil {
		pitfalls = []string{}
	}
	m["avoid"] = avoid
	m["excludes"] = excludes
	m["pitfalls"] = pitfalls
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("search: marshal procedure presentation: %w", err)
	}
	return string(b), nil
}

type resolvedObject struct {
	kind         string
	partition    ItemPartition
	objectRef    string
	revisionRef  string
	sourceRevRef string
	repoID       *string
	wtID         *string
	taskID       *string
	authority    string
	contentTrust model.ContentTrust
	completeness string
	payloadText  string
	suppressionH *string
	atomObj      *model.Atom
	digestObj    *model.SemanticDigest
}

func resolveGetObject(rx *store.ReadTx, identifier string) (*resolvedObject, error) {
	if rx == nil || identifier == "" {
		return nil, store.ErrNotFound
	}
	if obj := dispatchGetObject(rx, identifier); obj != nil {
		return obj, nil
	}
	if doc, err := getSearchDocByAnyRef(rx.Conn(), identifier); err == nil {
		kind := firstNonEmpty(derefStr(doc.ObjectKind), doc.RowVariant)
		objRef := firstNonEmpty(derefStr(doc.SourceRef), doc.DocID)
		revRef := firstNonEmpty(derefStr(doc.CandidateID), doc.DocID)
		trust := model.ContentTrust(derefStr(doc.ContentTrust))
		if trust == "" {
			trust = model.ContentTrustObserved
		}
		return &resolvedObject{
			kind: kind, partition: partitionForKind(kind),
			objectRef: objRef, revisionRef: revRef, sourceRevRef: objRef,
			repoID: doc.RepositoryID, wtID: doc.WorktreeID, taskID: doc.TaskID,
			authority: derefStr(doc.Authority), contentTrust: trust,
			completeness: derefStr(doc.CaptureCompleteness), payloadText: doc.Text,
			suppressionH: doc.SuppressionRefHash,
		}, nil
	}
	return nil, store.ErrNotFound
}

func dispatchGetObject(rx *store.ReadTx, identifier string) *resolvedObject {
	family, _, hasColon := strings.Cut(identifier, ":")
	if hasColon {
		switch family {
		case "atom":
			return resolveAtomByRef(rx, identifier)
		case "proc":
			return resolveProcedureByRef(rx, identifier)
		case "sdig":
			return resolveDigestByRef(rx, identifier)
		case "ep", "ws":
			return resolveEpisodeByRef(rx, identifier)
		case "obs", "src", "ev":
			return resolveSourceByRef(rx, identifier)
		case "task":
			if t, err := rx.GetCurrentTask(identifier); err == nil {
				tid := t.TaskID
				return newResolved("task", PartitionEvidence, t.TaskID, t.RevisionID, nil, nil, &tid, model.ContentTrustObserved, t.PayloadJSON)
			}
			return nil
		case "proposal":
			return resolveProposalByRef(rx, identifier)
		case "coremem":
			return resolveCoreMembershipByRef(rx, identifier)
		}
	}
	for _, fn := range []func(*store.ReadTx, string) *resolvedObject{
		resolveAtomByRef,
		resolveProcedureByRef,
		resolveDigestByRef,
		resolveEpisodeByRef,
		resolveSourceByRef,
		resolveProposalByRef,
		resolveCoreMembershipByRef,
	} {
		if obj := fn(rx, identifier); obj != nil {
			return obj
		}
	}
	return nil
}

func newResolved(
	kind string, part ItemPartition, objRef, revRef string,
	repoID, wtID, taskID *string, trust model.ContentTrust, payload string,
) *resolvedObject {
	return &resolvedObject{
		kind: kind, partition: part, objectRef: objRef, revisionRef: revRef,
		repoID: repoID, wtID: wtID, taskID: taskID,
		contentTrust: trust, completeness: "complete", payloadText: payload,
	}
}

func resolveAtomByRef(rx *store.ReadTx, ref string) *resolvedObject {
	a, err := rx.GetAtomByRef(ref)
	if err != nil {
		return nil
	}
	text := a.PayloadJSON
	if text == "" || text == "{}" {
		text = a.Text
	}
	obj := newResolved("atom_revision", PartitionMemory, a.AtomID, a.RevisionID,
		a.RepositoryID, a.WorktreeID, a.TaskID, trustForAuthority(a.Authority), text)
	obj.authority = a.Authority
	if parsed, ok := decodeAtomPayload(*a); ok {
		obj.atomObj = &parsed
	}
	return obj
}

func resolveProcedureByRef(rx *store.ReadTx, ref string) *resolvedObject {
	p, err := rx.GetProcedureByRef(ref)
	if err != nil {
		return nil
	}
	text := p.PayloadJSON
	if text == "" || text == "{}" {
		text = p.Title + "\n" + p.Summary
	}
	obj := newResolved("procedure_revision", PartitionProcedure, p.ProcedureID, p.RevisionID,
		p.RepositoryID, p.WorktreeID, nil, model.ContentTrustUntrustedSourceContent, text)
	obj.authority = "none"
	return obj
}

func resolveDigestByRef(rx *store.ReadTx, ref string) *resolvedObject {
	d, err := rx.GetSemanticDigestByID(ref)
	if err != nil {
		return nil
	}
	obj := newResolved("semantic_digest", PartitionMemory, d.SemanticDigestID, d.SemanticDigestID,
		d.RepositoryID, d.WorktreeID, d.TaskID, model.ContentTrustObserved, d.PayloadJSON)
	if d.PayloadJSON != "" && d.PayloadJSON != "{}" {
		var parsed model.SemanticDigest
		if err := json.Unmarshal([]byte(d.PayloadJSON), &parsed); err == nil && parsed.SemanticDigestID != "" {
			obj.digestObj = &parsed
		}
	}
	return obj
}

func resolveEpisodeByRef(rx *store.ReadTx, ref string) *resolvedObject {
	ep, err := rx.GetWorkEpisodeByRef(ref)
	if err != nil {
		return nil
	}
	var taskPtr *string
	if ep.TaskID != "" {
		tid := ep.TaskID
		taskPtr = &tid
	}
	kind, objRef := "work_episode", ep.EpisodeID
	if ep.BoundaryStatus == "workstream" {
		kind = "workstream"
		objRef = firstNonEmpty(ep.WorkstreamID, ep.EpisodeID)
	}
	return newResolved(kind, PartitionEvidence, objRef, ep.RevisionID,
		ep.RepositoryID, ep.WorktreeID, taskPtr, model.ContentTrustObserved, ep.PayloadJSON)
}

func resolveSourceByRef(rx *store.ReadTx, identifier string) *resolvedObject {
	obsLookup := identifier
	if cand, err := model.ParseEvidenceCandidateRef(identifier); err == nil {
		obsLookup = cand.ObservationID.String()
	}
	sr, err := rx.GetSourceRecordByRef(obsLookup, obsLookup)
	if err != nil {
		return nil
	}
	kind, text := "source_observation", sr.ObservationJSON
	if strings.HasPrefix(identifier, "src:") {
		kind, text = "source_receipt", sr.ReceiptJSON
	} else if sr.SurfaceText != nil && *sr.SurfaceText != "" {
		kind, text = SearchEvidenceSurface, *sr.SurfaceText
	}
	obj := newResolved(kind, PartitionEvidence, sr.SourceObservationID, sr.SourceObservationID,
		sr.RepositoryID, sr.WorktreeID, sr.TaskID, model.ContentTrustObserved, text)
	obj.sourceRevRef = sr.SourceReceiptID
	obj.suppressionH = sr.SuppressionRefHash
	return obj
}

func resolveProposalByRef(rx *store.ReadTx, ref string) *resolvedObject {
	p, err := rx.GetProposalByRef(ref)
	if err != nil {
		return nil
	}
	return newResolved("revision_proposal_revision", PartitionMemory, p.ProposalID, p.ProposalRevisionID,
		p.RepositoryID, p.WorktreeID, p.TaskID, model.ContentTrustAgentClaim, p.PayloadJSON)
}

func resolveCoreMembershipByRef(rx *store.ReadTx, ref string) *resolvedObject {
	cm, err := rx.GetCoreMembershipByRef(ref)
	if err != nil {
		return nil
	}
	return newResolved("core_membership", PartitionMemory, cm.CoreMembershipID, cm.MembershipRevisionID,
		cm.RepositoryID, nil, nil, model.ContentTrustUserStatement, cm.PayloadJSON)
}

func getSearchDocByAnyRef(conn *sqlite3.Conn, ref string) (*store.SearchDoc, error) {
	docs, err := querySearchDocs(conn, `SELECT `+searchDocSelectCols+`
		FROM search_docs s
		WHERE s.doc_id = ? OR s.candidate_id = ? OR s.source_ref = ?
		ORDER BY s.currentness = 'current' DESC, s.updated_seq DESC, s.doc_id ASC
		LIMIT 1`, []any{ref, ref, ref})
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, store.ErrNotFound
	}
	return &docs[0], nil
}

func partitionForKind(kind string) ItemPartition {
	switch kind {
	case "procedure_revision":
		return PartitionProcedure
	case "atom_revision", "semantic_digest", "core_membership":
		return PartitionMemory
	default:
		return PartitionEvidence
	}
}

func trustForAuthority(auth string) model.ContentTrust {
	switch auth {
	case "user_explicit", "project_policy":
		return model.ContentTrustUserStatement
	default:
		return model.ContentTrustAgentClaim
	}
}
