package search

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// ============================================================================
// Default SQLite + Live-Trust Hook Authorizer (Deadline-Safe)
// ============================================================================

// TrustEvaluator evaluates live host trust for a repository locator
// (satisfied by *repo.ReadAuthority without importing internal/repo).
type TrustEvaluator interface {
	EvaluateTrust(ctx context.Context, locator string) model.TrustState
}

// DefaultReadAuthorizer evaluates durable repository gates (scope_purges,
// user_disabled, trust_revoked), optional live host trust via LiveTrustEval or
// Authority, object_deletions, and suppression_hashes.
//
// Critical invariants:
//   - Context deadline expiry returns ErrDeadlineExhausted instead of
//     misclassifying healthy rows as blocked ("source_read_restricted").
//   - Zero nested transactions: OnUntrusted records newly observed untrusted
//     repositories for deferred revocation outside the enclosing ReadTx.
type DefaultReadAuthorizer struct {
	Authority     TrustEvaluator
	LiveTrustEval func(ctx context.Context, locator string) model.TrustState
	OnUntrusted   func(model.RepositoryID)
}

var _ ReadAuthorizer = (*DefaultReadAuthorizer)(nil)

func (a *DefaultReadAuthorizer) liveTrustEvaluator() func(context.Context, string) model.TrustState {
	if a == nil {
		return nil
	}
	if a.LiveTrustEval != nil {
		return a.LiveTrustEval
	}
	if a.Authority != nil {
		return a.Authority.EvaluateTrust
	}
	return nil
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
		if st.Purged || st.Repository == nil || st.Repository.UserDisabled || st.Repository.TrustRevoked {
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

func isObjectDeleted(r store.Reader, objectKind, objectID string) bool {
	if r == nil || objectID == "" {
		return false
	}
	var targetKind string
	switch objectKind {
	case "atom_revision", "atom":
		targetKind = "atom"
	case "procedure_revision", "procedure":
		targetKind = "procedure"
	case "core_membership":
		targetKind = "core_membership"
	default:
		return false
	}
	deleted, err := store.IsObjectDeleted(r, targetKind, objectID)
	return err == nil && deleted
}

func isSuppressionHashPresent(conn *sqlite3.Conn, hash string) bool {
	if conn == nil || hash == "" {
		return false
	}
	stmt, _, err := conn.Prepare(`SELECT 1 FROM suppression_hashes WHERE ref_hash = ? LIMIT 1`)
	if err != nil {
		return false
	}
	defer stmt.Close()
	stmt.BindText(1, hash)
	return stmt.Step()
}

// ============================================================================
// history:<file> Code Evolution Chain
// ============================================================================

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

// IsSuccessfulEditSurface checks whether protected evidence text records a
// successful edit touching fileQueryLower (9 edit markers, 0 of 8 failure markers).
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

// CodeEvolutionStep represents one chronological step in `history:<file>`.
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

	// Primary source: unified `source_records` with materialized `surface_text`.
	conds := []string{
		`sr.surface_text IS NOT NULL`,
		`(sr.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sr.suppression_ref_hash))`,
		`(sr.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = sr.repository_id))`,
	}
	var args []any
	if repoID != nil {
		conds = append(conds, `sr.repository_id = ?`)
		args = append(args, repoID.String())
	}
	stmt, _, err := rx.Conn().Prepare(`
		SELECT sr.source_observation_id, sr.event_time_us, sr.source_sequence,
		       sr.worktree_id, sr.repository_id, sr.surface_text
		FROM source_records sr
		WHERE ` + strings.Join(conds, ` AND `) + `
		ORDER BY sr.event_time_us ASC, sr.source_sequence ASC, sr.source_observation_id ASC
	`)
	if err != nil {
		return nil, err
	}
	if err := sqliteutil.BindArgs(stmt, args...); err != nil {
		stmt.Close()
		return nil, err
	}
	for stmt.Step() {
		obsRef := stmt.ColumnText(0)
		evTime := stmt.ColumnInt64(1)
		srcSeq := stmt.ColumnInt64(2)
		wtID := derefStr(sqliteutil.ScanNullText(stmt, 3))
		rID := sqliteutil.ScanNullText(stmt, 4)
		text := stmt.ColumnText(5)
		if !IsSuccessfulEditSurface(text, queryLower) {
			continue
		}
		seenObs[obsRef] = struct{}{}
		raw = append(raw, rawStep{
			eventTimeUS: evTime,
			sourceSeq:   srcSeq,
			worktreeID:  wtID,
			obsRef:      obsRef,
			repoID:      rID,
			text:        text,
		})
	}
	if err := stmt.Err(); err != nil {
		stmt.Close()
		return nil, err
	}
	stmt.Close()

	// Fallback: also inspect search_docs evidence_surface rows not already present in source_records.
	sdConds := []string{
		`s.row_variant = 'evidence_surface'`,
		`(s.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = s.suppression_ref_hash))`,
		`(s.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = s.repository_id))`,
	}
	var sdArgs []any
	if repoID != nil {
		sdConds = append(sdConds, `s.repository_id = ?`)
		sdArgs = append(sdArgs, repoID.String())
	}
	sdStmt, _, err := rx.Conn().Prepare(`
		SELECT COALESCE(s.source_ref, s.doc_id), s.event_time_us, s.source_sequence,
		       s.worktree_id, s.repository_id, s.text
		FROM search_docs s
		WHERE ` + strings.Join(sdConds, ` AND `) + `
		ORDER BY s.event_time_us ASC, s.source_sequence ASC, s.doc_id ASC
	`)
	if err != nil {
		return nil, err
	}
	if err := sqliteutil.BindArgs(sdStmt, sdArgs...); err != nil {
		sdStmt.Close()
		return nil, err
	}
	for sdStmt.Step() {
		obsRef := sdStmt.ColumnText(0)
		if _, dup := seenObs[obsRef]; dup {
			continue
		}
		text := sdStmt.ColumnText(5)
		if !IsSuccessfulEditSurface(text, queryLower) {
			continue
		}
		seenObs[obsRef] = struct{}{}
		raw = append(raw, rawStep{
			eventTimeUS: sdStmt.ColumnInt64(1),
			sourceSeq:   sdStmt.ColumnInt64(2),
			worktreeID:  derefStr(sqliteutil.ScanNullText(sdStmt, 3)),
			obsRef:      obsRef,
			repoID:      sqliteutil.ScanNullText(sdStmt, 4),
			text:        text,
		})
	}
	if err := sdStmt.Err(); err != nil {
		sdStmt.Close()
		return nil, err
	}
	sdStmt.Close()

	// Authorize surviving rows before assembling steps.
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
			Snippet:    truncateUTF8Snippet(clean, CodeEvolutionSnippetBytes),
		}
	}
	return steps, nil
}

// ============================================================================
// Get Grounded Provenance Evidence Window (±1 turns, <= 4 × 800B, next_refs <= 8)
// ============================================================================

func extractAnchorObsFromAtom(atom model.Atom) ([]model.SourceObservationID, []string) {
	var obsIDs []model.SourceObservationID
	seen := make(map[model.SourceObservationID]struct{})
	var extra []string
	push := func(raw string) {
		if obs, err := model.ParseSourceObservationID(raw); err == nil {
			if _, dup := seen[obs]; !dup {
				seen[obs] = struct{}{}
				obsIDs = append(obsIDs, obs)
			}
		} else if strings.HasPrefix(raw, "sdig:") || strings.HasPrefix(raw, "obs:") {
			extra = append(extra, raw)
		}
	}
	for _, obs := range atom.SourceObservationRefs {
		push(obs.String())
	}
	for _, r := range atom.EvidenceRefs {
		push(r)
	}
	return obsIDs, extra
}

func extractAnchorObsFromDigest(digest model.SemanticDigest) ([]model.SourceObservationID, []string) {
	var obsIDs []model.SourceObservationID
	seen := make(map[model.SourceObservationID]struct{})
	var extra []string
	push := func(raw string) {
		if obs, err := model.ParseSourceObservationID(raw); err == nil {
			if _, dup := seen[obs]; !dup {
				seen[obs] = struct{}{}
				obsIDs = append(obsIDs, obs)
			}
		} else if strings.HasPrefix(raw, "sdig:") || strings.HasPrefix(raw, "obs:") {
			extra = append(extra, raw)
		}
	}
	app := digest.Application
	for _, list := range [][]model.SemanticStructuredDelta{
		app.DecisionDelta, app.FailedRoutes, app.OutcomeDelta,
		app.ResolvedItems, app.OpenLoops, app.ProgressDelta,
	} {
		for _, delta := range list {
			for _, r := range delta.DirectRefs {
				push(r)
			}
		}
	}
	limit := len(digest.SelectedDirectRefs)
	if limit > 8 {
		limit = 8
	}
	for i := 0; i < limit; i++ {
		push(digest.SelectedDirectRefs[i])
	}
	return obsIDs, extra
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

	// 1. Load anchor source_records to locate (source_instance_id, source_revision, source_sequence).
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
	streams := make(map[streamKey][2]int64) // minSeq, maxSeq
	surfacesByObs := make(map[string]surfaceRec)

	anchorIDs := make([]string, len(anchorObs))
	for i, id := range anchorObs {
		anchorIDs[i] = id.String()
	}

	// Query anchors from source_records.
	aStmt, _, err := rx.Conn().Prepare(`
		SELECT sr.source_observation_id, sr.source_instance_id, sr.source_revision,
		       sr.source_sequence, sr.observation_role, sr.repository_id,
		       sr.surface_text, sr.suppression_ref_hash
		FROM source_records sr
		WHERE sr.source_observation_id IN (` + sqliteutil.Placeholders(len(anchorIDs)) + `)
	`)
	if err != nil {
		return nil, nil, err
	}
	if err := sqliteutil.BindArgs(aStmt, stringsToAny(anchorIDs)...); err != nil {
		aStmt.Close()
		return nil, nil, err
	}
	for aStmt.Step() {
		obsID := aStmt.ColumnText(0)
		inst := aStmt.ColumnText(1)
		rev := aStmt.ColumnText(2)
		seq := aStmt.ColumnInt64(3)
		role := aStmt.ColumnText(4)
		rID := sqliteutil.ScanNullText(aStmt, 5)
		surfText := sqliteutil.ScanNullText(aStmt, 6)
		suppHash := sqliteutil.ScanNullText(aStmt, 7)

		lo := seq - GetEvidenceWindowRadius
		if lo < 0 {
			lo = 0
		}
		hi := seq + GetEvidenceWindowRadius
		for s := lo; s <= hi; s++ {
			targetSlots[seqSlot{inst: inst, rev: rev, seq: s}] = struct{}{}
		}
		sk := streamKey{inst: inst, rev: rev}
		if cur, exists := streams[sk]; !exists {
			streams[sk] = [2]int64{lo, hi}
		} else {
			if lo < cur[0] {
				cur[0] = lo
			}
			if hi > cur[1] {
				cur[1] = hi
			}
			streams[sk] = cur
		}

		if surfText != nil && rID != nil && *rID == repoID.String() {
			sup := suppHash != nil && isSuppressionHashPresent(rx.Conn(), *suppHash)
			surfacesByObs[obsID] = surfaceRec{
				obsID:        obsID,
				repoID:       rID,
				seq:          seq,
				role:         role,
				surfaceText:  *surfText,
				contentTrust: string(model.ContentTrustObserved),
				completeness: "complete",
				suppressed:   sup,
			}
		}
	}
	if err := aStmt.Err(); err != nil {
		aStmt.Close()
		return nil, nil, err
	}
	aStmt.Close()

	// 2. Query ±1 neighbor message turns from source_records in the same streams.
	type neighborCandidate struct {
		seq   int64
		obsID string
	}
	var neighbors []neighborCandidate
	for sk, bounds := range streams {
		nStmt, _, err := rx.Conn().Prepare(`
			SELECT sr.source_observation_id, sr.source_sequence, sr.observation_role,
			       sr.repository_id, sr.surface_text, sr.suppression_ref_hash
			FROM source_records sr
			WHERE sr.source_instance_id = ?
			  AND sr.source_revision = ?
			  AND sr.source_sequence >= ?
			  AND sr.source_sequence <= ?
			  AND sr.surface_text IS NOT NULL
			  AND sr.repository_id = ?
			ORDER BY sr.source_sequence ASC, sr.source_observation_id ASC
		`)
		if err != nil {
			return nil, nil, err
		}
		if err := sqliteutil.BindArgs(nStmt, sk.inst, sk.rev, bounds[0], bounds[1], repoID.String()); err != nil {
			nStmt.Close()
			return nil, nil, err
		}
		for nStmt.Step() {
			obsID := nStmt.ColumnText(0)
			seq := nStmt.ColumnInt64(1)
			role := nStmt.ColumnText(2)
			rID := sqliteutil.ScanNullText(nStmt, 3)
			surfText := nStmt.ColumnText(4)
			suppHash := sqliteutil.ScanNullText(nStmt, 5)
			if _, wanted := targetSlots[seqSlot{inst: sk.inst, rev: sk.rev, seq: seq}]; !wanted {
				continue
			}
			sup := suppHash != nil && isSuppressionHashPresent(rx.Conn(), *suppHash)
			if _, exists := surfacesByObs[obsID]; !exists {
				surfacesByObs[obsID] = surfaceRec{
					obsID:        obsID,
					repoID:       rID,
					seq:          seq,
					role:         role,
					surfaceText:  surfText,
					contentTrust: string(model.ContentTrustObserved),
					completeness: "complete",
					suppressed:   sup,
				}
			}
			if role == string(model.ObservationRoleMessage) {
				neighbors = append(neighbors, neighborCandidate{seq: seq, obsID: obsID})
			}
		}
		if err := nStmt.Err(); err != nil {
			nStmt.Close()
			return nil, nil, err
		}
		nStmt.Close()
	}

	// 3. Order: exact anchors first (in caller order), then ±1 message neighbors by (seq, obsID).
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

	// 4. Authorize, skip forgotten/suppressed, inline <= 4 × 800B, overflow rest to next_refs <= 8.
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
			snippet := truncateUTF8Snippet(clean, GetEvidenceSnippetBytes)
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

// ============================================================================
// Procedure Presentation Wire Formatting (Tracked & Untracked)
// ============================================================================

type ProcedurePresentationMeta struct {
	Decision      string
	Reason        string
	GuardrailOnly bool
	UsageTracked  bool
}

// FormatDraftProcedurePresentation builds the untracked procedure delivery JSON
// (`decision: "APPLY"`, `reason: "scope_matched_untracked"`, `guardrail_only: false`, `usage_tracked: false`).
func FormatDraftProcedurePresentation(draft model.ProcedureDraft, updatedAtUS int64, reason string) (string, error) {
	return FormatProcedurePresentation(
		&draft,
		updatedAtUS,
		ProcedurePresentationMeta{
			Decision:      "APPLY",
			Reason:        reason,
			GuardrailOnly: false,
			UsageTracked:  false,
		},
		draft.Actions.Avoid,
		draft.When.Excludes,
		draft.Pitfalls,
		&draft.Actions,
		&draft.Done,
	)
}

// FormatProcedurePresentation formats a tracked or untracked procedure payload.
func FormatProcedurePresentation(
	draft *model.ProcedureDraft,
	updatedAtUS int64,
	meta ProcedurePresentationMeta,
	avoid, excludes, pitfalls []string,
	actions *model.ProcedureActions,
	done *model.ProcedureDone,
) (string, error) {
	m := make(map[string]any)
	if draft != nil {
		m["title"] = draft.Title
		m["description"] = draft.Summary
		m["kind"] = string(draft.Kind)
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
	}
	m["decision"] = meta.Decision
	m["reason"] = meta.Reason
	m["guardrail_only"] = meta.GuardrailOnly
	m["usage_tracked"] = meta.UsageTracked
	if avoid == nil {
		avoid = []string{}
	}
	if excludes == nil {
		excludes = []string{}
	}
	if pitfalls == nil {
		pitfalls = []string{}
	}
	m["avoid"] = avoid
	m["excludes"] = excludes
	m["pitfalls"] = pitfalls
	if actions != nil {
		m["actions"] = actions
	}
	if done != nil {
		m["done"] = done
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("search: marshal procedure presentation: %w", err)
	}
	return string(b), nil
}

// ============================================================================
// Object Lookup for Get
// ============================================================================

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
	conn := rx.Conn()

	// 1. Atoms (by atom_id current OR exact revision_id).
	if a, err := rx.GetAtomByRef(identifier); err == nil {
		return atomRowToResolved(*a), nil
	}

	// 2. Procedures (by procedure_id current OR exact revision_id).
	if p, err := rx.GetProcedureByRef(identifier); err == nil {
		return procedureRowToResolved(*p), nil
	}

	// 3. Semantic digests (sdig:).
	if d, err := rx.GetSemanticDigestByID(identifier); err == nil {
		return digestRowToResolved(*d), nil
	}

	// 4. Work episodes (ep: current OR revision_id).
	if ep, err := rx.GetWorkEpisodeByRef(identifier); err == nil {
		tid := ep.TaskID
		var taskPtr *string
		if tid != "" {
			taskPtr = &tid
		}
		return &resolvedObject{
			kind:         "work_episode",
			partition:    PartitionEvidence,
			objectRef:    ep.EpisodeID,
			revisionRef:  ep.RevisionID,
			repoID:       ep.RepositoryID,
			wtID:         ep.WorktreeID,
			taskID:       taskPtr,
			contentTrust: model.ContentTrustObserved,
			completeness: "complete",
			payloadText:  ep.PayloadJSON,
		}, nil
	}

	// 5. Source records (obs:, src:, or EvidenceCandidateRef obs:...:ver:hash).
	obsLookup := identifier
	if cand, err := model.ParseEvidenceCandidateRef(identifier); err == nil {
		obsLookup = cand.ObservationID.String()
	}
	if sr, err := rx.GetSourceRecordByRef(obsLookup, obsLookup); err == nil {
		text := sr.ObservationJSON
		kind := "source_observation"
		if strings.HasPrefix(identifier, "src:") {
			kind = "source_receipt"
			text = sr.ReceiptJSON
		} else if sr.SurfaceText != nil && *sr.SurfaceText != "" {
			kind = SearchEvidenceSurface
			text = *sr.SurfaceText
		}
		return &resolvedObject{
			kind:         kind,
			partition:    PartitionEvidence,
			objectRef:    sr.SourceObservationID,
			revisionRef:  sr.SourceObservationID,
			sourceRevRef: sr.SourceReceiptID,
			repoID:       sr.RepositoryID,
			wtID:         sr.WorktreeID,
			taskID:       sr.TaskID,
			contentTrust: model.ContentTrustObserved,
			completeness: "complete",
			payloadText:  text,
			suppressionH: sr.SuppressionRefHash,
		}, nil
	}

	// 6. Tasks, workstreams, proposals, core memberships, procedure usages & negative evidence.
	if strings.HasPrefix(identifier, "task:") {
		if t, err := rx.GetCurrentTask(identifier); err == nil {
			tid := t.TaskID
			return &resolvedObject{
				kind:         "task",
				partition:    PartitionEvidence,
				objectRef:    t.TaskID,
				revisionRef:  t.RevisionID,
				taskID:       &tid,
				contentTrust: model.ContentTrustObserved,
				completeness: "complete",
				payloadText:  t.PayloadJSON,
			}, nil
		}
	}
	if obj, err := getExtraEntityByRef(conn, identifier); err == nil {
		return obj, nil
	}

	// 7. Fallback to search_docs by doc_id, candidate_id, or source_ref.
	if doc, err := getSearchDocByAnyRef(conn, identifier); err == nil {
		kind := derefStr(doc.ObjectKind)
		if kind == "" {
			kind = doc.RowVariant
		}
		part := partitionForKind(kind)
		objRef := derefStr(doc.SourceRef)
		if objRef == "" {
			objRef = doc.DocID
		}
		revRef := derefStr(doc.CandidateID)
		if revRef == "" {
			revRef = doc.DocID
		}
		trust := model.ContentTrust(derefStr(doc.ContentTrust))
		if trust == "" {
			trust = model.ContentTrustObserved
		}
		return &resolvedObject{
			kind:         kind,
			partition:    part,
			objectRef:    objRef,
			revisionRef:  revRef,
			sourceRevRef: objRef,
			repoID:       doc.RepositoryID,
			wtID:         doc.WorktreeID,
			taskID:       doc.TaskID,
			authority:    derefStr(doc.Authority),
			contentTrust: trust,
			completeness: derefStr(doc.CaptureCompleteness),
			payloadText:  doc.Text,
			suppressionH: doc.SuppressionRefHash,
		}, nil
	}

	return nil, store.ErrNotFound
}

func atomRowToResolved(a store.Atom) *resolvedObject {
	text := a.PayloadJSON
	if text == "" || text == "{}" {
		text = a.Text
	}
	var atomPtr *model.Atom
	if parsed, ok := decodeAtomPayload(a); ok {
		atomPtr = &parsed
	}
	return &resolvedObject{
		kind:         "atom_revision",
		partition:    PartitionMemory,
		objectRef:    a.AtomID,
		revisionRef:  a.RevisionID,
		repoID:       a.RepositoryID,
		wtID:         a.WorktreeID,
		taskID:       a.TaskID,
		authority:    a.Authority,
		contentTrust: trustForAuthority(a.Authority),
		completeness: "complete",
		payloadText:  text,
		atomObj:      atomPtr,
	}
}

func procedureRowToResolved(p store.Procedure) *resolvedObject {
	text := p.PayloadJSON
	if text == "" || text == "{}" {
		text = p.Title + "\n" + p.Summary
	}
	return &resolvedObject{
		kind:         "procedure_revision",
		partition:    PartitionProcedure,
		objectRef:    p.ProcedureID,
		revisionRef:  p.RevisionID,
		repoID:       p.RepositoryID,
		wtID:         p.WorktreeID,
		authority:    "none",
		contentTrust: model.ContentTrustUntrustedSourceContent,
		completeness: "complete",
		payloadText:  text,
	}
}

func digestRowToResolved(d store.SemanticDigest) *resolvedObject {
	var digPtr *model.SemanticDigest
	if d.PayloadJSON != "" && d.PayloadJSON != "{}" {
		var parsed model.SemanticDigest
		if err := json.Unmarshal([]byte(d.PayloadJSON), &parsed); err == nil && parsed.SemanticDigestID != "" {
			digPtr = &parsed
		}
	}
	return &resolvedObject{
		kind:         "semantic_digest",
		partition:    PartitionMemory,
		objectRef:    d.SemanticDigestID,
		revisionRef:  d.SemanticDigestID,
		repoID:       d.RepositoryID,
		wtID:         d.WorktreeID,
		taskID:       d.TaskID,
		contentTrust: model.ContentTrustObserved,
		completeness: "complete",
		payloadText:  d.PayloadJSON,
		digestObj:    digPtr,
	}
}

func getExtraEntityByRef(conn *sqlite3.Conn, ref string) (*resolvedObject, error) {
	// Workstream
	if strings.HasPrefix(ref, "ws:") {
		stmt, _, err := conn.Prepare(
			`SELECT workstream_id, revision_id, repository_id, worktree_id, task_id, payload_json ` +
				`FROM workstreams WHERE workstream_id = ? AND is_current = 1 LIMIT 1`,
		)
		if err == nil {
			stmt.BindText(1, ref)
			if stmt.Step() {
				res := &resolvedObject{
					kind:         "workstream",
					partition:    PartitionEvidence,
					objectRef:    stmt.ColumnText(0),
					revisionRef:  stmt.ColumnText(1),
					repoID:       sqliteutil.ScanNullText(stmt, 2),
					wtID:         sqliteutil.ScanNullText(stmt, 3),
					taskID:       sqliteutil.ScanNullText(stmt, 4),
					contentTrust: model.ContentTrustObserved,
					completeness: "complete",
					payloadText:  stmt.ColumnText(5),
				}
				stmt.Close()
				return res, nil
			}
			stmt.Close()
		}
	}
	// Proposal
	if strings.HasPrefix(ref, "proposal:") {
		stmt, _, err := conn.Prepare(
			`SELECT proposal_id, proposal_revision_id, repository_id, worktree_id, task_id, payload_json ` +
				`FROM proposals WHERE proposal_id = ? AND is_current = 1 LIMIT 1`,
		)
		if err == nil {
			stmt.BindText(1, ref)
			if stmt.Step() {
				res := &resolvedObject{
					kind:         "revision_proposal_revision",
					partition:    PartitionMemory,
					objectRef:    stmt.ColumnText(0),
					revisionRef:  stmt.ColumnText(1),
					repoID:       sqliteutil.ScanNullText(stmt, 2),
					wtID:         sqliteutil.ScanNullText(stmt, 3),
					taskID:       sqliteutil.ScanNullText(stmt, 4),
					contentTrust: model.ContentTrustAgentClaim,
					completeness: "complete",
					payloadText:  stmt.ColumnText(5),
				}
				stmt.Close()
				return res, nil
			}
			stmt.Close()
		}
	}
	// Core membership
	if strings.HasPrefix(ref, "coremem:") {
		stmt, _, err := conn.Prepare(
			`SELECT core_membership_id, membership_revision_id, repository_id, payload_json ` +
				`FROM core_memberships WHERE core_membership_id = ? AND is_current = 1 LIMIT 1`,
		)
		if err == nil {
			stmt.BindText(1, ref)
			if stmt.Step() {
				res := &resolvedObject{
					kind:         "core_membership",
					partition:    PartitionMemory,
					objectRef:    stmt.ColumnText(0),
					revisionRef:  stmt.ColumnText(1),
					repoID:       sqliteutil.ScanNullText(stmt, 2),
					contentTrust: model.ContentTrustUserStatement,
					completeness: "complete",
					payloadText:  stmt.ColumnText(3),
				}
				stmt.Close()
				return res, nil
			}
			stmt.Close()
		}
	}
	// Procedure usage
	if strings.HasPrefix(ref, "puse:") {
		stmt, _, err := conn.Prepare(
			`SELECT procedure_usage_id, usage_revision_id, repository_id, worktree_id, task_id, payload_json ` +
				`FROM procedure_usages WHERE procedure_usage_id = ? AND is_current = 1 LIMIT 1`,
		)
		if err == nil {
			stmt.BindText(1, ref)
			if stmt.Step() {
				res := &resolvedObject{
					kind:         "procedure_usage_revision",
					partition:    PartitionProcedure,
					objectRef:    stmt.ColumnText(0),
					revisionRef:  stmt.ColumnText(1),
					repoID:       sqliteutil.ScanNullText(stmt, 2),
					wtID:         sqliteutil.ScanNullText(stmt, 3),
					taskID:       sqliteutil.ScanNullText(stmt, 4),
					contentTrust: model.ContentTrustObserved,
					completeness: "complete",
					payloadText:  stmt.ColumnText(5),
				}
				stmt.Close()
				return res, nil
			}
			stmt.Close()
		}
	}
	// Procedure negative evidence
	if strings.HasPrefix(ref, "pneg:") {
		stmt, _, err := conn.Prepare(
			`SELECT negative_evidence_id, repository_id, worktree_id, task_id, payload_json ` +
				`FROM procedure_negative_evidence WHERE negative_evidence_id = ? LIMIT 1`,
		)
		if err == nil {
			stmt.BindText(1, ref)
			if stmt.Step() {
				id := stmt.ColumnText(0)
				res := &resolvedObject{
					kind:         "procedure_negative_evidence",
					partition:    PartitionProcedure,
					objectRef:    id,
					revisionRef:  id,
					repoID:       sqliteutil.ScanNullText(stmt, 1),
					wtID:         sqliteutil.ScanNullText(stmt, 2),
					taskID:       sqliteutil.ScanNullText(stmt, 3),
					contentTrust: model.ContentTrustObserved,
					completeness: "complete",
					payloadText:  stmt.ColumnText(4),
				}
				stmt.Close()
				return res, nil
			}
			stmt.Close()
		}
	}
	return nil, store.ErrNotFound
}

func getSearchDocByAnyRef(conn *sqlite3.Conn, ref string) (*store.SearchDoc, error) {
	stmt, _, err := conn.Prepare(`SELECT ` + searchDocSelectCols + `
		FROM search_docs s
		WHERE s.doc_id = ? OR s.candidate_id = ? OR s.source_ref = ?
		ORDER BY s.currentness = 'current' DESC, s.updated_seq DESC, s.doc_id ASC
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, ref)
	stmt.BindText(2, ref)
	stmt.BindText(3, ref)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, store.ErrNotFound
	}
	doc := store.ScanSearchDoc(stmt, 0)
	return &doc, nil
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
	case "objective_evidence":
		return model.ContentTrustObserved
	case "imported_claim":
		return model.ContentTrustImportedClaim
	default:
		return model.ContentTrustAgentClaim
	}
}
