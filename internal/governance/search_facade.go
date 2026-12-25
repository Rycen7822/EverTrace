package governance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

const (
	sfMaxQueryBytes    = 8192
	sfMaxFilterItemLen = 512
	sfMaxLimit         = 32
	sfTokenBudget      = 8192
	sfDefaultDeadline  = 15 * time.Second
	sfCursorDomain     = "evertrace_web_search_cursor_v1"
	sfCursorRawBytes   = 8 + 4 + 16 // frontier(8) + offset(4) + bindingPrefix(16) = 28 bytes = 56 hex chars
)

// ScopeSelectionKind discriminates WebUI explicit human browsing scopes.
type ScopeSelectionKind string

const (
	ScopeSelectionAll        ScopeSelectionKind = "all"
	ScopeSelectionGlobal     ScopeSelectionKind = "global"
	ScopeSelectionUnassigned ScopeSelectionKind = "unassigned"
	ScopeSelectionTask       ScopeSelectionKind = "task"
	ScopeSelectionRepository ScopeSelectionKind = "repository"
	ScopeSelectionWorktree   ScopeSelectionKind = "worktree"
)

// MemoryScopeSelection identifies the explicit scope selected in WebUI search.
type MemoryScopeSelection struct {
	Kind         ScopeSelectionKind  `json:"kind"`
	TaskID       *model.TaskID       `json:"task_id,omitempty"`
	RepositoryID *model.RepositoryID `json:"repository_id,omitempty"`
	WorktreeID   *model.WorktreeID   `json:"worktree_id,omitempty"`
}

func (s MemoryScopeSelection) Validate() error {
	switch s.Kind {
	case "", ScopeSelectionAll, ScopeSelectionGlobal:
		return nil
	case ScopeSelectionUnassigned:
		return model.NewError(model.ErrorInvalidInput, "unassigned scope is not valid for search")
	case ScopeSelectionTask:
		if s.TaskID == nil || s.TaskID.Validate() != nil {
			return model.NewError(model.ErrorInvalidInput, "invalid task_id selection")
		}
		return nil
	case ScopeSelectionRepository:
		if s.RepositoryID == nil || s.RepositoryID.Validate() != nil {
			return model.NewError(model.ErrorInvalidInput, "invalid repository_id selection")
		}
		return nil
	case ScopeSelectionWorktree:
		if s.WorktreeID == nil || s.WorktreeID.Validate() != nil {
			return model.NewError(model.ErrorInvalidInput, "invalid worktree_id selection")
		}
		return nil
	default:
		return model.NewError(model.ErrorInvalidInput, "unknown scope selection kind")
	}
}

// ApplicabilityContextInput supplies current and optional previous constraint states
// for Kleene 3-valued record-state applicability filtering.
type ApplicabilityContextInput struct {
	Current  model.ConstraintState  `json:"current"`
	Previous *model.ConstraintState `json:"previous,omitempty"`
}

// SearchRecordStates filters search candidates by publication, support, authority,
// or Kleene 3-valued applicability expression match.
type SearchRecordStates struct {
	Publication          *string                    `json:"publication,omitempty"`
	Support              *string                    `json:"support,omitempty"`
	Authority            *model.AtomAuthority       `json:"authority,omitempty"`
	ApplicabilityContext *ApplicabilityContextInput `json:"applicability_context,omitempty"`
}

// HumanSearchFacets carries explicit typed WebUI search facets.
type HumanSearchFacets struct {
	Polarity            string              `json:"polarity,omitempty"` // "positive" | "negative"
	TemporalMode        string              `json:"temporal_mode,omitempty"`
	LifecycleBoundary   string              `json:"lifecycle_boundary,omitempty"` // "active" | "terminal" | "any"
	SourceBoundary      *string             `json:"source_boundary,omitempty"`
	ObjectKind          *string             `json:"object_kind,omitempty"`
	CaptureCompleteness *string             `json:"capture_completeness,omitempty"`
	AnswerShape         *string             `json:"answer_shape,omitempty"`
	ExactIdentifiers    []string            `json:"exact_identifiers,omitempty"`
	ConditionLiterals   []string            `json:"condition_literals,omitempty"`
	ExplicitExclusions  []string            `json:"explicit_exclusions,omitempty"`
	RecordStates        *SearchRecordStates `json:"record_states,omitempty"`
}

// HumanSearchPaging controls bounded windowing and hex cursor pagination.
type HumanSearchPaging struct {
	Limit uint16  `json:"limit"`
	After *string `json:"after,omitempty"`
}

// HumanSearchRequest is the WebUI human-oriented search request.
type HumanSearchRequest struct {
	Text      string               `json:"text"`
	Selection MemoryScopeSelection `json:"selection"`
	Facets    HumanSearchFacets    `json:"facets"`
	Limit     uint16               `json:"limit"`
	Paging    *HumanSearchPaging   `json:"paging,omitempty"`
}

// SearchCandidateVariant distinguishes object rows vs evidence_surface rows.
type SearchCandidateVariant string

const (
	SearchVariantObject          SearchCandidateVariant = "object"
	SearchVariantEvidenceSurface SearchCandidateVariant = "evidence_surface"
)

// HumanSearchCandidate is one retrieved candidate before/after authorization & rerank.
type HumanSearchCandidate struct {
	CandidateID          string                 `json:"candidate_id"`
	SourceRef            string                 `json:"source_ref"`
	RowVariant           SearchCandidateVariant `json:"row_variant"`
	Currentness          *string                `json:"currentness,omitempty"`
	ObjectKind           *string                `json:"object_kind,omitempty"`
	Text                 string                 `json:"text"`
	SourceRole           *string                `json:"source_role,omitempty"`
	ContentTrust         *string                `json:"content_trust,omitempty"`
	CaptureCompleteness  *string                `json:"capture_completeness,omitempty"`
	RetrievalOrigins     []string               `json:"retrieval_origins"`
	InstructionAuthority string                 `json:"instruction_authority"`
	Score                float64                `json:"-"`
	RepositoryID         *string                `json:"-"`
	WorktreeID           *string                `json:"-"`
	TaskID               *string                `json:"-"`
	SuppressionRefHash   *string                `json:"-"`
}

// HumanSearchHit is one admitted hit's lightweight identity window entry.
type HumanSearchHit struct {
	CandidateID string                 `json:"candidate_id"`
	SourceRef   string                 `json:"source_ref"`
	RowVariant  SearchCandidateVariant `json:"row_variant"`
	ObjectKind  *string                `json:"object_kind,omitempty"`
	Currentness *string                `json:"currentness,omitempty"`
}

// RetrievalCompleteness reports search result completeness posture.
type RetrievalCompleteness string

const (
	RetrievalComplete   RetrievalCompleteness = "complete"
	RetrievalPartial    RetrievalCompleteness = "partial"
	RetrievalConflicted RetrievalCompleteness = "conflicted"
	RetrievalUnknown    RetrievalCompleteness = "unknown"
)

// HumanSearchResult holds the authorized (and post-gate reranked) candidate stream.
type HumanSearchResult struct {
	Layer                 string                 `json:"layer"`
	ProjectionFrontier    uint64                 `json:"projection_frontier"`
	AuthoritativeFrontier uint64                 `json:"authoritative_frontier"`
	Candidates            []HumanSearchCandidate `json:"candidates"`
	Completeness          RetrievalCompleteness  `json:"completeness"`
	DegradedReasons       []string               `json:"degraded_reasons"`
	OmittedRefs           []string               `json:"omitted_refs"`
}

// HumanSearchHitPage carries cursor pagination metadata bound to data_identity & frontier.
type HumanSearchHitPage struct {
	Selection         MemoryScopeSelection `json:"selection"`
	DataIdentity      ipc.ReadDataIdentity `json:"data_identity"`
	ProjectionVersion uint64               `json:"projection_version"`
	NextCursor        *string              `json:"next_cursor"`
}

// HumanSearchPage is the complete response returned by OpsService.Search.
type HumanSearchPage struct {
	Result       HumanSearchResult  `json:"result"`
	HitWindow    []HumanSearchHit   `json:"hit_window"`
	HitPage      *HumanSearchHitPage `json:"hit_page"`
}

// CursorConflictFrontier returns (frontier, true) when the page indicates a cursor conflict.
func (p *HumanSearchPage) CursorConflictFrontier() (uint64, bool) {
	if p == nil || p.Result.Completeness != RetrievalUnknown {
		return 0, false
	}
	if slices.Contains(p.Result.DegradedReasons, "search_cursor_conflict") {
		return p.Result.AuthoritativeFrontier, true
	}
	return 0, false
}

// SearchBackendRequest is passed to a pluggable SearchBackend (wired to
// internal/search in Wave 3/4, or handled by the built-in SQLite FTS5 backend).
type SearchBackendRequest struct {
	ProtectedQuery        string
	Selection             MemoryScopeSelection
	Facets                HumanSearchFacets
	Frontier              uint64
	Limit                 int
	SuppressedRefHashes   []string
	AllowedStateRevisions map[string]struct{} // nil when no record_states filter active
	GlobalOnly            bool
}

// SearchBackendResult is returned by SearchBackend prior to OpsService's
// fail-closed authorization gate and post-authorization reranking.
type SearchBackendResult struct {
	Layer              string
	ProjectionFrontier uint64
	Candidates         []HumanSearchCandidate
	Completeness       RetrievalCompleteness
	DegradedReasons    []string
	OmittedRefs        []string
}

// SearchBackend is the pluggable retrieval backend interface so w2-gov-ops
// compiles cleanly in Wave 2 and wires directly to internal/search in Wave 3/4.
type SearchBackend interface {
	Search(ctx context.Context, req SearchBackendRequest) (*SearchBackendResult, error)
}

// RerankFunc reorders ONLY post-authorization, secret-redacted candidates.
// OpsService.Search enforces that unauthorized/deleted/purged/suppressed
// candidates are stripped BEFORE RerankFunc is invoked, and validates afterward
// that RerankFunc cannot re-introduce unauthorized candidates.
type RerankFunc func(ctx context.Context, protectedQuery string, authorized []HumanSearchCandidate) ([]HumanSearchCandidate, error)

// Search executes the WebUI human-oriented search pipeline:
//  1. Validate query, scope selection, and literal invariants.
//  2. Redact secrets from query text via security.Protect (never leak raw secrets).
//  3. Validate frontier-bound 56-hex cursor (conflict returns empty unknown page).
//  4. Enforce pre-retrieval repository scope gate.
//  5. Resolve record-state revision constraints (publication/support/authority/applicability).
//  6. Retrieve candidates via pluggable SearchBackend (or built-in SQLite FTS5 backend).
//  7. Apply fail-closed candidate authorization gate (tombstones, purges, suppressions,
//     record-state membership, and repository read/trust authority).
//  8. Invoke optional RerankFunc STRICTLY POST-AUTHORIZATION over redacted projection text,
//     rejecting any unknown/injected candidate IDs.
//  9. Slice paginated hit window and mint next cursor.
func (s *OpsService) Search(ctx context.Context, req HumanSearchRequest) (*HumanSearchPage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, sfDefaultDeadline)
		defer cancel()
	}

	if err := sfValidateRequest(&req); err != nil {
		return nil, err
	}
	if req.Selection.Kind == "" {
		req.Selection.Kind = ScopeSelectionAll
	}

	// Step 2: Redact secrets from query text before any backend or reranker sees it.
	deviceKey := opsLoadDeviceKey(s.store.DataDir())
	protRes := security.Protect([]byte(req.Text), deviceKey)
	protectedQuery := string(protRes.Protected)
	queryRedacted := len(protRes.Spans) > 0

	// Step 3: Load frontier, data identity, and current suppression hashes.
	var (
		frontier        uint64
		dataIdentity    ipc.ReadDataIdentity
		suppressedList  []string
		suppressedSet   map[string]struct{}
		deletedTargets  map[string]struct{}
		purgedRepos     map[string]struct{}
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = opsUint64(meta.SeqCounter)
		dataIdentity, err = s.readDataIdentity(meta)
		if err != nil {
			return err
		}
		supps, err := rx.ListSuppressionHashes()
		if err != nil {
			return err
		}
		suppressedList = make([]string, 0, len(supps))
		suppressedSet = make(map[string]struct{}, len(supps))
		for _, sh := range supps {
			suppressedList = append(suppressedList, sh.RefHash)
			suppressedSet[sh.RefHash] = struct{}{}
		}
		dels, err := rx.ListObjectDeletions()
		if err != nil {
			return err
		}
		deletedTargets = make(map[string]struct{}, len(dels))
		for _, d := range dels {
			deletedTargets[d.TargetKind+":"+d.TargetID] = struct{}{}
		}
		purges, err := rx.ListScopePurges()
		if err != nil {
			return err
		}
		purgedRepos = make(map[string]struct{}, len(purges))
		for _, p := range purges {
			purgedRepos[p.RepositoryID] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, opsMapStoreErr(err)
	}

	// Unresolved negative polarity fails closed.
	if req.Facets.Polarity == "negative" && len(req.Facets.ExplicitExclusions) == 0 {
		return sfEmptyPage(frontier, RetrievalUnknown, []string{"query_polarity_unverified"}), nil
	}

	// Verify cursor binding hash & frontier pin.
	bindingHash, err := sfCursorBindingHash(req)
	if err != nil {
		return nil, err
	}
	pageOffset := 0
	if req.Paging != nil && req.Paging.After != nil {
		curFrontier, offset, prefix, ok := sfDecodeCursor(*req.Paging.After)
		if !ok || !bytes.Equal(prefix[:], bindingHash[:16]) {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid search cursor")
		}
		if curFrontier != frontier {
			return sfEmptyPage(frontier, RetrievalUnknown, []string{"search_cursor_conflict"}), nil
		}
		pageOffset = int(offset)
	}

	// Step 4: Pre-retrieval repository scope gate (never touches backend/reranker if restricted).
	if req.Selection.Kind == ScopeSelectionRepository && req.Selection.RepositoryID != nil {
		blocked, err := s.assessBlockedRepositories(ctx, []model.RepositoryID{*req.Selection.RepositoryID})
		if err != nil {
			return nil, err
		}
		if len(blocked) > 0 {
			return sfEmptyPage(frontier, RetrievalUnknown, []string{"source_read_restricted"}), nil
		}
	}

	// Step 5: Resolve record-state allowed revisions if record_states filters are active.
	var allowedStateRevs map[string]struct{}
	if req.Facets.RecordStates != nil {
		var err error
		allowedStateRevs, err = s.sfResolveStateRevisions(ctx, req.Facets.RecordStates)
		if err != nil {
			return nil, err
		}
	}

	// Step 6: Execute retrieval via pluggable backend (or default SQLite FTS5 backend).
	s.mu.RLock()
	backend := s.searchBackend
	rerankFn := s.rerankFunc
	s.mu.RUnlock()
	if backend == nil {
		backend = &sfDefaultFTSBackend{store: s.store}
	}

	maxHits := int(req.Limit)
	if maxHits <= 0 {
		maxHits = sfMaxLimit
	}
	if maxHits > sfMaxLimit {
		maxHits = sfMaxLimit
	}

	bRes, err := backend.Search(ctx, SearchBackendRequest{
		ProtectedQuery:        protectedQuery,
		Selection:             req.Selection,
		Facets:                req.Facets,
		Frontier:              frontier,
		Limit:                 maxHits,
		SuppressedRefHashes:   suppressedList,
		AllowedStateRevisions: allowedStateRevs,
		GlobalOnly:            req.Selection.Kind == ScopeSelectionGlobal,
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	if bRes == nil {
		bRes = &SearchBackendResult{
			Layer:              "A",
			ProjectionFrontier: frontier,
			Completeness:       RetrievalComplete,
		}
	}

	degradedSet := make(map[string]struct{}, len(bRes.DegradedReasons)+2)
	for _, r := range bRes.DegradedReasons {
		if r != "" {
			degradedSet[r] = struct{}{}
		}
	}
	if queryRedacted {
		degradedSet["query_redacted"] = struct{}{}
	}
	completeness := bRes.Completeness
	if completeness == "" {
		completeness = RetrievalComplete
	}

	// Step 7: FAIL-CLOSED AUTHORIZATION GATE (strictly BEFORE rerank!).
	authorized := make([]HumanSearchCandidate, 0, len(bRes.Candidates))
	if len(bRes.Candidates) > 0 {
		var anyRestricted bool
		authorized, anyRestricted, err = s.sfFilterAuthorizedCandidates(
			ctx, bRes.Candidates, allowedStateRevs, deletedTargets, purgedRepos, suppressedSet,
		)
		if err != nil {
			return nil, err
		}
		if anyRestricted {
			degradedSet["source_read_restricted"] = struct{}{}
			if completeness == RetrievalComplete {
				completeness = RetrievalPartial
			}
		}
	}

	// Step 8: STRICTLY POST-AUTHORIZATION RERANKING over redacted projection text.
	if len(authorized) > 0 && rerankFn != nil {
		authorized = sfRunPostAuthRerank(ctx, rerankFn, protectedQuery, authorized, deviceKey)
	}

	// Step 9: Windowing & next-cursor generation.
	allHits := make([]HumanSearchHit, len(authorized))
	for i, cand := range authorized {
		allHits[i] = HumanSearchHit{
			CandidateID: cand.CandidateID,
			SourceRef:   cand.SourceRef,
			RowVariant:  cand.RowVariant,
			ObjectKind:  cand.ObjectKind,
			Currentness: cand.Currentness,
		}
	}

	pageSize := maxHits
	if req.Paging != nil && req.Paging.Limit > 0 {
		pageSize = min(int(req.Paging.Limit), sfMaxLimit)
	}
	start := min(pageOffset, len(allHits))
	end := min(start+pageSize, len(allHits))
	hitWindow := append([]HumanSearchHit(nil), allHits[start:end]...)

	var nextCursor *string
	if end < len(allHits) {
		tok := sfEncodeCursor(frontier, uint32(end), bindingHash)
		nextCursor = &tok
	}

	degradedReasons := make([]string, 0, len(degradedSet))
	for r := range degradedSet {
		degradedReasons = append(degradedReasons, r)
	}
	sort.Strings(degradedReasons)

	omittedRefs := append([]string(nil), bRes.OmittedRefs...)
	if omittedRefs == nil {
		omittedRefs = []string{}
	}
	layer := bRes.Layer
	if layer == "" {
		layer = "A"
	}
	projFrontier := bRes.ProjectionFrontier
	if projFrontier == 0 {
		projFrontier = frontier
	}
	projVersion := projFrontier
	if projVersion == 0 {
		projVersion = 1
	}

	return &HumanSearchPage{
		Result: HumanSearchResult{
			Layer:                 layer,
			ProjectionFrontier:    projFrontier,
			AuthoritativeFrontier: frontier,
			Candidates:            authorized,
			Completeness:          completeness,
			DegradedReasons:       degradedReasons,
			OmittedRefs:           omittedRefs,
		},
		HitWindow: hitWindow,
		HitPage: &HumanSearchHitPage{
			Selection:         req.Selection,
			DataIdentity:      dataIdentity,
			ProjectionVersion: projVersion,
			NextCursor:        nextCursor,
		},
	}, nil
}

// sfRunPostAuthRerank redacts projection text defensively, invokes rerankFn ONLY
// on post-authorization candidates, and guarantees rerankFn cannot inject
// unauthorized candidates or corrupt candidate metadata.
func sfRunPostAuthRerank(
	ctx context.Context,
	rerankFn RerankFunc,
	protectedQuery string,
	authorized []HumanSearchCandidate,
	deviceKey *security.DeviceKey,
) []HumanSearchCandidate {
	byID := make(map[string]HumanSearchCandidate, len(authorized))
	redactedInput := make([]HumanSearchCandidate, len(authorized))
	for i, c := range authorized {
		cp := c
		cp.Text = string(security.Protect([]byte(c.Text), deviceKey).Protected)
		byID[cp.CandidateID] = cp
		redactedInput[i] = cp
	}

	reranked, err := rerankFn(ctx, protectedQuery, redactedInput)
	if err != nil || len(reranked) == 0 {
		return redactedInput
	}

	// Strictly intersect with the authorized set so rerankFn can NEVER inject
	// or resurrect unauthorized candidates.
	out := make([]HumanSearchCandidate, 0, len(redactedInput))
	seen := make(map[string]struct{}, len(redactedInput))
	for _, rc := range reranked {
		orig, ok := byID[rc.CandidateID]
		if !ok {
			continue
		}
		if _, dup := seen[rc.CandidateID]; dup {
			continue
		}
		seen[rc.CandidateID] = struct{}{}
		out = append(out, orig)
	}
	// Preserve any authorized candidate omitted by the reranker in original order.
	for _, orig := range redactedInput {
		if _, ok := seen[orig.CandidateID]; !ok {
			out = append(out, orig)
		}
	}
	return out
}

func (s *OpsService) sfFilterAuthorizedCandidates(
	ctx context.Context,
	candidates []HumanSearchCandidate,
	allowedStateRevs map[string]struct{},
	deletedTargets map[string]struct{},
	purgedRepos map[string]struct{},
	suppressedSet map[string]struct{},
) ([]HumanSearchCandidate, bool, error) {
	metas := make([]sfCandidateAuthInfo, len(candidates))
	repoSet := make(map[model.RepositoryID]struct{})

	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		conn := rx.Conn()
		for i, cand := range candidates {
			// Enforce record-state revision allow-list if active.
			if allowedStateRevs != nil {
				if _, ok := allowedStateRevs[cand.CandidateID]; !ok {
					// Not a restriction violation; simply doesn't match record_states filter.
					continue
				}
			}

			// Check candidate's own suppression hash.
			if cand.SuppressionRefHash != nil {
				if _, supp := suppressedSet[*cand.SuppressionRefHash]; supp {
					metas[i].suppressed = true
					continue
				}
			}

			meta, err := sfInspectCandidateInStore(conn, cand, deletedTargets, suppressedSet)
			if err != nil {
				return err
			}
			metas[i] = meta
			for _, rid := range meta.repoIDs {
				repoSet[rid] = struct{}{}
			}
		}
		return nil
	}); err != nil {
		return nil, false, opsMapStoreErr(err)
	}

	// Assess all controlling repositories once in a single batch.
	allRepos := make([]model.RepositoryID, 0, len(repoSet))
	for rid := range repoSet {
		allRepos = append(allRepos, rid)
	}
	blockedRepos, err := s.assessBlockedRepositories(ctx, allRepos)
	if err != nil {
		return nil, false, err
	}

	authorized := make([]HumanSearchCandidate, 0, len(candidates))
	anyRestricted := false
	for i, cand := range candidates {
		// Record-state filter exclusions are non-restricted skips.
		if allowedStateRevs != nil {
			if _, ok := allowedStateRevs[cand.CandidateID]; !ok {
				continue
			}
		}
		meta := metas[i]
		if meta.deleted || meta.suppressed {
			anyRestricted = true
			continue
		}
		// Fail closed: candidate not materialized in store -> restricted.
		if !meta.found {
			anyRestricted = true
			continue
		}
		isBlocked := false
		for _, rid := range meta.repoIDs {
			if _, purged := purgedRepos[rid.String()]; purged {
				isBlocked = true
				break
			}
			if _, blocked := blockedRepos[rid]; blocked {
				isBlocked = true
				break
			}
		}
		if isBlocked {
			anyRestricted = true
			continue
		}
		authorized = append(authorized, cand)
	}
	return authorized, anyRestricted, nil
}

type sfCandidateAuthInfo struct {
	found      bool
	deleted    bool
	suppressed bool
	repoIDs    []model.RepositoryID
}

// sfInspectCandidateInStore verifies the candidate exists in the authoritative
// store tables (fail-closed) and extracts its controlling repository IDs while
// checking object_deletions and suppression_hashes.
func sfInspectCandidateInStore(
	conn *sqlite3.Conn,
	cand HumanSearchCandidate,
	deletedTargets map[string]struct{},
	suppressedSet map[string]struct{},
) (sfCandidateAuthInfo, error) {
	var out sfCandidateAuthInfo

	repoStrSet := make(map[string]struct{})
	addRepo := func(r *string) {
		if r != nil && *r != "" {
			repoStrSet[*r] = struct{}{}
		}
	}
	addRepo(cand.RepositoryID)

	if cand.RowVariant == SearchVariantEvidenceSurface {
		// Evidence surfaces are backed by source_records (physical source scope isolation).
		obj, ok, err := expQuerySourceRecord(conn, cand.SourceRef)
		if err != nil {
			return out, err
		}
		if !ok {
			return out, nil // fail-closed: not found
		}
		if obj.SourceRec != nil && obj.SourceRec.SuppressionRefHash != nil {
			if _, supp := suppressedSet[*obj.SourceRec.SuppressionRefHash]; supp {
				out.suppressed = true
				return out, nil
			}
		}
		out.found = true
		addRepo(obj.RepositoryID)
		if obj.RepositoryID == nil && obj.WorktreeID != nil {
			wtRepos, err := opsQueryStrings(conn, `SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id = ?`, *obj.WorktreeID)
			if err != nil {
				return out, err
			}
			for _, wr := range wtRepos {
				repoStrSet[wr] = struct{}{}
			}
		}
	} else {
		// Object variant: resolve by candidate_id first, fallback source_ref.
		targetRef := cand.CandidateID
		if targetRef == "" {
			targetRef = cand.SourceRef
		}
		obj, err := expLookupAnyObject(conn, targetRef)
		if err != nil {
			if cand.SourceRef != "" && cand.SourceRef != targetRef {
				obj, err = expLookupAnyObject(conn, cand.SourceRef)
			}
		}
		if err != nil {
			return out, nil // fail-closed: missing or ambiguous
		}
		if obj.Kind == "atom" || obj.Kind == "procedure" || obj.Kind == "core_membership" {
			if _, del := deletedTargets[obj.Kind+":"+obj.ObjectID]; del {
				out.deleted = true
				return out, nil
			}
		}
		if obj.SourceRec != nil && obj.SourceRec.SuppressionRefHash != nil {
			if _, supp := suppressedSet[*obj.SourceRec.SuppressionRefHash]; supp {
				out.suppressed = true
				return out, nil
			}
		}
		// Check if any source observation backing this object is suppressed.
		suppHits, err := opsQueryStrings(conn, `
			SELECT DISTINCT sr.suppression_ref_hash
			FROM relations rel
			JOIN source_records sr ON sr.source_observation_id = rel.target_id
			WHERE rel.relation_kind = 'atom_from_source_observation'
			  AND rel.source_id IN (?, ?)
			  AND sr.suppression_ref_hash IS NOT NULL
		`, obj.RevisionID, obj.ObjectID)
		if err != nil {
			return out, err
		}
		for _, h := range suppHits {
			if _, supp := suppressedSet[h]; supp {
				out.suppressed = true
				return out, nil
			}
		}

		out.found = true
		addRepo(obj.RepositoryID)
		if obj.WorktreeID != nil {
			wtRepos, err := opsQueryStrings(conn, `SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id = ?`, *obj.WorktreeID)
			if err != nil {
				return out, err
			}
			for _, wr := range wtRepos {
				repoStrSet[wr] = struct{}{}
			}
		}
		if obj.TaskID != nil {
			tRepos, err := opsQueryStrings(conn, `
				SELECT DISTINCT repository_id FROM workstreams WHERE task_id = ? AND repository_id IS NOT NULL
				UNION
				SELECT DISTINCT repository_id FROM work_episodes WHERE task_id = ? AND repository_id IS NOT NULL
			`, *obj.TaskID, *obj.TaskID)
			if err != nil {
				return out, err
			}
			for _, tr := range tRepos {
				repoStrSet[tr] = struct{}{}
			}
		}
	}

	out.repoIDs = make([]model.RepositoryID, 0, len(repoStrSet))
	for rs := range repoStrSet {
		rid, parseErr := model.ParseRepositoryID(rs)
		if parseErr != nil {
			// Corrupt repository ID -> fail-closed by leaving found=false.
			out.found = false
			return out, nil
		}
		out.repoIDs = append(out.repoIDs, rid)
	}
	slices.Sort(out.repoIDs)
	return out, nil
}

func (s *OpsService) sfResolveStateRevisions(ctx context.Context, states *SearchRecordStates) (map[string]struct{}, error) {
	if states.ApplicabilityContext != nil {
		if err := states.ApplicabilityContext.Current.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid applicability current context")
		}
		if states.ApplicabilityContext.Previous != nil {
			if err := states.ApplicabilityContext.Previous.Validate(); err != nil {
				return nil, model.NewError(model.ErrorInvalidInput, "invalid applicability previous context")
			}
		}
	}

	matched := make(map[string]struct{})
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		conn := rx.Conn()

		// 1. Atoms (matches when publication is nil).
		if states.Publication == nil {
			stmt, _, err := conn.Prepare(`
				SELECT revision_id, authority, support_state, payload_json
				FROM atoms WHERE is_current = 1
			`)
			if err != nil {
				return err
			}
			for stmt.Step() {
				revID := stmt.ColumnText(0)
				auth := stmt.ColumnText(1)
				sup := expNullText(stmt, 2)
				payload := stmt.ColumnText(3)

				if states.Authority != nil && auth != string(*states.Authority) {
					continue
				}
				if states.Support != nil && (sup == nil || *sup != *states.Support) {
					continue
				}
				if states.ApplicabilityContext != nil {
					if !sfAtomApplicabilityMatches(payload, states.ApplicabilityContext) {
						continue
					}
				}
				matched[revID] = struct{}{}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
		}

		// 2. Procedures (matches when authority is nil).
		if states.Authority == nil {
			stmt, _, err := conn.Prepare(`
				SELECT revision_id, publication_state, support_state, payload_json
				FROM procedures WHERE is_current = 1
			`)
			if err != nil {
				return err
			}
			for stmt.Step() {
				revID := stmt.ColumnText(0)
				pub := stmt.ColumnText(1)
				sup := expNullText(stmt, 2)
				payload := stmt.ColumnText(3)

				if states.Publication != nil && pub != *states.Publication {
					continue
				}
				if states.Support != nil && (sup == nil || *sup != *states.Support) {
					continue
				}
				if states.ApplicabilityContext != nil {
					if !sfProcedureApplicabilityMatches(payload, states.ApplicabilityContext) {
						continue
					}
				}
				matched[revID] = struct{}{}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return matched, nil
}

func sfAtomApplicabilityMatches(payloadJSON string, ctxInput *ApplicabilityContextInput) bool {
	var raw struct {
		ApplicabilityExpr *model.ApplicabilityExpr `json:"applicability_expr"`
	}
	if err := json.Unmarshal([]byte(payloadJSON), &raw); err != nil || raw.ApplicabilityExpr == nil {
		return false
	}
	return raw.ApplicabilityExpr.Evaluate(ctxInput.Current, ctxInput.Previous) == model.TruthTrue
}

func sfProcedureApplicabilityMatches(payloadJSON string, ctxInput *ApplicabilityContextInput) bool {
	var raw struct {
		Draft *struct {
			ApplicabilityExpr *model.ConstraintExpr `json:"applicability_expr"`
		} `json:"draft"`
		ApplicabilityExpr *model.ConstraintExpr `json:"applicability_expr"`
	}
	if err := json.Unmarshal([]byte(payloadJSON), &raw); err != nil {
		return false
	}
	var expr *model.ConstraintExpr
	if raw.Draft != nil && raw.Draft.ApplicabilityExpr != nil {
		expr = raw.Draft.ApplicabilityExpr
	} else if raw.ApplicabilityExpr != nil {
		expr = raw.ApplicabilityExpr
	}
	if expr == nil {
		return false
	}
	return expr.Evaluate(ctxInput.Current, ctxInput.Previous) == model.TruthTrue
}

// ---- Default SQLite FTS5 SearchBackend ----

type sfDefaultFTSBackend struct {
	store *store.Store
}

func (b *sfDefaultFTSBackend) Search(ctx context.Context, req SearchBackendRequest) (*SearchBackendResult, error) {
	ftsReq := store.FTSSearchRequest{
		Query:               req.ProtectedQuery,
		Limit:               req.Limit,
		CurrentOnly:         req.Facets.TemporalMode == "current",
		GlobalOnly:          req.GlobalOnly,
		SuppressedRefHashes: req.SuppressedRefHashes,
		ExcludeSuppressedDB: true,
		ConditionLiterals:   req.Facets.ConditionLiterals,
		ExcludedIdentifiers: req.Facets.ExplicitExclusions,
	}
	if req.Facets.LifecycleBoundary == "active" || req.Facets.LifecycleBoundary == "terminal" {
		ftsReq.Lifecycle = req.Facets.LifecycleBoundary
	}
	if req.Facets.ObjectKind != nil && *req.Facets.ObjectKind != "" {
		if *req.Facets.ObjectKind == "evidence_surface" {
			ftsReq.RowVariant = "evidence_surface"
		} else {
			ftsReq.ObjectKinds = []string{*req.Facets.ObjectKind}
		}
	}
	if req.Selection.Kind == ScopeSelectionRepository && req.Selection.RepositoryID != nil {
		ftsReq.RepositoryID = req.Selection.RepositoryID.String()
	} else if req.Selection.Kind == ScopeSelectionWorktree && req.Selection.WorktreeID != nil {
		ftsReq.WorktreeID = req.Selection.WorktreeID.String()
	} else if req.Selection.Kind == ScopeSelectionTask && req.Selection.TaskID != nil {
		ftsReq.TaskID = req.Selection.TaskID.String()
	}

	// Overfetch slightly when state revision filtering is active so post-filter hits aren't starved.
	if req.AllowedStateRevisions != nil && ftsReq.Limit < sfMaxLimit*2 {
		ftsReq.Limit = sfMaxLimit * 2
	}

	var hits []store.FTSSearchHit
	if err := b.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		hits, err = rx.SearchFTS(ftsReq)
		return err
	}); err != nil {
		return nil, err
	}

	cands := make([]HumanSearchCandidate, 0, len(hits))
	for _, h := range hits {
		d := h.Doc
		candID := d.DocID
		if d.CandidateID != nil && *d.CandidateID != "" {
			candID = *d.CandidateID
		}
		if req.AllowedStateRevisions != nil {
			if _, ok := req.AllowedStateRevisions[candID]; !ok {
				continue
			}
		}
		if req.Facets.SourceBoundary != nil && *req.Facets.SourceBoundary != "" {
			if d.SourceRole == nil || *d.SourceRole != *req.Facets.SourceBoundary {
				continue
			}
		}
		if req.Facets.CaptureCompleteness != nil && *req.Facets.CaptureCompleteness != "" {
			if d.CaptureCompleteness == nil || *d.CaptureCompleteness != *req.Facets.CaptureCompleteness {
				continue
			}
		}
		srcRef := candID
		if d.SourceRef != nil && *d.SourceRef != "" {
			srcRef = *d.SourceRef
		}
		variant := SearchVariantObject
		origin := "fts"
		if d.RowVariant == "evidence_surface" {
			variant = SearchVariantEvidenceSurface
			origin = "evidence_fts"
		}
		cands = append(cands, HumanSearchCandidate{
			CandidateID:          candID,
			SourceRef:            srcRef,
			RowVariant:           variant,
			Currentness:          d.Currentness,
			ObjectKind:           d.ObjectKind,
			Text:                 d.Text,
			SourceRole:           d.SourceRole,
			ContentTrust:         d.ContentTrust,
			CaptureCompleteness:  d.CaptureCompleteness,
			RetrievalOrigins:     []string{origin},
			InstructionAuthority: d.InstructionAuthority,
			Score:                h.Score,
			RepositoryID:         d.RepositoryID,
			WorktreeID:           d.WorktreeID,
			TaskID:               d.TaskID,
			SuppressionRefHash:   d.SuppressionRefHash,
		})
		if len(cands) >= req.Limit {
			break
		}
	}

	return &SearchBackendResult{
		Layer:              "A",
		ProjectionFrontier: req.Frontier,
		Candidates:         cands,
		Completeness:       RetrievalComplete,
	}, nil
}

// ---- Validation & Cursor Codec Helpers ----

func sfValidateRequest(req *HumanSearchRequest) error {
	if strings.TrimSpace(req.Text) == "" || len(req.Text) > sfMaxQueryBytes {
		return model.NewError(model.ErrorInvalidInput, "invalid search text length")
	}
	if err := req.Selection.Validate(); err != nil {
		return err
	}
	if req.Limit == 0 || req.Limit > sfMaxLimit {
		return model.NewError(model.ErrorInvalidInput, "search limit must be in 1..32")
	}
	if req.Paging != nil {
		if req.Paging.Limit == 0 || req.Paging.Limit > sfMaxLimit {
			return model.NewError(model.ErrorInvalidInput, "search paging limit must be in 1..32")
		}
		if req.Paging.After != nil && !sfValidCursorSyntax(*req.Paging.After) {
			return model.NewError(model.ErrorInvalidInput, "invalid search cursor syntax")
		}
	}
	for _, list := range [][]string{
		req.Facets.ExactIdentifiers,
		req.Facets.ConditionLiterals,
		req.Facets.ExplicitExclusions,
	} {
		for _, item := range list {
			if len(item) == 0 || len(item) > sfMaxFilterItemLen || !strings.Contains(req.Text, item) {
				return model.NewError(model.ErrorInvalidInput, "search facet literal must appear in query text")
			}
		}
	}
	return nil
}

func sfCursorBindingHash(req HumanSearchRequest) ([32]byte, error) {
	raw, err := codec.MarshalCanonical(struct {
		Text      string               `json:"text"`
		Selection MemoryScopeSelection `json:"selection"`
		Facets    HumanSearchFacets    `json:"facets"`
		Limit     uint16               `json:"limit"`
	}{
		Text:      req.Text,
		Selection: req.Selection,
		Facets:    req.Facets,
		Limit:     req.Limit,
	})
	if err != nil {
		return [32]byte{}, model.NewError(model.ErrorInvalidInput, "failed to hash search cursor binding")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(sfCursorDomain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func sfEncodeCursor(frontier uint64, offset uint32, bindingHash [32]byte) string {
	var buf [sfCursorRawBytes]byte
	binary.BigEndian.PutUint64(buf[0:8], frontier)
	binary.BigEndian.PutUint32(buf[8:12], offset)
	copy(buf[12:28], bindingHash[:16])
	return hex.EncodeToString(buf[:])
}

func sfValidCursorSyntax(tok string) bool {
	if len(tok) != sfCursorRawBytes*2 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sfDecodeCursor(tok string) (frontier uint64, offset uint32, prefix [16]byte, ok bool) {
	if !sfValidCursorSyntax(tok) {
		return 0, 0, prefix, false
	}
	raw, err := hex.DecodeString(tok)
	if err != nil || len(raw) != sfCursorRawBytes {
		return 0, 0, prefix, false
	}
	frontier = binary.BigEndian.Uint64(raw[0:8])
	offset = binary.BigEndian.Uint32(raw[8:12])
	copy(prefix[:], raw[12:28])
	return frontier, offset, prefix, true
}

func sfEmptyPage(frontier uint64, completeness RetrievalCompleteness, reasons []string) *HumanSearchPage {
	sortedReasons := append([]string(nil), reasons...)
	sort.Strings(sortedReasons)
	return &HumanSearchPage{
		Result: HumanSearchResult{
			Layer:                 "A",
			ProjectionFrontier:    frontier,
			AuthoritativeFrontier: frontier,
			Candidates:            []HumanSearchCandidate{},
			Completeness:          completeness,
			DegradedReasons:       sortedReasons,
			OmittedRefs:           []string{},
		},
		HitWindow: []HumanSearchHit{},
		HitPage:   nil,
	}
}
