package governance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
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
	sfMaxQueryBytes        = 8192
	sfMaxFilterItemLen     = 512
	sfMaxFacetItems        = 32
	sfMaxLimit             = 32
	sfPostFilterFetchLimit = 512
	sfDefaultDeadline      = 15 * time.Second
	sfCursorDomain         = "evertrace_web_search_cursor_v1"
	sfCursorRawBytes       = 8 + 4 + 16 // frontier(8) + offset(4) + bindingPrefix(16) = 28 bytes = 56 hex chars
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

// SearchTemporalQualifier models an explicit temporal or sequence predicate/ordering
// matching Rust v1 QueryFacetSet.temporal_qualifiers wire variants.
type SearchTemporalQualifier struct {
	Kind      string  `json:"kind"`
	Domain    string  `json:"domain,omitempty"`
	AtUS      *int64  `json:"at_us,omitempty"`
	StartUS   *int64  `json:"start_us,omitempty"`
	EndUS     *int64  `json:"end_us,omitempty"`
	SourceRef string  `json:"source_ref,omitempty"`
	Sequence  *uint64 `json:"sequence,omitempty"`
}

// HumanSearchFacets carries explicit typed WebUI search facets.
type HumanSearchFacets struct {
	Polarity             string                    `json:"polarity,omitempty"` // "positive" | "negative"
	TemporalMode         string                    `json:"temporal_mode,omitempty"`
	TemporalQualifiers   []SearchTemporalQualifier `json:"temporal_qualifiers,omitempty"`
	LifecycleBoundary    string                    `json:"lifecycle_boundary,omitempty"` // "active" | "terminal" | "any"
	SourceBoundary       *string                   `json:"source_boundary,omitempty"`
	StatementRole        string                    `json:"statement_role,omitempty"`
	ObjectKind           *string                   `json:"object_kind,omitempty"`
	CaptureCompleteness  *string                   `json:"capture_completeness,omitempty"`
	AnswerShape          *string                   `json:"answer_shape,omitempty"`
	CountUnit            *string                   `json:"count_unit,omitempty"`
	TargetAnchors        []string                  `json:"target_anchors,omitempty"`
	ExactIdentifiers     []string                  `json:"exact_identifiers,omitempty"`
	ConditionLiterals    []string                  `json:"condition_literals,omitempty"`
	RelationRequirements []string                  `json:"relation_requirements,omitempty"`
	ExplicitExclusions   []string                  `json:"explicit_exclusions,omitempty"`
	RecordStates         *SearchRecordStates       `json:"record_states,omitempty"`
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
	EventTimeUS          int64                  `json:"-"`
	RecordedAtUS         int64                  `json:"-"`
	SourceSequence       int64                  `json:"-"`
	TimeDomain           string                 `json:"-"`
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
	Result    HumanSearchResult   `json:"result"`
	HitWindow []HumanSearchHit    `json:"hit_window"`
	HitPage   *HumanSearchHitPage `json:"hit_page"`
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
	ProtectedQuery           string
	Selection                MemoryScopeSelection
	Facets                   HumanSearchFacets
	Frontier                 uint64
	Limit                    int
	SuppressedRefHashes      []string
	AllowedStateRevisions    map[string]struct{} // nil when no record_states filter active
	AllowedTemporalRevisions map[string]struct{} // nil when no validity/sequence filter active
	GlobalOnly               bool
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

	// Step 3: Load frontier, data identity, and current tombstone/suppression sets.
	var (
		frontier     uint64
		dataIdentity ipc.ReadDataIdentity
		tombstones   *govTombstoneSets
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
		tombstones, err = govLoadTombstoneSets(rx)
		return err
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

	// Step 5: Resolve record-state and validity/sequence allowed revisions if active.
	var allowedStateRevs map[string]struct{}
	if req.Facets.RecordStates != nil {
		var err error
		allowedStateRevs, err = s.sfResolveStateRevisions(ctx, req.Facets.RecordStates)
		if err != nil {
			return nil, err
		}
	}
	allowedTemporalRevs, err := s.sfResolveTemporalRevisions(ctx, req.Facets.TemporalQualifiers)
	if err != nil {
		return nil, err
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
		ProtectedQuery:           protectedQuery,
		Selection:                req.Selection,
		Facets:                   req.Facets,
		Frontier:                 frontier,
		Limit:                    maxHits,
		SuppressedRefHashes:      tombstones.suppressedList,
		AllowedStateRevisions:    allowedStateRevs,
		AllowedTemporalRevisions: allowedTemporalRevs,
		GlobalOnly:               req.Selection.Kind == ScopeSelectionGlobal,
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
			ctx, bRes.Candidates, allowedStateRevs, allowedTemporalRevs, req.Facets.TemporalQualifiers, tombstones,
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
	} else if len(authorized) > 1 && sfHasOrderByQualifier(req.Facets.TemporalQualifiers) {
		authorized = s.sfApplyTemporalOrdering(ctx, authorized, req.Facets)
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
	allowedTemporalRevs map[string]struct{},
	temporalQualifiers []SearchTemporalQualifier,
	tombstones *govTombstoneSets,
) ([]HumanSearchCandidate, bool, error) {
	metas := make([]sfCandidateAuthInfo, len(candidates))
	temporalRejected := make([]bool, len(candidates))
	repoSet := make(map[model.RepositoryID]struct{})
	eventQual, hasEventQual := sfEventTimeQualifier(temporalQualifiers)

	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		conn := rx.Conn()
		for i, cand := range candidates {
			if allowedStateRevs != nil {
				if _, ok := allowedStateRevs[cand.CandidateID]; !ok {
					temporalRejected[i] = true
					continue
				}
			}
			if allowedTemporalRevs != nil {
				if !sfCandidateInRefSet(cand, allowedTemporalRevs) {
					temporalRejected[i] = true
					continue
				}
			}
			if hasEventQual {
				ok, err := sfCandidateMatchesEventTime(conn, cand, eventQual)
				if err != nil {
					return err
				}
				if !ok {
					temporalRejected[i] = true
					continue
				}
			}
			if cand.SuppressionRefHash != nil {
				if _, supp := tombstones.suppressedSet[*cand.SuppressionRefHash]; supp {
					metas[i].suppressed = true
					continue
				}
			}
			meta, err := sfInspectCandidateInStore(conn, cand, tombstones)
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
		if temporalRejected[i] {
			continue
		}
		meta := metas[i]
		if meta.deleted || meta.suppressed || !meta.found {
			anyRestricted = true
			continue
		}
		isBlocked := false
		for _, rid := range meta.repoIDs {
			if _, purged := tombstones.purgedRepos[rid.String()]; purged {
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
	tombstones *govTombstoneSets,
) (sfCandidateAuthInfo, error) {
	var out sfCandidateAuthInfo

	repoStrSet := make(map[string]struct{})
	addRepo := func(r *string) {
		if r != nil && *r != "" {
			repoStrSet[*r] = struct{}{}
		}
	}
	addRepo(cand.RepositoryID)

	var obj expObject
	if cand.RowVariant == SearchVariantEvidenceSurface {
		var ok bool
		var err error
		obj, ok, err = expQuerySourceRecord(conn, cand.SourceRef)
		if err != nil {
			return out, err
		}
		if !ok {
			return out, nil
		}
	} else {
		targetRef := cand.CandidateID
		if targetRef == "" {
			targetRef = cand.SourceRef
		}
		var err error
		obj, err = expLookupAnyObject(conn, targetRef)
		if err != nil && cand.SourceRef != "" && cand.SourceRef != targetRef {
			obj, err = expLookupAnyObject(conn, cand.SourceRef)
		}
		if err != nil {
			return out, nil
		}
		if obj.Kind == "atom" || obj.Kind == "procedure" || obj.Kind == "core_membership" {
			if _, del := tombstones.deletedTargets[obj.Kind+":"+obj.ObjectID]; del {
				out.deleted = true
				return out, nil
			}
		}
	}

	if obj.SourceRec != nil && obj.SourceRec.SuppressionRefHash != nil {
		if _, supp := tombstones.suppressedSet[*obj.SourceRec.SuppressionRefHash]; supp {
			out.suppressed = true
			return out, nil
		}
	}
	if cand.RowVariant != SearchVariantEvidenceSurface {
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
			if _, supp := tombstones.suppressedSet[h]; supp {
				out.suppressed = true
				return out, nil
			}
		}
	}

	out.found = true
	addRepo(obj.RepositoryID)
	wtSeen := make(map[string]struct{}, 2)
	for _, wt := range []*string{obj.WorktreeID, cand.WorktreeID} {
		if wt == nil || *wt == "" {
			continue
		}
		if _, dup := wtSeen[*wt]; dup {
			continue
		}
		wtSeen[*wt] = struct{}{}
		wtRepos, err := opsQueryStrings(conn, `SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id = ?`, *wt)
		if err != nil {
			return out, err
		}
		for _, wr := range wtRepos {
			repoStrSet[wr] = struct{}{}
		}
	}
	taskSeen := make(map[string]struct{}, 2)
	for _, tid := range []*string{obj.TaskID, cand.TaskID} {
		if tid == nil || *tid == "" {
			continue
		}
		if _, dup := taskSeen[*tid]; dup {
			continue
		}
		taskSeen[*tid] = struct{}{}
		tRepos, err := opsQueryStrings(conn, `
			SELECT DISTINCT repository_id FROM workstreams WHERE task_id = ? AND repository_id IS NOT NULL
			UNION
			SELECT DISTINCT repository_id FROM work_episodes WHERE task_id = ? AND repository_id IS NOT NULL
			UNION
			SELECT DISTINCT repository_id FROM work_attempts WHERE task_id = ? AND repository_id IS NOT NULL
			UNION
			SELECT DISTINCT repository_id FROM work_bindings WHERE primary_task_id = ? AND repository_id IS NOT NULL
		`, *tid, *tid, *tid, *tid)
		if err != nil {
			return out, err
		}
		for _, tr := range tRepos {
			repoStrSet[tr] = struct{}{}
		}
		taskPayloads, err := opsQueryStrings(conn, `SELECT payload_json FROM tasks WHERE task_id = ?`, *tid)
		if err != nil {
			return out, err
		}
		for _, raw := range taskPayloads {
			var tp struct {
				ScopeMemberships []struct {
					RepositoryInstanceID *string `json:"repository_instance_id"`
				} `json:"scope_memberships"`
			}
			if json.Unmarshal([]byte(raw), &tp) == nil {
				for _, sm := range tp.ScopeMemberships {
					addRepo(sm.RepositoryInstanceID)
				}
			}
		}
	}

	out.repoIDs = make([]model.RepositoryID, 0, len(repoStrSet))
	for rs := range repoStrSet {
		rid, parseErr := model.ParseRepositoryID(rs)
		if parseErr != nil {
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
	scanTable := func(conn *sqlite3.Conn, query string, wantCol1 *string, appMatch func(string, *ApplicabilityContextInput) bool) error {
		return govForEachRow(conn, query, func(stmt *sqlite3.Stmt) error {
			if wantCol1 != nil && stmt.ColumnText(1) != *wantCol1 {
				return nil
			}
			if states.Support != nil {
				if sup := govNullText(stmt, 2); sup == nil || *sup != *states.Support {
					return nil
				}
			}
			if states.ApplicabilityContext != nil && !appMatch(stmt.ColumnText(3), states.ApplicabilityContext) {
				return nil
			}
			matched[stmt.ColumnText(0)] = struct{}{}
			return nil
		})
	}

	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if states.Publication == nil {
			var wantAuth *string
			if states.Authority != nil {
				v := string(*states.Authority)
				wantAuth = &v
			}
			if err := scanTable(rx.Conn(), `SELECT revision_id, authority, support_state, payload_json FROM atoms WHERE is_current = 1`, wantAuth, sfAtomApplicabilityMatches); err != nil {
				return err
			}
		}
		if states.Authority == nil {
			if err := scanTable(rx.Conn(), `SELECT revision_id, publication_state, support_state, payload_json FROM procedures WHERE is_current = 1`, states.Publication, sfProcedureApplicabilityMatches); err != nil {
				return err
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
	if (req.AllowedStateRevisions != nil && len(req.AllowedStateRevisions) == 0) ||
		(req.AllowedTemporalRevisions != nil && len(req.AllowedTemporalRevisions) == 0) {
		return &SearchBackendResult{
			Layer:              "A",
			ProjectionFrontier: req.Frontier,
			Candidates:         []HumanSearchCandidate{},
			Completeness:       RetrievalComplete,
		}, nil
	}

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

	// Overfetch when post-FTS facet filters are active so excluded rows don't starve valid hits.
	needsPostFilter := req.AllowedStateRevisions != nil ||
		req.AllowedTemporalRevisions != nil ||
		req.Facets.SourceBoundary != nil ||
		req.Facets.CaptureCompleteness != nil ||
		len(req.Facets.TemporalQualifiers) > 0 ||
		len(req.Facets.RelationRequirements) > 0
	if needsPostFilter && ftsReq.Limit < sfPostFilterFetchLimit {
		ftsReq.Limit = sfPostFilterFetchLimit
	}

	var cands []HumanSearchCandidate
	if err := b.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		hits, err := rx.SearchFTS(ftsReq)
		if err != nil {
			return err
		}
		eventQual, hasEventQual := sfEventTimeQualifier(req.Facets.TemporalQualifiers)
		cands = make([]HumanSearchCandidate, 0, min(len(hits), req.Limit))
		seen := make(map[string]struct{}, len(hits))
		for _, h := range hits {
			cand, ok := sfDocToCandidate(h.Doc, h.Score, req, eventQual, hasEventQual, "")
			if !ok {
				continue
			}
			if _, dup := seen[cand.CandidateID]; dup {
				continue
			}
			seen[cand.CandidateID] = struct{}{}
			cands = append(cands, cand)
			if len(cands) >= req.Limit {
				break
			}
		}
		if len(req.Facets.RelationRequirements) > 0 && len(cands) < req.Limit {
			extra, err := sfExpandRelationCandidates(rx, cands, seen, req, eventQual, hasEventQual)
			if err != nil {
				return err
			}
			cands = append(cands, extra...)
			if len(cands) > req.Limit {
				cands = cands[:req.Limit]
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return &SearchBackendResult{
		Layer:              "A",
		ProjectionFrontier: req.Frontier,
		Candidates:         cands,
		Completeness:       RetrievalComplete,
	}, nil
}

func sfDocToCandidate(
	d store.SearchDoc,
	score float64,
	req SearchBackendRequest,
	eventQual SearchTemporalQualifier,
	hasEventQual bool,
	originOverride string,
) (HumanSearchCandidate, bool) {
	candID := d.DocID
	if d.CandidateID != nil && *d.CandidateID != "" {
		candID = *d.CandidateID
	}
	srcRef := candID
	if d.SourceRef != nil && *d.SourceRef != "" {
		srcRef = *d.SourceRef
	}
	if req.AllowedStateRevisions != nil {
		if _, ok := req.AllowedStateRevisions[candID]; !ok {
			return HumanSearchCandidate{}, false
		}
	}
	if req.AllowedTemporalRevisions != nil {
		_, okCand := req.AllowedTemporalRevisions[candID]
		_, okSrc := req.AllowedTemporalRevisions[srcRef]
		if !okCand && !okSrc {
			return HumanSearchCandidate{}, false
		}
	}
	if hasEventQual {
		ts, ok := sfDocEventTime(d)
		if !sfMatchesEventTime(ts, ok, eventQual) {
			return HumanSearchCandidate{}, false
		}
	}
	if req.Facets.SourceBoundary != nil && *req.Facets.SourceBoundary != "" {
		if !sfMatchesSourceBoundary(d, *req.Facets.SourceBoundary) {
			return HumanSearchCandidate{}, false
		}
	}
	if req.Facets.CaptureCompleteness != nil && *req.Facets.CaptureCompleteness != "" {
		if d.CaptureCompleteness == nil || *d.CaptureCompleteness != *req.Facets.CaptureCompleteness {
			return HumanSearchCandidate{}, false
		}
	}
	variant := SearchVariantObject
	origin := "fts"
	if d.RowVariant == "evidence_surface" {
		variant = SearchVariantEvidenceSurface
		origin = "evidence_fts"
	}
	if originOverride != "" {
		origin = originOverride
	}
	return HumanSearchCandidate{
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
		Score:                score,
		RepositoryID:         d.RepositoryID,
		WorktreeID:           d.WorktreeID,
		TaskID:               d.TaskID,
		SuppressionRefHash:   d.SuppressionRefHash,
		EventTimeUS:          d.EventTimeUS,
		RecordedAtUS:         d.RecordedAtUS,
		SourceSequence:       d.SourceSequence,
		TimeDomain:           d.TimeDomain,
	}, true
}

func sfExpandRelationCandidates(
	rx *store.ReadTx,
	seedsCands []HumanSearchCandidate,
	seen map[string]struct{},
	req SearchBackendRequest,
	eventQual SearchTemporalQualifier,
	hasEventQual bool,
) ([]HumanSearchCandidate, error) {
	seedSet := make(map[string]struct{})
	var frontier []string
	addSeed := func(id string) {
		if id == "" || len(frontier) >= sfMaxFacetItems {
			return
		}
		if _, ok := seedSet[id]; !ok {
			seedSet[id] = struct{}{}
			frontier = append(frontier, id)
		}
	}
	for _, c := range seedsCands {
		addSeed(c.CandidateID)
		addSeed(c.SourceRef)
	}
	for _, anchor := range req.Facets.TargetAnchors {
		addSeed(anchor)
	}
	if len(frontier) == 0 {
		return nil, nil
	}

	kinds := sfExpandRelationKinds(req.Facets.RelationRequirements)
	if len(kinds) == 0 {
		return nil, nil
	}

	visited := make(map[string]struct{}, len(frontier))
	for _, id := range frontier {
		visited[id] = struct{}{}
	}
	var discovered []string
	maxDiscover := max(req.Limit*2, 32)
	for hop := 0; hop < 2 && len(frontier) > 0 && len(discovered) < maxDiscover; hop++ {
		var next []string
		phKinds := sfSQLPlaceholders(len(kinds))
		phFront := sfSQLPlaceholders(len(frontier))
		q := `SELECT source_id, target_id FROM relations WHERE relation_kind IN (` + phKinds +
			`) AND (source_id IN (` + phFront + `) OR target_id IN (` + phFront + `)) LIMIT ?`
		args := make([]any, 0, len(kinds)+len(frontier)*2+1)
		for _, k := range kinds {
			args = append(args, k)
		}
		for _, f := range frontier {
			args = append(args, f)
		}
		for _, f := range frontier {
			args = append(args, f)
		}
		args = append(args, int64(maxDiscover-len(discovered)+len(frontier)))
		if err := govForEachRow(rx.Conn(), q, func(stmt *sqlite3.Stmt) error {
			for col := 0; col < 2; col++ {
				ep := stmt.ColumnText(col)
				if ep == "" {
					continue
				}
				if _, ok := visited[ep]; !ok {
					visited[ep] = struct{}{}
					discovered = append(discovered, ep)
					next = append(next, ep)
					if len(discovered) >= maxDiscover {
						return nil
					}
				}
			}
			return nil
		}, args...); err != nil {
			return nil, err
		}
		frontier = next
	}
	if len(discovered) == 0 {
		return nil, nil
	}

	docs, err := sfLoadSearchDocsByRefs(rx.Conn(), discovered, req)
	if err != nil {
		return nil, err
	}
	var out []HumanSearchCandidate
	for _, d := range docs {
		cand, ok := sfDocToCandidate(d, 0, req, eventQual, hasEventQual, "typed_relation")
		if !ok {
			continue
		}
		if _, dup := seen[cand.CandidateID]; dup {
			continue
		}
		seen[cand.CandidateID] = struct{}{}
		out = append(out, cand)
		if len(seedsCands)+len(out) >= req.Limit {
			break
		}
	}
	return out, nil
}

func sfLoadSearchDocsByRefs(conn *sqlite3.Conn, refs []string, req SearchBackendRequest) ([]store.SearchDoc, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	ph := sfSQLPlaceholders(len(refs))
	conds := []string{
		`(s.doc_id IN (` + ph + `) OR s.candidate_id IN (` + ph + `) OR s.source_ref IN (` + ph + `))`,
		`(s.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = s.suppression_ref_hash))`,
	}
	args := make([]any, 0, len(refs)*3+8)
	for range 3 {
		for _, r := range refs {
			args = append(args, r)
		}
	}
	if req.Facets.TemporalMode == "current" {
		conds = append(conds, `s.currentness = 'current'`)
	}
	if req.Facets.LifecycleBoundary == "active" || req.Facets.LifecycleBoundary == "terminal" {
		conds = append(conds, `s.lifecycle = ?`)
		args = append(args, req.Facets.LifecycleBoundary)
	}
	if req.Facets.ObjectKind != nil && *req.Facets.ObjectKind != "" {
		if *req.Facets.ObjectKind == "evidence_surface" {
			conds = append(conds, `s.row_variant = 'evidence_surface'`)
		} else {
			conds = append(conds, `s.object_kind = ?`)
			args = append(args, *req.Facets.ObjectKind)
		}
	}
	if req.GlobalOnly {
		conds = append(conds, `s.repository_id IS NULL AND s.worktree_id IS NULL AND s.task_id IS NULL`)
	} else if req.Selection.Kind == ScopeSelectionRepository && req.Selection.RepositoryID != nil {
		conds = append(conds, `s.repository_id = ?`)
		args = append(args, req.Selection.RepositoryID.String())
	} else if req.Selection.Kind == ScopeSelectionWorktree && req.Selection.WorktreeID != nil {
		conds = append(conds, `s.worktree_id = ?`)
		args = append(args, req.Selection.WorktreeID.String())
	} else if req.Selection.Kind == ScopeSelectionTask && req.Selection.TaskID != nil {
		conds = append(conds, `s.task_id = ?`)
		args = append(args, req.Selection.TaskID.String())
	}
	if len(req.SuppressedRefHashes) > 0 {
		conds = append(conds, `(s.suppression_ref_hash IS NULL OR s.suppression_ref_hash NOT IN (`+
			sfSQLPlaceholders(len(req.SuppressedRefHashes))+`))`)
		for _, h := range req.SuppressedRefHashes {
			args = append(args, h)
		}
	}
	for _, lit := range req.Facets.ConditionLiterals {
		if lit == "" {
			continue
		}
		conds = append(conds, `instr(s.text, ?) > 0`)
		args = append(args, lit)
	}
	for _, ex := range req.Facets.ExplicitExclusions {
		if ex == "" {
			continue
		}
		conds = append(conds, `s.doc_id <> ? AND (s.source_ref IS NULL OR s.source_ref <> ?) AND instr(s.text, ?) = 0`)
		args = append(args, ex, ex, ex)
	}
	q := `SELECT s.doc_id, s.row_variant, s.candidate_id, s.source_ref, s.source_kind, s.object_kind,
	             s.currentness, s.lifecycle, s.epistemic, s.authority, s.instruction_authority,
	             s.source_role, s.content_trust, s.capture_completeness, s.task_id, s.repository_id,
	             s.worktree_id, s.event_time_us, s.recorded_at_us, s.source_sequence, s.time_domain,
	             s.retrieval_completeness, s.suppression_ref_hash, s.text, s.updated_seq
	      FROM search_docs s WHERE ` + strings.Join(conds, ` AND `) + ` ORDER BY s.doc_id ASC LIMIT ?`
	args = append(args, int64(max(req.Limit*2, 32)))
	var docs []store.SearchDoc
	if err := govForEachRow(conn, q, func(stmt *sqlite3.Stmt) error {
		docs = append(docs, store.SearchDoc{
			DocID:                 stmt.ColumnText(0),
			RowVariant:            stmt.ColumnText(1),
			CandidateID:           govNullText(stmt, 2),
			SourceRef:             govNullText(stmt, 3),
			SourceKind:            govNullText(stmt, 4),
			ObjectKind:            govNullText(stmt, 5),
			Currentness:           govNullText(stmt, 6),
			Lifecycle:             govNullText(stmt, 7),
			Epistemic:             govNullText(stmt, 8),
			Authority:             govNullText(stmt, 9),
			InstructionAuthority:  stmt.ColumnText(10),
			SourceRole:            govNullText(stmt, 11),
			ContentTrust:          govNullText(stmt, 12),
			CaptureCompleteness:   govNullText(stmt, 13),
			TaskID:                govNullText(stmt, 14),
			RepositoryID:          govNullText(stmt, 15),
			WorktreeID:            govNullText(stmt, 16),
			EventTimeUS:           stmt.ColumnInt64(17),
			RecordedAtUS:          stmt.ColumnInt64(18),
			SourceSequence:        stmt.ColumnInt64(19),
			TimeDomain:            stmt.ColumnText(20),
			RetrievalCompleteness: stmt.ColumnText(21),
			SuppressionRefHash:    govNullText(stmt, 22),
			Text:                  stmt.ColumnText(23),
			UpdatedSeq:            stmt.ColumnInt64(24),
		})
		return nil
	}, args...); err != nil {
		return nil, err
	}
	return docs, nil
}

// ---- Temporal, Sequence, Relation & Ordering Helpers ----

func sfEventTimeQualifier(qualifiers []SearchTemporalQualifier) (SearchTemporalQualifier, bool) {
	if len(qualifiers) != 1 {
		return SearchTemporalQualifier{}, false
	}
	switch qualifiers[0].Kind {
	case "event_time_as_of", "event_time_before", "event_time_after", "event_time_interval":
		return qualifiers[0], true
	default:
		return SearchTemporalQualifier{}, false
	}
}

func sfHasOrderByQualifier(qualifiers []SearchTemporalQualifier) bool {
	return len(qualifiers) == 1 && qualifiers[0].Kind == "order_by"
}

func sfDocEventTime(d store.SearchDoc) (int64, bool) {
	if d.TimeDomain == "none" || d.TimeDomain == "source_sequence" {
		return 0, false
	}
	if d.EventTimeUS > 0 {
		return d.EventTimeUS, true
	}
	if d.TimeDomain == "recorded" && d.RecordedAtUS > 0 {
		return d.RecordedAtUS, true
	}
	return 0, false
}

func sfMatchesEventTime(ts int64, ok bool, q SearchTemporalQualifier) bool {
	if !ok {
		return false
	}
	switch q.Kind {
	case "event_time_as_of":
		return q.AtUS != nil && ts <= *q.AtUS
	case "event_time_before":
		return q.AtUS != nil && ts < *q.AtUS
	case "event_time_after":
		return q.AtUS != nil && ts > *q.AtUS
	case "event_time_interval":
		return q.StartUS != nil && q.EndUS != nil && ts >= *q.StartUS && ts < *q.EndUS
	default:
		return true
	}
}

func sfCandidateInRefSet(cand HumanSearchCandidate, allowed map[string]struct{}) bool {
	if _, ok := allowed[cand.CandidateID]; ok {
		return true
	}
	_, ok := allowed[cand.SourceRef]
	return ok
}

func sfCandidateMatchesEventTime(conn *sqlite3.Conn, cand HumanSearchCandidate, q SearchTemporalQualifier) (bool, error) {
	if cand.TimeDomain != "" || cand.EventTimeUS != 0 || cand.RecordedAtUS != 0 {
		ts, ok := sfDocEventTime(store.SearchDoc{
			EventTimeUS:  cand.EventTimeUS,
			RecordedAtUS: cand.RecordedAtUS,
			TimeDomain:   cand.TimeDomain,
		})
		return sfMatchesEventTime(ts, ok, q), nil
	}
	var doc store.SearchDoc
	var found bool
	if err := govForEachRow(conn, `
		SELECT event_time_us, recorded_at_us, time_domain
		FROM search_docs
		WHERE candidate_id = ? OR source_ref = ? OR doc_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) error {
		doc.EventTimeUS = stmt.ColumnInt64(0)
		doc.RecordedAtUS = stmt.ColumnInt64(1)
		doc.TimeDomain = stmt.ColumnText(2)
		found = true
		return nil
	}, cand.CandidateID, cand.SourceRef, cand.CandidateID); err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	ts, ok := sfDocEventTime(doc)
	return sfMatchesEventTime(ts, ok, q), nil
}

func (s *OpsService) sfResolveTemporalRevisions(
	ctx context.Context,
	qualifiers []SearchTemporalQualifier,
) (map[string]struct{}, error) {
	if len(qualifiers) != 1 {
		return nil, nil
	}
	q := qualifiers[0]
	switch q.Kind {
	case "validity_as_of", "validity_starts_before", "validity_starts_after", "validity_interval":
		return s.sfResolveValidityRevisions(ctx, q)
	case "source_sequence_at_most":
		if q.Sequence == nil {
			return map[string]struct{}{}, nil
		}
		return s.sfResolveSequenceAllowedRefs(ctx, q.SourceRef, *q.Sequence)
	default:
		return nil, nil
	}
}

func (s *OpsService) sfResolveValidityRevisions(ctx context.Context, q SearchTemporalQualifier) (map[string]struct{}, error) {
	matched := make(map[string]struct{})
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		return govForEachRow(rx.Conn(), `SELECT revision_id, payload_json FROM atoms`, func(stmt *sqlite3.Stmt) error {
			var raw struct {
				ValidityInterval *model.ValidityInterval `json:"validity_interval"`
			}
			if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &raw); err != nil || raw.ValidityInterval == nil {
				return nil
			}
			vi := *raw.ValidityInterval
			if vi.Validate() != nil {
				return nil
			}
			if sfValidityMatches(vi, q) {
				matched[stmt.ColumnText(0)] = struct{}{}
			}
			return nil
		})
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return matched, nil
}

func sfValidityMatches(vi model.ValidityInterval, q SearchTemporalQualifier) bool {
	switch q.Kind {
	case "validity_as_of":
		return q.AtUS != nil && vi.Contains(*q.AtUS)
	case "validity_starts_before":
		return q.AtUS != nil && vi.ValidFromUS < *q.AtUS
	case "validity_starts_after":
		return q.AtUS != nil && vi.ValidFromUS > *q.AtUS
	case "validity_interval":
		if q.StartUS == nil || q.EndUS == nil {
			return false
		}
		return vi.ValidFromUS < *q.EndUS && (vi.ValidUntilUS == nil || *vi.ValidUntilUS > *q.StartUS)
	default:
		return false
	}
}

func (s *OpsService) sfResolveSequenceAllowedRefs(
	ctx context.Context,
	sourceRef string,
	maxSeq uint64,
) (map[string]struct{}, error) {
	allowed := make(map[string]struct{})
	maxSeqI64 := int64(math.MaxInt64)
	if maxSeq < uint64(math.MaxInt64) {
		maxSeqI64 = int64(maxSeq)
	}
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		conn := rx.Conn()
		var instID, srcRev, sessRef string
		var anchorFound bool
		if err := govForEachRow(conn, `
			SELECT source_instance_id, source_revision, source_session_ref
			FROM source_records
			WHERE source_observation_id = ?
			LIMIT 1
		`, func(stmt *sqlite3.Stmt) error {
			instID = stmt.ColumnText(0)
			srcRev = stmt.ColumnText(1)
			sessRef = stmt.ColumnText(2)
			anchorFound = true
			return nil
		}, sourceRef); err != nil {
			return err
		}
		if !anchorFound {
			return nil
		}

		if err := govForEachRow(conn, `
			SELECT source_observation_id
			FROM source_records
			WHERE source_instance_id = ? AND source_revision = ? AND source_sequence <= ?
		`, func(stmt *sqlite3.Stmt) error {
			allowed[stmt.ColumnText(0)] = struct{}{}
			return nil
		}, instID, srcRev, maxSeqI64); err != nil {
			return err
		}

		// Atoms grounded in observations of this stream at <= maxSeq (and not > maxSeq).
		exceeded := make(map[string]struct{})
		if err := govForEachRow(conn, `
			SELECT DISTINCT rel.source_id
			FROM relations rel
			JOIN source_records sr ON sr.source_observation_id = rel.target_id
			WHERE rel.relation_kind = 'atom_from_source_observation'
			  AND sr.source_instance_id = ? AND sr.source_revision = ? AND sr.source_sequence > ?
		`, func(stmt *sqlite3.Stmt) error {
			exceeded[stmt.ColumnText(0)] = struct{}{}
			return nil
		}, instID, srcRev, maxSeqI64); err != nil {
			return err
		}
		if err := govForEachRow(conn, `
			SELECT DISTINCT rel.source_id
			FROM relations rel
			JOIN source_records sr ON sr.source_observation_id = rel.target_id
			WHERE rel.relation_kind = 'atom_from_source_observation'
			  AND sr.source_instance_id = ? AND sr.source_revision = ? AND sr.source_sequence <= ?
		`, func(stmt *sqlite3.Stmt) error {
			id := stmt.ColumnText(0)
			if _, over := exceeded[id]; !over {
				allowed[id] = struct{}{}
			}
			return nil
		}, instID, srcRev, maxSeqI64); err != nil {
			return err
		}

		// Work episodes in the same session stream at source_watermark <= maxSeq.
		if sessRef != "" {
			if err := govForEachRow(conn, `
				SELECT e.revision_id, e.episode_id
				FROM work_episodes e
				JOIN episode_sessions es ON es.episode_id = e.episode_id
				WHERE es.session_id = ? AND e.source_watermark <= ?
			`, func(stmt *sqlite3.Stmt) error {
				allowed[stmt.ColumnText(0)] = struct{}{}
				allowed[stmt.ColumnText(1)] = struct{}{}
				return nil
			}, sessRef, maxSeqI64); err != nil {
				return err
			}
		}

		// Semantic digests in the same source_instance_id at to_watermark <= maxSeq.
		if err := govForEachRow(conn, `
			SELECT semantic_digest_id
			FROM semantic_digests
			WHERE source_instance_id = ? AND to_watermark <= ?
		`, func(stmt *sqlite3.Stmt) error {
			allowed[stmt.ColumnText(0)] = struct{}{}
			return nil
		}, instID, maxSeqI64); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return allowed, nil
}

func (s *OpsService) sfApplyTemporalOrdering(
	ctx context.Context,
	authorized []HumanSearchCandidate,
	facets HumanSearchFacets,
) []HumanSearchCandidate {
	if !sfHasOrderByQualifier(facets.TemporalQualifiers) || len(authorized) < 2 {
		return authorized
	}
	domain := facets.TemporalQualifiers[0].Domain
	desc := facets.AnswerShape != nil && *facets.AnswerShape == "latest"
	validFrom := make(map[string]int64)
	if domain == "validity_start" {
		_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			return govForEachRow(rx.Conn(), `SELECT revision_id, payload_json FROM atoms`, func(stmt *sqlite3.Stmt) error {
				var raw struct {
					ValidityInterval *model.ValidityInterval `json:"validity_interval"`
				}
				if json.Unmarshal([]byte(stmt.ColumnText(1)), &raw) == nil &&
					raw.ValidityInterval != nil && raw.ValidityInterval.Validate() == nil {
					validFrom[stmt.ColumnText(0)] = raw.ValidityInterval.ValidFromUS
				}
				return nil
			})
		})
	}
	coordOf := func(c HumanSearchCandidate) (int64, bool) {
		switch domain {
		case "event_time":
			return sfDocEventTime(store.SearchDoc{
				EventTimeUS:  c.EventTimeUS,
				RecordedAtUS: c.RecordedAtUS,
				TimeDomain:   c.TimeDomain,
			})
		case "source_sequence":
			if c.SourceSequence > 0 {
				return c.SourceSequence, true
			}
			return 0, false
		case "validity_start":
			v, ok := validFrom[c.CandidateID]
			return v, ok
		case "supersession":
			if c.EventTimeUS > 0 {
				return c.EventTimeUS, true
			}
			if c.RecordedAtUS > 0 {
				return c.RecordedAtUS, true
			}
			return 0, false
		default:
			return 0, false
		}
	}
	out := append([]HumanSearchCandidate(nil), authorized...)
	sort.SliceStable(out, func(i, j int) bool {
		vi, oki := coordOf(out[i])
		vj, okj := coordOf(out[j])
		if oki != okj {
			return oki
		}
		if !oki {
			return false
		}
		if desc {
			return vi > vj
		}
		return vi < vj
	})
	return out
}

func sfMatchesSourceBoundary(d store.SearchDoc, boundary string) bool {
	if d.SourceRole != nil && *d.SourceRole == boundary {
		return true
	}
	if d.RowVariant == "evidence_surface" {
		if boundary == "agent_inferred" && d.SourceRole != nil && *d.SourceRole == "assistant" {
			return true
		}
		return false
	}
	if d.Authority == nil {
		return false
	}
	switch boundary {
	case "user":
		return *d.Authority == "user_explicit"
	case "assistant", "agent_inferred":
		return *d.Authority == "agent_inferred"
	case "imported":
		return *d.Authority == "imported_claim"
	case "project_policy":
		return *d.Authority == "project_policy"
	case "objective_evidence":
		return *d.Authority == "objective_evidence"
	default:
		return false
	}
}

func sfExpandRelationKinds(reqs []string) []string {
	seen := make(map[string]struct{}, len(reqs)*2)
	var out []string
	add := func(k string) {
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	for _, r := range reqs {
		add(r)
		switch r {
		case "procedure_to_usage":
			add("procedure_usage_to_revision")
		case "usage_to_verified_result":
			add("usage_to_outcome")
		}
	}
	return out
}

func sfSQLPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(n*2 - 1)
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('?')
	}
	return sb.String()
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
		req.Facets.TargetAnchors,
		req.Facets.ExactIdentifiers,
		req.Facets.ConditionLiterals,
		req.Facets.ExplicitExclusions,
	} {
		if len(list) > sfMaxFacetItems {
			return model.NewError(model.ErrorInvalidInput, "too many search facet items")
		}
		seen := make(map[string]struct{}, len(list))
		for _, item := range list {
			if len(item) == 0 || len(item) > sfMaxFilterItemLen || !strings.Contains(req.Text, item) {
				return model.NewError(model.ErrorInvalidInput, "search facet literal must appear in query text")
			}
			if _, dup := seen[item]; dup {
				return model.NewError(model.ErrorInvalidInput, "duplicate search facet item")
			}
			seen[item] = struct{}{}
		}
	}
	if err := sfValidateFacets(req.Facets); err != nil {
		return err
	}
	return nil
}

func sfValidateFacets(f HumanSearchFacets) error {
	if f.StatementRole != "" {
		switch f.StatementRole {
		case "observed_symptom", "desired_outcome", "hypothesis",
			"disputed_claim", "explicit_constraint", "other", "unknown":
		default:
			return model.NewError(model.ErrorInvalidInput, "invalid statement_role")
		}
	}
	shape := ""
	if f.AnswerShape != nil {
		shape = *f.AnswerShape
		switch shape {
		case "source_snippet", "entity_list", "count", "timeline", "latest", "temporal_comparison":
		default:
			return model.NewError(model.ErrorInvalidInput, "invalid answer_shape")
		}
	}
	if f.CountUnit != nil {
		switch *f.CountUnit {
		case "source_observation", "object_revision":
		default:
			return model.NewError(model.ErrorInvalidInput, "invalid count_unit")
		}
	}
	if (shape == "count") != (f.CountUnit != nil) {
		return model.NewError(model.ErrorInvalidInput, "count_unit requires answer_shape=count")
	}
	if len(f.RelationRequirements) > sfMaxFacetItems {
		return model.NewError(model.ErrorInvalidInput, "too many relation requirements")
	}
	seenRel := make(map[string]struct{}, len(f.RelationRequirements))
	for _, rel := range f.RelationRequirements {
		if len(rel) == 0 || len(rel) > sfMaxFilterItemLen {
			return model.NewError(model.ErrorInvalidInput, "invalid relation requirement")
		}
		if _, dup := seenRel[rel]; dup {
			return model.NewError(model.ErrorInvalidInput, "duplicate relation requirement")
		}
		seenRel[rel] = struct{}{}
	}
	if err := sfValidateTemporalScope(f.TemporalMode, f.TemporalQualifiers, shape, f.TargetAnchors); err != nil {
		return err
	}
	return nil
}

func sfValidateTemporalScope(mode string, qualifiers []SearchTemporalQualifier, shape string, targets []string) error {
	if len(qualifiers) > 1 {
		return model.NewError(model.ErrorInvalidInput, "at most one temporal qualifier is allowed")
	}
	isOrderingShape := shape == "timeline" || shape == "latest" || shape == "temporal_comparison"
	if len(qualifiers) == 0 {
		switch mode {
		case "", "current", "any", "unknown":
		default:
			return model.NewError(model.ErrorInvalidInput, "temporal mode requires a matching qualifier")
		}
		if shape == "temporal_comparison" {
			return model.NewError(model.ErrorInvalidInput, "temporal_comparison requires order_by qualifier")
		}
		return nil
	}
	q := qualifiers[0]
	if q.Kind == "order_by" {
		if mode != "" && mode != "current" && mode != "any" {
			return model.NewError(model.ErrorInvalidInput, "invalid temporal mode for order_by")
		}
		switch q.Domain {
		case "event_time", "source_sequence", "validity_start", "supersession":
		default:
			return model.NewError(model.ErrorInvalidInput, "invalid time_domain for order_by")
		}
		if !isOrderingShape {
			return model.NewError(model.ErrorInvalidInput, "order_by requires timeline, latest, or temporal_comparison")
		}
		if shape == "temporal_comparison" && len(targets) != 2 {
			return model.NewError(model.ErrorInvalidInput, "temporal_comparison requires exactly two targets")
		}
		return nil
	}
	if shape == "temporal_comparison" {
		return model.NewError(model.ErrorInvalidInput, "temporal_comparison requires order_by qualifier")
	}
	switch {
	case mode == "as_of" && (q.Kind == "event_time_as_of" || q.Kind == "validity_as_of"):
		if q.AtUS == nil || *q.AtUS < 0 {
			return model.NewError(model.ErrorInvalidInput, "as_of_us must be non-negative")
		}
		return nil
	case mode == "before" && (q.Kind == "event_time_before" || q.Kind == "validity_starts_before"):
		if q.AtUS == nil || *q.AtUS < 0 {
			return model.NewError(model.ErrorInvalidInput, "until_us must be non-negative")
		}
		return nil
	case mode == "after" && (q.Kind == "event_time_after" || q.Kind == "validity_starts_after"):
		if q.AtUS == nil || *q.AtUS < 0 {
			return model.NewError(model.ErrorInvalidInput, "from_us must be non-negative")
		}
		return nil
	case mode == "interval" && (q.Kind == "event_time_interval" || q.Kind == "validity_interval"):
		if q.StartUS == nil || q.EndUS == nil || *q.StartUS < 0 || *q.EndUS <= *q.StartUS {
			return model.NewError(model.ErrorInvalidInput, "invalid temporal interval")
		}
		return nil
	case mode == "sequence" && q.Kind == "source_sequence_at_most":
		if _, err := model.ParseSourceObservationID(q.SourceRef); err != nil || q.Sequence == nil {
			return model.NewError(model.ErrorInvalidInput, "invalid sequence qualifier")
		}
		return nil
	default:
		return model.NewError(model.ErrorInvalidInput, "incompatible temporal mode and qualifier")
	}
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
	return govIsLowerHex(tok, sfCursorRawBytes*2)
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
