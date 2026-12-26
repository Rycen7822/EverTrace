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
	"evertrace/internal/config"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/search"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

const (
	sfMaxQueryBytes    = 8192
	sfMaxFilterItemLen = 512
	sfMaxFacetItems    = 32
	sfMaxLimit         = 32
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

// SearchBackendRequest is passed to a pluggable SearchBackend (backed by
// internal/search by default, or overridden with live embedding/vitality wiring
// in daemon or test stubs).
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

// SearchBackend is the pluggable retrieval backend interface used by OpsService.Search.
type SearchBackend interface {
	Search(ctx context.Context, req SearchBackendRequest) (*SearchBackendResult, error)
}

// HybridSearchBackendOptions configures the production hybrid SearchBackend
// backed by internal/search (Exact + FTS5 + SQ8 Vector RRF + vitality fade +
// 2-hop relation expansion + temporal/validity/sequence + state revisions).
type HybridSearchBackendOptions struct {
	ConfigProvider  func() config.Config
	EmbeddingClient llm.EmbeddingClient
	Vitality        search.VitalityOverlay
	Clock           func() time.Time
}

// NewHybridSearchBackend constructs a SearchBackend backed by internal/search.HumanRetriever.
func NewHybridSearchBackend(st *store.Store, opts HybridSearchBackendOptions) SearchBackend {
	var clk search.Clock
	if opts.Clock != nil {
		clk = sfFuncClock{fn: opts.Clock}
	}
	return &sfHybridSearchBackend{
		retriever: search.NewHumanRetriever(search.HumanSearchOptions{
			Store:           st,
			ConfigProvider:  opts.ConfigProvider,
			EmbeddingClient: opts.EmbeddingClient,
			Vitality:        opts.Vitality,
			Clock:           clk,
		}),
	}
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

	// Step 2: Redact secrets from query text and facet literals before any backend or reranker sees them.
	deviceKey := opsLoadDeviceKey(s.store.DataDir())
	prepared, prepErr := search.PrepareProtectedQuery(req.Text, sfToSearchFacets(req.Facets), deviceKey)
	if prepErr != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid search query or protected facet")
	}
	protectedQuery := prepared.Text
	queryRedacted := protectedQuery != req.Text
	protectedFacets := sfApplyPreparedFacets(req.Facets, prepared.Facets)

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
	if protectedFacets.Polarity == "negative" && len(protectedFacets.ExplicitExclusions) == 0 {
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
	if protectedFacets.RecordStates != nil {
		var err error
		allowedStateRevs, err = s.sfResolveStateRevisions(ctx, protectedFacets.RecordStates)
		if err != nil {
			return nil, err
		}
	}
	allowedTemporalRevs, err := s.sfResolveTemporalRevisions(ctx, protectedFacets.TemporalQualifiers)
	if err != nil {
		return nil, err
	}

	// Step 6: Execute retrieval via pluggable backend (defaulting to internal/search hybrid engine).
	s.mu.RLock()
	backend := s.searchBackend
	rerankFn := s.rerankFunc
	s.mu.RUnlock()
	if backend == nil {
		backend = s.defaultSearch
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
		Facets:                   protectedFacets,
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
	if len(prepared.ProtectedFacets) > 0 {
		degradedSet["protected_facet_unverifiable"] = struct{}{}
		if completeness == RetrievalComplete {
			completeness = RetrievalPartial
		}
	}

	// Step 7: FAIL-CLOSED AUTHORIZATION GATE (strictly BEFORE rerank!).
	authorized := make([]HumanSearchCandidate, 0, len(bRes.Candidates))
	if len(bRes.Candidates) > 0 {
		var anyRestricted bool
		authorized, anyRestricted, err = s.sfFilterAuthorizedCandidates(
			ctx, bRes.Candidates, allowedStateRevs, allowedTemporalRevs, protectedFacets.TemporalQualifiers, tombstones,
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

	// Step 8: STRICTLY POST-AUTHORIZATION RERANKING / EXPLICIT TEMPORAL ORDERING.
	if len(authorized) > 0 {
		if sfHasOrderByQualifier(protectedFacets.TemporalQualifiers) {
			authorized = sfRedactCandidates(authorized, deviceKey)
			if len(authorized) > 1 {
				authorized = s.sfApplyTemporalOrdering(ctx, authorized, protectedFacets)
			}
		} else if rerankFn != nil {
			authorized = sfRunPostAuthRerank(ctx, rerankFn, protectedQuery, authorized, deviceKey)
		}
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

func sfRedactCandidates(authorized []HumanSearchCandidate, deviceKey *security.DeviceKey) []HumanSearchCandidate {
	out := make([]HumanSearchCandidate, len(authorized))
	for i, c := range authorized {
		cp := c
		cp.Text = string(security.Protect([]byte(c.Text), deviceKey).Protected)
		out[i] = cp
	}
	return out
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
	redactedInput := sfRedactCandidates(authorized, deviceKey)
	byID := make(map[string]HumanSearchCandidate, len(redactedInput))
	for _, cp := range redactedInput {
		byID[cp.CandidateID] = cp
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
		var allWts, allTasks []string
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
			meta, err := sfInspectCandidateInStore(rx, cand, tombstones)
			if err != nil {
				return err
			}
			metas[i] = meta
			if meta.found {
				allWts = append(allWts, meta.wtIDs...)
				allTasks = append(allTasks, meta.taskIDs...)
			}
		}

		wtReposByID, err := rx.ResolveWorktreeReposBatch(ctx, allWts)
		if err != nil {
			return err
		}
		taskClosures, err := rx.ResolveTaskScopeClosures(ctx, allTasks)
		if err != nil {
			return err
		}
		hasPurged := len(tombstones.purgedRepos) > 0

		for i := range metas {
			if !metas[i].found {
				continue
			}
			repoStrSet := make(map[string]struct{}, len(metas[i].rawRepos))
			for _, rs := range metas[i].rawRepos {
				repoStrSet[rs] = struct{}{}
			}
			for _, wt := range metas[i].wtIDs {
				for _, wr := range wtReposByID[wt] {
					repoStrSet[wr] = struct{}{}
				}
			}
			unresolvedBlocked := false
			for _, tid := range metas[i].taskIDs {
				cl := taskClosures[tid]
				if hasPurged && len(cl.StrictUnresolvedWorktrees) > 0 {
					unresolvedBlocked = true
					break
				}
				for _, tr := range cl.Repos {
					repoStrSet[tr] = struct{}{}
				}
			}
			if unresolvedBlocked {
				metas[i].found = false
				continue
			}
			repoIDs := make([]model.RepositoryID, 0, len(repoStrSet))
			parseFailed := false
			for rs := range repoStrSet {
				rid, parseErr := model.ParseRepositoryID(rs)
				if parseErr != nil {
					parseFailed = true
					break
				}
				repoIDs = append(repoIDs, rid)
			}
			if parseFailed {
				metas[i].found = false
				continue
			}
			slices.Sort(repoIDs)
			metas[i].repoIDs = repoIDs
			for _, rid := range repoIDs {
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
	rawRepos   []string
	wtIDs      []string
	taskIDs    []string
	repoIDs    []model.RepositoryID
}

// sfInspectCandidateInStore verifies the candidate exists in the authoritative
// store tables (fail-closed), checks object_deletions and suppression_hashes,
// and collects its direct repo, worktree, and task scope refs for batched
// store.ResolveWorktreeReposBatch / store.ResolveTaskScopeClosures resolution.
func sfInspectCandidateInStore(
	rx *store.ReadTx,
	cand HumanSearchCandidate,
	tombstones *govTombstoneSets,
) (sfCandidateAuthInfo, error) {
	var out sfCandidateAuthInfo

	var obj expObject
	if cand.RowVariant == SearchVariantEvidenceSurface {
		var ok bool
		var err error
		obj, ok, err = expQuerySourceRecord(rx, cand.SourceRef)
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
		obj, err = expLookupAnyObject(rx, targetRef)
		if err != nil && cand.SourceRef != "" && cand.SourceRef != targetRef {
			obj, err = expLookupAnyObject(rx, cand.SourceRef)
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
		suppHits, err := opsQueryStrings(rx.Conn(), `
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
	appendOpt := func(dst *[]string, v *string) {
		if v != nil && *v != "" {
			*dst = append(*dst, *v)
		}
	}
	appendOpt(&out.rawRepos, cand.RepositoryID)
	appendOpt(&out.rawRepos, obj.RepositoryID)
	appendOpt(&out.wtIDs, obj.WorktreeID)
	appendOpt(&out.wtIDs, cand.WorktreeID)
	appendOpt(&out.taskIDs, obj.TaskID)
	appendOpt(&out.taskIDs, cand.TaskID)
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

// ---- Hybrid internal/search Backend Adapter ----

type sfFuncClock struct {
	fn func() time.Time
}

func (c sfFuncClock) Now() time.Time {
	if c.fn == nil {
		return time.Now()
	}
	return c.fn()
}

func (c sfFuncClock) NowUS() int64 {
	return c.Now().UnixMicro()
}

type sfHybridSearchBackend struct {
	retriever *search.HumanRetriever
}

func (b *sfHybridSearchBackend) Search(ctx context.Context, req SearchBackendRequest) (*SearchBackendResult, error) {
	if req.AllowedTemporalRevisions != nil && len(req.AllowedTemporalRevisions) == 0 {
		return &SearchBackendResult{
			Layer:              "A",
			ProjectionFrontier: req.Frontier,
			Candidates:         []HumanSearchCandidate{},
			Completeness:       RetrievalComplete,
		}, nil
	}

	var (
		taskID *model.TaskID
		repoID *model.RepositoryID
		wtID   *model.WorktreeID
	)
	switch req.Selection.Kind {
	case ScopeSelectionTask:
		taskID = req.Selection.TaskID
	case ScopeSelectionRepository:
		repoID = req.Selection.RepositoryID
	case ScopeSelectionWorktree:
		wtID = req.Selection.WorktreeID
	}

	engRes, err := b.retriever.Retrieve(ctx, search.HumanSearchInput{
		ProtectedQuery:      req.ProtectedQuery,
		Facets:              sfToSearchFacets(req.Facets),
		TaskID:              taskID,
		RepositoryID:        repoID,
		WorktreeID:          wtID,
		GlobalOnly:          req.GlobalOnly || req.Selection.Kind == ScopeSelectionGlobal,
		Limit:               req.Limit,
		SuppressedRefHashes: req.SuppressedRefHashes,
		StateRevisions:      req.AllowedStateRevisions,
	})
	if err != nil {
		return nil, err
	}
	return sfConvertEngineResult(engRes, req.Frontier), nil
}

func sfToSearchFacets(f HumanSearchFacets) search.QueryFacetSet {
	out := search.QueryFacetSet{
		StatementRole:        search.StatementUnknown,
		ParseStatus:          search.FacetParseComplete,
		Polarity:             search.PolarityPositive,
		TemporalMode:         search.TemporalAny,
		LifecycleBoundary:    search.LifecycleAny,
		TargetAnchors:        append([]string(nil), f.TargetAnchors...),
		ExactIdentifiers:     append([]string(nil), f.ExactIdentifiers...),
		ConditionLiterals:    append([]string(nil), f.ConditionLiterals...),
		RelationRequirements: append([]string(nil), f.RelationRequirements...),
		ExplicitExclusions:   append([]string(nil), f.ExplicitExclusions...),
	}
	if f.Polarity == "negative" {
		out.Polarity = search.PolarityNegative
	}
	if f.TemporalMode != "" {
		out.TemporalMode = search.TemporalMode(f.TemporalMode)
	}
	if f.LifecycleBoundary != "" {
		out.LifecycleBoundary = search.LifecycleBoundary(f.LifecycleBoundary)
	}
	if f.StatementRole != "" {
		out.StatementRole = search.StatementRole(f.StatementRole)
	}
	if f.ObjectKind != nil {
		out.ObjectKind = *f.ObjectKind
	}
	if f.SourceBoundary != nil && *f.SourceBoundary != "" {
		sb := search.SourceBoundary(*f.SourceBoundary)
		out.SourceBoundary = &sb
	}
	if f.CaptureCompleteness != nil && *f.CaptureCompleteness != "" {
		cc := model.CaptureCompleteness(*f.CaptureCompleteness)
		out.CaptureCompleteness = &cc
	}
	if f.AnswerShape != nil && *f.AnswerShape != "" {
		sh := search.AnswerShape(*f.AnswerShape)
		out.AnswerShape = &sh
	}
	if f.CountUnit != nil && *f.CountUnit != "" {
		out.QuantityConstraints = append(out.QuantityConstraints, search.QuantityConstraint{
			Kind: search.QuantityDistinctCount,
			Unit: search.CountUnit(*f.CountUnit),
		})
	}
	if len(f.TemporalQualifiers) > 0 {
		out.TemporalQualifiers = make([]search.TemporalQualifier, 0, len(f.TemporalQualifiers))
		for _, q := range f.TemporalQualifiers {
			sq := search.TemporalQualifier{
				Kind:      search.TemporalQualifierKind(q.Kind),
				Domain:    search.TemporalOrdering(q.Domain),
				SourceRef: model.SourceObservationID(q.SourceRef),
			}
			if q.AtUS != nil {
				sq.AtUS = *q.AtUS
			}
			if q.StartUS != nil {
				sq.StartUS = *q.StartUS
			}
			if q.EndUS != nil {
				sq.EndUS = *q.EndUS
			}
			if q.Sequence != nil {
				sq.Sequence = *q.Sequence
			}
			out.TemporalQualifiers = append(out.TemporalQualifiers, sq)
		}
	}
	if f.RecordStates != nil {
		rs := &search.RecordStateFilter{}
		if f.RecordStates.ApplicabilityContext != nil {
			appCtx := &search.SearchApplicabilityContext{
				Current: f.RecordStates.ApplicabilityContext.Current,
			}
			if f.RecordStates.ApplicabilityContext.Previous != nil {
				prev := *f.RecordStates.ApplicabilityContext.Previous
				appCtx.Previous = &prev
			}
			rs.ApplicabilityContext = appCtx
		}
		out.RecordStates = rs
	}
	return out
}

func sfApplyPreparedFacets(orig HumanSearchFacets, prepared search.QueryFacetSet) HumanSearchFacets {
	out := orig
	out.ExactIdentifiers = append([]string(nil), prepared.ExactIdentifiers...)
	out.ConditionLiterals = append([]string(nil), prepared.ConditionLiterals...)
	out.ExplicitExclusions = append([]string(nil), prepared.ExplicitExclusions...)
	out.RelationRequirements = append([]string(nil), prepared.RelationRequirements...)
	return out
}

func sfConvertEngineResult(engRes *search.EngineResult, fallbackFrontier uint64) *SearchBackendResult {
	if engRes == nil {
		return &SearchBackendResult{
			Layer:              "A",
			ProjectionFrontier: fallbackFrontier,
			Candidates:         []HumanSearchCandidate{},
			Completeness:       RetrievalComplete,
		}
	}
	projFrontier := fallbackFrontier
	if engRes.ProjectionFrontier > 0 {
		projFrontier = uint64(engRes.ProjectionFrontier)
	}
	degraded := make([]string, 0, len(engRes.DegradedReasons))
	for r := range engRes.DegradedReasons {
		if r != "" {
			degraded = append(degraded, r)
		}
	}
	sort.Strings(degraded)

	omitted := make([]string, 0, len(engRes.OmittedRefs))
	for ref := range engRes.OmittedRefs {
		if ref != "" {
			omitted = append(omitted, ref)
		}
	}
	sort.Strings(omitted)

	cands := make([]HumanSearchCandidate, 0, len(engRes.Candidates))
	total := len(engRes.Candidates)
	for i, c := range engRes.Candidates {
		variant := SearchVariantObject
		if c.RowVariant == search.CandidateEvidenceSurface {
			variant = SearchVariantEvidenceSurface
		}
		var curPtr *string
		if c.Currentness != nil {
			v := string(*c.Currentness)
			curPtr = &v
		}
		origins := make([]string, 0, len(c.RetrievalOrigins))
		for o := range c.RetrievalOrigins {
			if o != "" {
				origins = append(origins, o)
			}
		}
		sort.Strings(origins)
		var srcSeq int64
		if c.SourceSequence != nil {
			srcSeq = *c.SourceSequence
		}
		instAuth := c.InstructionAuthority
		if instAuth == "" {
			instAuth = string(model.InstructionAuthorityNone)
		}
		cands = append(cands, HumanSearchCandidate{
			CandidateID:          c.CandidateID,
			SourceRef:            c.SourceRef,
			RowVariant:           variant,
			Currentness:          curPtr,
			ObjectKind:           sfOptStr(c.ObjectKind),
			Text:                 c.Text,
			SourceRole:           sfOptStr(c.SourceRole),
			ContentTrust:         sfOptStr(c.ContentTrust),
			CaptureCompleteness:  sfOptStr(c.CaptureCompleteness),
			RetrievalOrigins:     origins,
			InstructionAuthority: instAuth,
			Score:                float64(total - i),
			RepositoryID:         sfOptStr(c.RepositoryID),
			WorktreeID:           sfOptStr(c.WorktreeID),
			TaskID:               sfOptStr(c.TaskID),
			SuppressionRefHash:   sfOptStr(c.SuppressionRefHash),
			EventTimeUS:          c.EventTimeUS,
			RecordedAtUS:         c.RecordedAtUS,
			SourceSequence:       srcSeq,
			TimeDomain:           c.TimeDomain,
		})
	}

	comp := RetrievalComplete
	switch engRes.Completeness {
	case search.CompletenessPartial:
		comp = RetrievalPartial
	case search.CompletenessConflicted:
		comp = RetrievalConflicted
	case search.CompletenessUnknown:
		comp = RetrievalUnknown
	}
	layer := engRes.Layer
	if layer == "" {
		layer = "A"
	}
	return &SearchBackendResult{
		Layer:              layer,
		ProjectionFrontier: projFrontier,
		Candidates:         cands,
		Completeness:       comp,
		DegradedReasons:    degraded,
		OmittedRefs:        omitted,
	}
}

func sfOptStr(v string) *string {
	if v == "" {
		return nil
	}
	cp := v
	return &cp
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
