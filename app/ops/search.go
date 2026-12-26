package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/ipc"
	"evertrace/memory/llm"
	"evertrace/memory/search"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

const (
	sfMaxQueryBytes    = 8192
	sfMaxFilterItemLen = 512
	sfMaxFacetItems    = 32
	sfMaxLimit         = 32
	sfDefaultDeadline  = 15 * time.Second
	sfCursorDomain     = "evertrace_web_search_cursor_v1"
	sfCursorRawBytes   = 8 + 4 + 16
)

type ScopeSelectionKind string

const (
	ScopeSelectionAll        ScopeSelectionKind = "all"
	ScopeSelectionGlobal     ScopeSelectionKind = "global"
	ScopeSelectionUnassigned ScopeSelectionKind = "unassigned"
	ScopeSelectionTask       ScopeSelectionKind = "task"
	ScopeSelectionRepository ScopeSelectionKind = "repository"
	ScopeSelectionWorktree   ScopeSelectionKind = "worktree"
)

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

type ApplicabilityContextInput struct {
	Current  model.ConstraintState  `json:"current"`
	Previous *model.ConstraintState `json:"previous,omitempty"`
}

type SearchRecordStates struct {
	Publication          *string                    `json:"publication,omitempty"`
	Support              *string                    `json:"support,omitempty"`
	Authority            *model.AtomAuthority       `json:"authority,omitempty"`
	ApplicabilityContext *ApplicabilityContextInput `json:"applicability_context,omitempty"`
}

type SearchTemporalQualifier struct {
	Kind      string  `json:"kind"`
	Domain    string  `json:"domain,omitempty"`
	AtUS      *int64  `json:"at_us,omitempty"`
	StartUS   *int64  `json:"start_us,omitempty"`
	EndUS     *int64  `json:"end_us,omitempty"`
	SourceRef string  `json:"source_ref,omitempty"`
	Sequence  *uint64 `json:"sequence,omitempty"`
}

type HumanSearchFacets struct {
	Polarity             string                    `json:"polarity,omitempty"`
	TemporalMode         string                    `json:"temporal_mode,omitempty"`
	TemporalQualifiers   []SearchTemporalQualifier `json:"temporal_qualifiers,omitempty"`
	LifecycleBoundary    string                    `json:"lifecycle_boundary,omitempty"`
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

type HumanSearchPaging struct {
	Limit uint16  `json:"limit"`
	After *string `json:"after,omitempty"`
}

type HumanSearchRequest struct {
	Text      string               `json:"text"`
	Selection MemoryScopeSelection `json:"selection"`
	Facets    HumanSearchFacets    `json:"facets"`
	Limit     uint16               `json:"limit"`
	Paging    *HumanSearchPaging   `json:"paging,omitempty"`
}

type SearchCandidateVariant string

const (
	SearchVariantObject          SearchCandidateVariant = "object"
	SearchVariantEvidenceSurface SearchCandidateVariant = "evidence_surface"
)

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

type HumanSearchHit struct {
	CandidateID string                 `json:"candidate_id"`
	SourceRef   string                 `json:"source_ref"`
	RowVariant  SearchCandidateVariant `json:"row_variant"`
	ObjectKind  *string                `json:"object_kind,omitempty"`
	Currentness *string                `json:"currentness,omitempty"`
}

type RetrievalCompleteness string

const (
	RetrievalComplete   RetrievalCompleteness = "complete"
	RetrievalPartial    RetrievalCompleteness = "partial"
	RetrievalConflicted RetrievalCompleteness = "conflicted"
	RetrievalUnknown    RetrievalCompleteness = "unknown"
)

type HumanSearchResult struct {
	Layer                 string                 `json:"layer"`
	ProjectionFrontier    uint64                 `json:"projection_frontier"`
	AuthoritativeFrontier uint64                 `json:"authoritative_frontier"`
	Candidates            []HumanSearchCandidate `json:"candidates"`
	Completeness          RetrievalCompleteness  `json:"completeness"`
	DegradedReasons       []string               `json:"degraded_reasons"`
	OmittedRefs           []string               `json:"omitted_refs"`
}

type HumanSearchHitPage struct {
	Selection         MemoryScopeSelection `json:"selection"`
	DataIdentity      ipc.ReadDataIdentity `json:"data_identity"`
	ProjectionVersion uint64               `json:"projection_version"`
	NextCursor        *string              `json:"next_cursor"`
}

type HumanSearchPage struct {
	Result    HumanSearchResult   `json:"result"`
	HitWindow []HumanSearchHit    `json:"hit_window"`
	HitPage   *HumanSearchHitPage `json:"hit_page"`
}

func (p *HumanSearchPage) CursorConflictFrontier() (uint64, bool) {
	if p == nil || p.Result.Completeness != RetrievalUnknown {
		return 0, false
	}
	if slices.Contains(p.Result.DegradedReasons, "search_cursor_conflict") {
		return p.Result.AuthoritativeFrontier, true
	}
	return 0, false
}

type SearchBackendRequest struct {
	ProtectedQuery           string
	Selection                MemoryScopeSelection
	Facets                   HumanSearchFacets
	Frontier                 uint64
	Limit                    int
	SuppressedRefHashes      []string
	AllowedStateRevisions    map[string]struct{}
	AllowedTemporalRevisions map[string]struct{}
	GlobalOnly               bool
}

type SearchBackendResult struct {
	Layer              string
	ProjectionFrontier uint64
	Candidates         []HumanSearchCandidate
	Completeness       RetrievalCompleteness
	DegradedReasons    []string
	OmittedRefs        []string
}

type SearchBackend interface {
	Search(ctx context.Context, req SearchBackendRequest) (*SearchBackendResult, error)
}

type HybridSearchBackendOptions struct {
	ConfigProvider  func() config.Config
	EmbeddingClient llm.EmbeddingClient
	Vitality        search.VitalityOverlay
	Clock           func() time.Time
}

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

// RerankFunc reorders post-authorization, secret-redacted candidates;
// Service.Search strips unauthorized inputs beforehand and rejects any injected IDs afterward.
type RerankFunc func(ctx context.Context, protectedQuery string, authorized []HumanSearchCandidate) ([]HumanSearchCandidate, error)

func (s *Service) Search(ctx context.Context, req HumanSearchRequest) (*HumanSearchPage, error) {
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

	deviceKey := opsLoadDeviceKey(s.store.DataDir())
	prepared, prepErr := search.PrepareProtectedQuery(req.Text, sfToSearchFacets(req.Facets), deviceKey)
	if prepErr != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid search query or protected facet")
	}
	protectedQuery := prepared.Text
	queryRedacted := protectedQuery != req.Text
	protectedFacets := sfApplyPreparedFacets(req.Facets, prepared.Facets)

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

	if protectedFacets.Polarity == "negative" && len(protectedFacets.ExplicitExclusions) == 0 {
		return sfEmptyPage(frontier, RetrievalUnknown, []string{"query_polarity_unverified"}), nil
	}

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

	if req.Selection.Kind == ScopeSelectionRepository && req.Selection.RepositoryID != nil {
		blocked, err := s.assessBlockedRepositories(ctx, []model.RepositoryID{*req.Selection.RepositoryID})
		if err != nil {
			return nil, err
		}
		if len(blocked) > 0 {
			return sfEmptyPage(frontier, RetrievalUnknown, []string{"source_read_restricted"}), nil
		}
	}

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
	for _, orig := range redactedInput {
		if _, ok := seen[orig.CandidateID]; !ok {
			out = append(out, orig)
		}
	}
	return out
}

func (s *Service) sfFilterAuthorizedCandidates(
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

func (s *Service) sfResolveStateRevisions(ctx context.Context, states *SearchRecordStates) (map[string]struct{}, error) {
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
