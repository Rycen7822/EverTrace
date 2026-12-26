package ops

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

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/ipc"
	"evertrace/memory/llm"
	"evertrace/memory/search"
	"evertrace/storage/sqlite"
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
	case ScopeSelectionRepository:
		if s.RepositoryID == nil || s.RepositoryID.Validate() != nil {
			return model.NewError(model.ErrorInvalidInput, "invalid repository_id selection")
		}
	case ScopeSelectionWorktree:
		if s.WorktreeID == nil || s.WorktreeID.Validate() != nil {
			return model.NewError(model.ErrorInvalidInput, "invalid worktree_id selection")
		}
	default:
		return model.NewError(model.ErrorInvalidInput, "unknown scope selection kind")
	}
	return nil
}

type ApplicabilityContextInput = search.SearchApplicabilityContext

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

type SearchCandidateVariant = search.SearchCandidateVariant

const (
	SearchVariantObject          = search.CandidateObject
	SearchVariantEvidenceSurface = search.CandidateEvidenceSurface
)

type RetrievalCompleteness = search.RetrievalCompleteness

const (
	RetrievalComplete   = search.CompletenessComplete
	RetrievalPartial    = search.CompletenessPartial
	RetrievalConflicted = search.CompletenessConflicted
	RetrievalUnknown    = search.CompletenessUnknown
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
}

type HumanSearchHit struct {
	CandidateID string                 `json:"candidate_id"`
	SourceRef   string                 `json:"source_ref"`
	RowVariant  SearchCandidateVariant `json:"row_variant"`
	ObjectKind  *string                `json:"object_kind,omitempty"`
	Currentness *string                `json:"currentness,omitempty"`
}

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
	if p == nil || p.Result.Completeness != RetrievalUnknown || !slices.Contains(p.Result.DegradedReasons, "search_cursor_conflict") {
		return 0, false
	}
	return p.Result.AuthoritativeFrontier, true
}

type HybridSearchBackendOptions struct {
	ConfigProvider  func() config.Config
	EmbeddingClient llm.EmbeddingClient
	Clock           func() time.Time
}

func NewHybridSearchBackend(st *store.Store, opts HybridSearchBackendOptions) *search.HumanRetriever {
	var clk search.Clock
	if opts.Clock != nil {
		clk = llm.FuncClock(opts.Clock)
	}
	return search.NewHumanRetriever(search.HumanSearchOptions{
		Store:           st,
		ConfigProvider:  opts.ConfigProvider,
		EmbeddingClient: opts.EmbeddingClient,
		Clock:           clk,
	})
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
	prepared, err := search.PrepareProtectedQuery(req.Text, sfToSearchFacets(req.Facets), deviceKey)
	if err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid search query or protected facet")
	}

	var (
		frontier       uint64
		dataIdentity   ipc.ReadDataIdentity
		suppressedList []string
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = opsUint64(meta.SeqCounter)
		if dataIdentity, err = s.readDataIdentity(meta); err != nil {
			return err
		}
		supps, err := rx.ListSuppressionHashes()
		if err != nil {
			return err
		}
		for _, sh := range supps {
			suppressedList = append(suppressedList, sh.RefHash)
		}
		return nil
	}); err != nil {
		return nil, opsMapStoreErr(err)
	}

	if req.Facets.Polarity == "negative" && len(prepared.Facets.ExplicitExclusions) == 0 {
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
	if req.Facets.RecordStates != nil {
		if allowedStateRevs, err = s.sfResolveStateRevisions(ctx, req.Facets.RecordStates); err != nil {
			return nil, err
		}
	}

	s.mu.RLock()
	retriever, rerankFn := s.retriever, s.rerankFunc
	s.mu.RUnlock()

	maxHits := min(max(int(req.Limit), 1), sfMaxLimit)
	in := search.HumanSearchInput{
		ProtectedQuery:      prepared.Text,
		Facets:              prepared.Facets,
		GlobalOnly:          req.Selection.Kind == ScopeSelectionGlobal,
		Limit:               maxHits,
		SuppressedRefHashes: suppressedList,
		StateRevisions:      allowedStateRevs,
	}
	switch req.Selection.Kind {
	case ScopeSelectionTask:
		in.TaskID = req.Selection.TaskID
	case ScopeSelectionRepository:
		in.RepositoryID = req.Selection.RepositoryID
	case ScopeSelectionWorktree:
		in.WorktreeID = req.Selection.WorktreeID
	}

	engRes, err := retriever.Retrieve(ctx, in)
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	if engRes == nil {
		engRes = &search.EngineResult{Layer: "A", ProjectionFrontier: int64(frontier), Completeness: RetrievalComplete}
	}

	degradedSet := make(map[string]struct{}, len(engRes.DegradedReasons)+2)
	for r := range engRes.DegradedReasons {
		if r != "" {
			degradedSet[r] = struct{}{}
		}
	}
	if prepared.Text != req.Text {
		degradedSet["query_redacted"] = struct{}{}
	}
	completeness := engRes.Completeness
	if completeness == "" {
		completeness = RetrievalComplete
	}
	if len(prepared.ProtectedFacets) > 0 {
		degradedSet["protected_facet_unverifiable"] = struct{}{}
		if completeness == RetrievalComplete {
			completeness = RetrievalPartial
		}
	}

	authorized, anyRestricted, err := s.sfFilterAuthorizedCandidates(ctx, engRes.Candidates)
	if err != nil {
		return nil, err
	}
	if anyRestricted {
		degradedSet["source_read_restricted"] = struct{}{}
		if completeness == RetrievalComplete {
			completeness = RetrievalPartial
		}
	}

	if len(authorized) > 0 {
		if len(req.Facets.TemporalQualifiers) == 1 && req.Facets.TemporalQualifiers[0].Kind == "order_by" {
			authorized = sfRedactCandidates(authorized, deviceKey)
		} else if rerankFn != nil {
			authorized = sfRunPostAuthRerank(ctx, rerankFn, prepared.Text, authorized, deviceKey)
		}
	}

	allHits := make([]HumanSearchHit, len(authorized))
	for i, c := range authorized {
		allHits[i] = HumanSearchHit{
			CandidateID: c.CandidateID, SourceRef: c.SourceRef, RowVariant: c.RowVariant,
			ObjectKind: c.ObjectKind, Currentness: c.Currentness,
		}
	}
	pageSize := maxHits
	if req.Paging != nil && req.Paging.Limit > 0 {
		pageSize = min(int(req.Paging.Limit), sfMaxLimit)
	}
	start := min(pageOffset, len(allHits))
	end := min(start+pageSize, len(allHits))
	var nextCursor *string
	if end < len(allHits) {
		nextCursor = opsPtr(sfEncodeCursor(frontier, uint32(end), bindingHash))
	}

	layer := engRes.Layer
	if layer == "" {
		layer = "A"
	}
	projFrontier := frontier
	if engRes.ProjectionFrontier > 0 {
		projFrontier = uint64(engRes.ProjectionFrontier)
	}

	return &HumanSearchPage{
		Result: HumanSearchResult{
			Layer:                 layer,
			ProjectionFrontier:    projFrontier,
			AuthoritativeFrontier: frontier,
			Candidates:            authorized,
			Completeness:          completeness,
			DegradedReasons:       sfSortedKeys(degradedSet),
			OmittedRefs:           sfSortedKeys(engRes.OmittedRefs),
		},
		HitWindow: append([]HumanSearchHit(nil), allHits[start:end]...),
		HitPage: &HumanSearchHitPage{
			Selection:         req.Selection,
			DataIdentity:      dataIdentity,
			ProjectionVersion: max(projFrontier, uint64(1)),
			NextCursor:        nextCursor,
		},
	}, nil
}

func (s *Service) sfFilterAuthorizedCandidates(
	ctx context.Context,
	candidates []search.SearchCandidate,
) ([]HumanSearchCandidate, bool, error) {
	if len(candidates) == 0 {
		return []HumanSearchCandidate{}, false, nil
	}
	var (
		closures   []search.ScopeClosure
		restricted = make([]bool, len(candidates))
		repoSet    = make(map[model.RepositoryID]struct{})
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		if closures, err = search.ResolveCandidateClosures(ctx, rx, candidates); err != nil {
			return err
		}
		suppSnap, err := search.LoadCurrentSuppression(rx)
		if err != nil {
			return err
		}
		nPurged, err := opsQuerySingleInt64(rx.Conn(), `SELECT EXISTS (SELECT 1 FROM scope_purges)`)
		if err != nil {
			return err
		}
		hasPurged := nPurged != 0

		for i, c := range candidates {
			if _, sup := suppSnap.RefHashes[c.SuppressionRefHash]; c.SuppressionRefHash != "" && sup {
				restricted[i] = true
				continue
			}
			if kind := sfDeletionTargetKind(c.ObjectKind); kind != "" {
				if del, err := store.IsObjectDeleted(rx, kind, c.SourceRef); err != nil {
					return err
				} else if del {
					restricted[i] = true
					continue
				}
			}
			if c.RowVariant != SearchVariantEvidenceSurface && len(suppSnap.RefHashes) > 0 {
				hits, err := opsQueryStrings(rx.Conn(), `
					SELECT DISTINCT sr.suppression_ref_hash FROM relations rel
					JOIN source_records sr ON sr.source_observation_id = rel.target_id
					WHERE rel.relation_kind = 'atom_from_source_observation'
					  AND rel.source_id IN (?, ?) AND sr.suppression_ref_hash IS NOT NULL
				`, c.CandidateID, c.SourceRef)
				if err != nil {
					return err
				}
				for _, h := range hits {
					if _, sup := suppSnap.RefHashes[h]; sup {
						restricted[i] = true
						break
					}
				}
				if restricted[i] {
					continue
				}
			}
			if closures[i].InvalidRepo || (hasPurged && closures[i].HasUnresolvedWorktree) {
				restricted[i] = true
				continue
			}
			for rid := range closures[i].AllRepos {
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
	slices.Sort(allRepos)
	blockedRepos, err := s.assessBlockedRepositories(ctx, allRepos)
	if err != nil {
		return nil, false, err
	}

	authorized := make([]HumanSearchCandidate, 0, len(candidates))
	anyRestricted := false
	for i, c := range candidates {
		blocked := restricted[i]
		for rid := range closures[i].AllRepos {
			if _, ok := blockedRepos[rid]; ok {
				blocked = true
				break
			}
		}
		if blocked {
			anyRestricted = true
			continue
		}
		var curPtr *string
		if c.Currentness != nil {
			curPtr = opsPtr(string(*c.Currentness))
		}
		instAuth := c.InstructionAuthority
		if instAuth == "" {
			instAuth = string(model.InstructionAuthorityNone)
		}
		authorized = append(authorized, HumanSearchCandidate{
			CandidateID: c.CandidateID, SourceRef: c.SourceRef, RowVariant: c.RowVariant,
			Currentness: curPtr, ObjectKind: sfOptStr(c.ObjectKind), Text: c.Text,
			SourceRole: sfOptStr(c.SourceRole), ContentTrust: sfOptStr(c.ContentTrust),
			CaptureCompleteness: sfOptStr(c.CaptureCompleteness),
			RetrievalOrigins:    sfSortedKeys(c.RetrievalOrigins), InstructionAuthority: instAuth,
		})
	}
	return authorized, anyRestricted, nil
}

func sfDeletionTargetKind(objectKind string) string {
	switch objectKind {
	case "atom", "atom_revision":
		return "atom"
	case "procedure", "procedure_revision":
		return "procedure"
	case "core_membership":
		return "core_membership"
	default:
		return ""
	}
}

func sfToSearchFacets(f HumanSearchFacets) search.QueryFacetSet {
	out := search.QueryFacetSet{
		StatementRole:        search.StatementUnknown,
		ParseStatus:          search.FacetParseComplete,
		Polarity:             search.PolarityPositive,
		TemporalMode:         search.TemporalAny,
		LifecycleBoundary:    search.LifecycleAny,
		TargetAnchors:        slices.Clone(f.TargetAnchors),
		ExactIdentifiers:     slices.Clone(f.ExactIdentifiers),
		ConditionLiterals:    slices.Clone(f.ConditionLiterals),
		RelationRequirements: slices.Clone(f.RelationRequirements),
		ExplicitExclusions:   slices.Clone(f.ExplicitExclusions),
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
		out.SourceBoundary = opsPtr(search.SourceBoundary(*f.SourceBoundary))
	}
	if f.CaptureCompleteness != nil && *f.CaptureCompleteness != "" {
		out.CaptureCompleteness = opsPtr(model.CaptureCompleteness(*f.CaptureCompleteness))
	}
	if f.AnswerShape != nil && *f.AnswerShape != "" {
		out.AnswerShape = opsPtr(search.AnswerShape(*f.AnswerShape))
	}
	if f.CountUnit != nil && *f.CountUnit != "" {
		out.QuantityConstraints = append(out.QuantityConstraints, search.QuantityConstraint{
			Kind: search.QuantityDistinctCount, Unit: search.CountUnit(*f.CountUnit),
		})
	}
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
	if f.RecordStates != nil {
		rs := &search.RecordStateFilter{}
		if f.RecordStates.ApplicabilityContext != nil {
			cp := *f.RecordStates.ApplicabilityContext
			if cp.Previous != nil {
				cp.Previous = opsPtr(*cp.Previous)
			}
			rs.ApplicabilityContext = &cp
		}
		out.RecordStates = rs
	}
	return out
}

func sfRedactCandidates(authorized []HumanSearchCandidate, deviceKey *security.DeviceKey) []HumanSearchCandidate {
	out := make([]HumanSearchCandidate, len(authorized))
	for i, c := range authorized {
		c.Text = string(security.Protect([]byte(c.Text), deviceKey).Protected)
		out[i] = c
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
	redacted := sfRedactCandidates(authorized, deviceKey)
	byID := make(map[string]HumanSearchCandidate, len(redacted))
	for _, cp := range redacted {
		byID[cp.CandidateID] = cp
	}
	reranked, err := rerankFn(ctx, protectedQuery, redacted)
	if err != nil || len(reranked) == 0 {
		return redacted
	}
	out := make([]HumanSearchCandidate, 0, len(redacted))
	seen := make(map[string]struct{}, len(redacted))
	for _, rc := range reranked {
		if orig, ok := byID[rc.CandidateID]; ok {
			if _, dup := seen[rc.CandidateID]; !dup {
				seen[rc.CandidateID] = struct{}{}
				out = append(out, orig)
			}
		}
	}
	for _, orig := range redacted {
		if _, ok := seen[orig.CandidateID]; !ok {
			out = append(out, orig)
		}
	}
	return out
}

func (s *Service) sfResolveStateRevisions(ctx context.Context, states *SearchRecordStates) (map[string]struct{}, error) {
	if states.ApplicabilityContext != nil {
		if err := states.ApplicabilityContext.Current.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid applicability current context")
		}
		if states.ApplicabilityContext.Previous != nil && states.ApplicabilityContext.Previous.Validate() != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid applicability previous context")
		}
	}
	matched := make(map[string]struct{})
	scanTable := func(conn *sqlite3.Conn, query string, wantCol1 *string, appMatch func(string) bool) error {
		return sqlite.ForEach(conn, query, func(stmt *sqlite3.Stmt) error {
			if wantCol1 != nil && stmt.ColumnText(1) != *wantCol1 {
				return nil
			}
			if states.Support != nil {
				if sup := sqlite.ScanNullText(stmt, 2); sup == nil || *sup != *states.Support {
					return nil
				}
			}
			if states.ApplicabilityContext != nil && !appMatch(stmt.ColumnText(3)) {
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
				wantAuth = opsPtr(string(*states.Authority))
			}
			if err := scanTable(
				rx.Conn(),
				`SELECT revision_id, authority, support_state, payload_json FROM atoms WHERE is_current = 1`,
				wantAuth,
				func(pj string) bool {
					var raw struct {
						ApplicabilityExpr *model.ApplicabilityExpr `json:"applicability_expr"`
					}
					return json.Unmarshal([]byte(pj), &raw) == nil && raw.ApplicabilityExpr != nil &&
						raw.ApplicabilityExpr.Evaluate(
							states.ApplicabilityContext.Current, states.ApplicabilityContext.Previous,
						) == model.TruthTrue
				},
			); err != nil {
				return err
			}
		}
		if states.Authority == nil {
			if err := scanTable(
				rx.Conn(),
				`SELECT revision_id, publication_state, support_state, payload_json FROM procedures WHERE is_current = 1`,
				states.Publication,
				func(pj string) bool {
					var raw struct {
						Draft *struct {
							ApplicabilityExpr *model.ConstraintExpr `json:"applicability_expr"`
						} `json:"draft"`
						ApplicabilityExpr *model.ConstraintExpr `json:"applicability_expr"`
					}
					if json.Unmarshal([]byte(pj), &raw) != nil {
						return false
					}
					expr := raw.ApplicabilityExpr
					if raw.Draft != nil && raw.Draft.ApplicabilityExpr != nil {
						expr = raw.Draft.ApplicabilityExpr
					}
					return expr != nil && expr.Evaluate(
						states.ApplicabilityContext.Current, states.ApplicabilityContext.Previous,
					) == model.TruthTrue
				},
			); err != nil {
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
		if req.Paging.After != nil && !codec.IsLowerHex(*req.Paging.After, sfCursorRawBytes*2) {
			return model.NewError(model.ErrorInvalidInput, "invalid search cursor syntax")
		}
	}
	for _, list := range [][]string{
		req.Facets.TargetAnchors, req.Facets.ExactIdentifiers,
		req.Facets.ConditionLiterals, req.Facets.ExplicitExclusions,
	} {
		if err := sfCheckUniqueItems(list, req.Text); err != nil {
			return err
		}
	}
	if err := sfCheckUniqueItems(req.Facets.RelationRequirements, ""); err != nil {
		return err
	}
	return sfValidateFacets(req.Facets)
}

func sfCheckUniqueItems(list []string, mustContainIn string) error {
	if len(list) > sfMaxFacetItems {
		return model.NewError(model.ErrorInvalidInput, "too many search facet items")
	}
	seen := make(map[string]struct{}, len(list))
	for _, item := range list {
		if len(item) == 0 || len(item) > sfMaxFilterItemLen || (mustContainIn != "" && !strings.Contains(mustContainIn, item)) {
			return model.NewError(model.ErrorInvalidInput, "invalid search facet item")
		}
		if _, dup := seen[item]; dup {
			return model.NewError(model.ErrorInvalidInput, "duplicate search facet item")
		}
		seen[item] = struct{}{}
	}
	return nil
}

func sfValidateFacets(f HumanSearchFacets) error {
	if f.StatementRole != "" && !search.StatementRole(f.StatementRole).Valid() {
		return model.NewError(model.ErrorInvalidInput, "invalid statement_role")
	}
	shape := ""
	if f.AnswerShape != nil {
		shape = *f.AnswerShape
		switch search.AnswerShape(shape) {
		case search.AnswerSourceSnippet, search.AnswerEntityList, search.AnswerCount,
			search.AnswerTimeline, search.AnswerLatest, search.AnswerTemporalComparison:
		default:
			return model.NewError(model.ErrorInvalidInput, "invalid answer_shape")
		}
	}
	if f.CountUnit != nil {
		switch search.CountUnit(*f.CountUnit) {
		case search.CountSourceObservation, search.CountObjectRevision:
		default:
			return model.NewError(model.ErrorInvalidInput, "invalid count_unit")
		}
	}
	if (shape == "count") != (f.CountUnit != nil) {
		return model.NewError(model.ErrorInvalidInput, "count_unit requires answer_shape=count")
	}
	return sfValidateTemporalScope(f.TemporalMode, f.TemporalQualifiers, shape, f.TargetAnchors)
}

func sfValidateTemporalScope(mode string, qualifiers []SearchTemporalQualifier, shape string, targets []string) error {
	if len(qualifiers) > 1 {
		return model.NewError(model.ErrorInvalidInput, "at most one temporal qualifier is allowed")
	}
	if len(qualifiers) == 0 {
		if mode != "" && mode != "current" && mode != "any" && mode != "unknown" {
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
		switch search.TemporalOrdering(q.Domain) {
		case search.OrderByEventTime, search.OrderBySourceSequence, search.OrderByValidityStart, search.OrderBySupersession:
		default:
			return model.NewError(model.ErrorInvalidInput, "invalid time_domain for order_by")
		}
		if shape != "timeline" && shape != "latest" && shape != "temporal_comparison" {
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
	case mode == "as_of" && (q.Kind == "event_time_as_of" || q.Kind == "validity_as_of"),
		mode == "before" && (q.Kind == "event_time_before" || q.Kind == "validity_starts_before"),
		mode == "after" && (q.Kind == "event_time_after" || q.Kind == "validity_starts_after"):
		if q.AtUS == nil || *q.AtUS < 0 {
			return model.NewError(model.ErrorInvalidInput, "temporal timestamp must be non-negative")
		}
	case mode == "interval" && (q.Kind == "event_time_interval" || q.Kind == "validity_interval"):
		if q.StartUS == nil || q.EndUS == nil || *q.StartUS < 0 || *q.EndUS <= *q.StartUS {
			return model.NewError(model.ErrorInvalidInput, "invalid temporal interval")
		}
	case mode == "sequence" && q.Kind == "source_sequence_at_most":
		if _, err := model.ParseSourceObservationID(q.SourceRef); err != nil || q.Sequence == nil {
			return model.NewError(model.ErrorInvalidInput, "invalid sequence qualifier")
		}
	default:
		return model.NewError(model.ErrorInvalidInput, "incompatible temporal mode and qualifier")
	}
	return nil
}

func sfCursorBindingHash(req HumanSearchRequest) ([32]byte, error) {
	raw, err := codec.MarshalCanonical(struct {
		Text      string               `json:"text"`
		Selection MemoryScopeSelection `json:"selection"`
		Facets    HumanSearchFacets    `json:"facets"`
		Limit     uint16               `json:"limit"`
	}{req.Text, req.Selection, req.Facets, req.Limit})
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

func sfDecodeCursor(tok string) (frontier uint64, offset uint32, prefix [16]byte, ok bool) {
	if !codec.IsLowerHex(tok, sfCursorRawBytes*2) {
		return 0, 0, prefix, false
	}
	raw, err := hex.DecodeString(tok)
	if err != nil || len(raw) != sfCursorRawBytes {
		return 0, 0, prefix, false
	}
	copy(prefix[:], raw[12:28])
	return binary.BigEndian.Uint64(raw[0:8]), binary.BigEndian.Uint32(raw[8:12]), prefix, true
}

func sfEmptyPage(frontier uint64, completeness RetrievalCompleteness, reasons []string) *HumanSearchPage {
	sortedReasons := slices.Clone(reasons)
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
	}
}

func sfOptStr(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func sfSortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
