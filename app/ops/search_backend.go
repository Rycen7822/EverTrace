package ops

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/memory/search"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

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

func (s *Service) sfResolveTemporalRevisions(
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

func (s *Service) sfResolveValidityRevisions(ctx context.Context, q SearchTemporalQualifier) (map[string]struct{}, error) {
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

func (s *Service) sfResolveSequenceAllowedRefs(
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

func (s *Service) sfApplyTemporalOrdering(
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
