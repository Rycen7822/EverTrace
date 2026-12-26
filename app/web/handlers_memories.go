package web

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"

	"evertrace/app/governance"
	"evertrace/app/ops"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/memory/forgetting"
	"evertrace/storage/store"
)

type normalizedScope struct {
	Kind         string `json:"kind"`
	TaskID       string `json:"task_id,omitempty"`
	RepositoryID string `json:"repository_id,omitempty"`
	WorktreeID   string `json:"worktree_id,omitempty"`
}

func (n normalizedScope) toMap() map[string]any {
	m := map[string]any{"kind": n.Kind}
	switch n.Kind {
	case "task":
		m["task_id"] = n.TaskID
	case "repository":
		m["repository_id"] = n.RepositoryID
	case "worktree":
		m["worktree_id"] = n.WorktreeID
	}
	return m
}

func (n normalizedScope) toGovSelection() ops.MemoryScopeSelection {
	sel := ops.MemoryScopeSelection{Kind: ops.ScopeSelectionKind(n.Kind)}
	switch n.Kind {
	case "task":
		id := model.TaskID(n.TaskID)
		sel.TaskID = &id
	case "repository":
		id := model.RepositoryID(n.RepositoryID)
		sel.RepositoryID = &id
	case "worktree":
		id := model.WorktreeID(n.WorktreeID)
		sel.WorktreeID = &id
	}
	return sel
}

func normalizeScopeInput(v any, boundary bool) (normalizedScope, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return normalizedScope{}, errInvalidInput()
	}
	kind, ok := m["kind"].(string)
	if !ok {
		return normalizedScope{}, errInvalidInput()
	}
	if (kind == "all" || kind == "global" || kind == "unassigned") && !boundary && len(m) == 1 {
		return normalizedScope{Kind: kind}, nil
	}
	switch kind {
	case "task":
		if !hasExactKeys(m, "kind", "task_id") || !validPrefixedID(m["task_id"], "task:") {
			return normalizedScope{}, errInvalidInput()
		}
		return normalizedScope{Kind: kind, TaskID: m["task_id"].(string)}, nil
	case "repository":
		if !hasExactKeys(m, "kind", "repository_id") || !validPrefixedID(m["repository_id"], "repo:") {
			return normalizedScope{}, errInvalidInput()
		}
		return normalizedScope{Kind: kind, RepositoryID: m["repository_id"].(string)}, nil
	case "worktree":
		if !hasExactKeys(m, "kind", "worktree_id") || !validPrefixedID(m["worktree_id"], "wt:") {
			return normalizedScope{}, errInvalidInput()
		}
		return normalizedScope{Kind: kind, WorktreeID: m["worktree_id"].(string)}, nil
	default:
		return normalizedScope{}, errInvalidInput()
	}
}

type normalizedTimeRange struct {
	Basis   string
	FromUS  *int64
	UntilUS *int64
}

func (tr *normalizedTimeRange) present() any {
	if tr == nil {
		return nil
	}
	var fromStr, untilStr any
	if tr.FromUS != nil {
		fromStr = strconv.FormatInt(*tr.FromUS, 10)
	}
	if tr.UntilUS != nil {
		untilStr = strconv.FormatInt(*tr.UntilUS, 10)
	}
	return map[string]any{
		"basis":    tr.Basis,
		"from_us":  fromStr,
		"until_us": untilStr,
	}
}

func normalizeTimeRangeInput(v any) (*normalizedTimeRange, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok || !hasExactKeys(m, "basis", "from_us", "until_us") {
		return nil, errInvalidInput()
	}
	basis, ok := m["basis"].(string)
	if !ok || (basis != "event" && basis != "recorded") {
		return nil, errInvalidInput()
	}
	fromUS, err := parseSignedMicros(m["from_us"])
	if err != nil {
		return nil, err
	}
	untilUS, err := parseSignedMicros(m["until_us"])
	if err != nil {
		return nil, err
	}
	return &normalizedTimeRange{Basis: basis, FromUS: fromUS, UntilUS: untilUS}, nil
}

type normalizedMemoryQuery struct {
	Selection       normalizedScope
	IncludeGlobal   bool
	Kind            string
	Order           string
	EpistemicStatus *string
	Authority       *string
	AtomLifecycle   *string
	Vitality        *string
	TimeRange       *normalizedTimeRange
}

func (q normalizedMemoryQuery) present() map[string]any {
	return map[string]any{
		"selection":        q.Selection.toMap(),
		"include_global":   q.IncludeGlobal,
		"kind":             q.Kind,
		"order":            q.Order,
		"epistemic_status": q.EpistemicStatus,
		"authority":        q.Authority,
		"atom_lifecycle":   q.AtomLifecycle,
		"vitality":         q.Vitality,
		"time_range":       q.TimeRange.present(),
	}
}

func normalizeMemoryQuery(v any) (normalizedMemoryQuery, error) {
	out := normalizedMemoryQuery{
		Selection: normalizedScope{Kind: "all"},
		Kind:      "all",
		Order:     "recorded_newest",
	}
	if v == nil {
		return out, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return out, errInvalidInput()
	}
	if !hasOnlyKeys(m,
		"selection", "include_global", "kind", "order",
		"epistemic_status", "authority", "atom_lifecycle", "vitality", "time_range",
	) {
		return out, errInvalidInput()
	}
	if rawSel, exists := m["selection"]; exists && rawSel != nil {
		sel, err := normalizeScopeInput(rawSel, false)
		if err != nil {
			return out, err
		}
		out.Selection = sel
	}
	if rawIG, exists := m["include_global"]; exists && rawIG != nil {
		b, ok := rawIG.(bool)
		if !ok {
			return out, errInvalidInput()
		}
		out.IncludeGlobal = b
	}
	if rawKind, exists := m["kind"]; exists && rawKind != nil {
		k, ok := rawKind.(string)
		if !ok {
			return out, errInvalidInput()
		}
		switch k {
		case "all", "facts_and_constraints", "methods", "summaries", "references":
			out.Kind = k
		default:
			return out, errInvalidInput()
		}
	}
	if rawOrder, exists := m["order"]; exists && rawOrder != nil {
		o, ok := rawOrder.(string)
		if !ok {
			return out, errInvalidInput()
		}
		switch o {
		case "recorded_newest", "recorded_oldest", "event_newest", "event_oldest":
			out.Order = o
		default:
			return out, errInvalidInput()
		}
	}
	if rawEp, exists := m["epistemic_status"]; exists && rawEp != nil {
		s, ok := rawEp.(string)
		if !ok || !model.EpistemicStatus(s).Valid() {
			return out, errInvalidInput()
		}
		out.EpistemicStatus = &s
	}
	if rawAuth, exists := m["authority"]; exists && rawAuth != nil {
		s, ok := rawAuth.(string)
		if !ok || !model.AtomAuthority(s).Valid() {
			return out, errInvalidInput()
		}
		out.Authority = &s
	}
	if rawLC, exists := m["atom_lifecycle"]; exists && rawLC != nil {
		s, ok := rawLC.(string)
		if !ok || !model.AtomLifecycleStatus(s).Valid() {
			return out, errInvalidInput()
		}
		out.AtomLifecycle = &s
	}
	if rawVit, exists := m["vitality"]; exists && rawVit != nil {
		s, ok := rawVit.(string)
		if !ok || (s != "active" && s != "fading" && s != "dormant") {
			return out, errInvalidInput()
		}
		out.Vitality = &s
	}
	if rawTR, exists := m["time_range"]; exists && rawTR != nil {
		tr, err := normalizeTimeRangeInput(rawTR)
		if err != nil {
			return out, err
		}
		out.TimeRange = tr
	}
	return out, nil
}

type memoryCardRow struct {
	item             store.MemoryBrowseItem
	objectKind       string
	vitalityState    string
	vitalityReason   string
	vitalityFadePct  int
	epistemic        string
	authority        string
	lifecycle        string
	publicationState string
	preview          cardPreview
	proposal         *ListProposalSummary
	subtypeBadge     string
	scopeRef         string
	eventTimeUS      int64
}

type cardPreview struct {
	State       string
	Title       string
	Excerpt     string
	Origin      string
	Truncated   bool
	Badge       string
	ExplicitAdd bool
}

func makeCardPreview(title, excerpt, origin, badge string, truncated, explicitAdd bool) cardPreview {
	if title != "" {
		clean := CleanPreviewText(title)
		clean = strings.ReplaceAll(clean, "；", ", ")
		clean = strings.ReplaceAll(clean, ";", ", ")
		title = strings.Join(strings.Fields(clean), " ")
	}
	if excerpt != "" {
		excerpt = CleanPreviewText(excerpt)
	}
	t, tCut := TruncateUTF8(title, 512)
	e, eCut := TruncateUTF8(excerpt, 1024)
	if origin == "" {
		origin = "stored_value"
	}
	if t == "" && e == "" {
		origin = "type_fallback"
	}
	return cardPreview{
		State:       "ready",
		Title:       t,
		Excerpt:     e,
		Origin:      origin,
		Truncated:   truncated || tCut || eCut,
		Badge:       badge,
		ExplicitAdd: explicitAdd,
	}
}

func (s *Server) lookupVitality(rx *store.ReadTx, objKind, objID string) (state string, reason string, fadePct int) {
	if objKind != "atom" && objKind != "procedure" {
		return "", "", 0
	}
	if s.forgetting != nil {
		if ov := s.forgetting.Overlay(); ov != nil {
			if rec, ok := ov.Entry(objKind, objID); ok {
				r := ""
				if rec.DormantReason != nil {
					r = *rec.DormantReason
				}
				return rec.State, r, int(forgetting.FadePenaltyPct(uint16(rec.FadeMultiplierBPS)))
			}
		}
	}
	if rx != nil {
		mv, err := rx.GetMemoryVitality(objKind, objID)
		if err == nil && mv != nil {
			r := ""
			if mv.DormantReason != nil {
				r = *mv.DormantReason
			}
			return mv.State, r, int(forgetting.FadePenaltyPct(uint16(mv.FadeMultiplierBPS)))
		}
	}
	return "", "", 0
}

func storeKindToObjectKind(k string) string {
	switch k {
	case "atom":
		return "atom_revision"
	case "procedure":
		return "procedure_revision"
	case "core_membership":
		return "core_membership"
	case "semantic_digest":
		return "semantic_digest"
	case "proposal":
		return "revision_proposal_revision"
	case "work_episode":
		return "work_episode"
	default:
		return k
	}
}

func pillForObjectKind(objectKind, targetKind string) (label, tone string) {
	switch objectKind {
	case "atom_revision":
		return "记忆", "atom"
	case "procedure_revision":
		return "方法", "procedure"
	case "core_membership":
		return "核心规则", "rule"
	case "semantic_digest":
		return "摘要", "digest"
	case "work_episode":
		return "工作片段", "episode"
	case "revision_proposal_revision":
		switch targetKind {
		case "procedure":
			return "方法提案", "procedure"
		case "core_membership":
			return "规则提案", "rule"
		default:
			return "记忆提案", "atom"
		}
	default:
		return TranslateEnum(objectKind), "atom"
	}
}

func scopeRefFromCols(scopeKind string, taskID, repoID, wtID *string) string {
	if scopeKind == "global" {
		return "global"
	}
	var parts []string
	if taskID != nil && *taskID != "" {
		parts = append(parts, *taskID)
	}
	if repoID != nil && *repoID != "" {
		parts = append(parts, *repoID)
	}
	if wtID != nil && *wtID != "" {
		parts = append(parts, *wtID)
	}
	return strings.Join(parts, " · ")
}

func buildPreviewForDigest(d model.SemanticDigest, epPhaseLabel, epLocalGoal string) cardPreview {
	app := d.Application
	var firstDelta *model.SemanticStructuredDelta
	for _, grp := range [][]model.SemanticStructuredDelta{
		app.DecisionDelta, app.OutcomeDelta, app.FailedRoutes,
		app.OpenLoops, app.ProgressDelta, app.ResolvedItems,
	} {
		for i := range grp {
			if strings.TrimSpace(grp[i].Value) != "" {
				firstDelta = &grp[i]
				break
			}
		}
		if firstDelta != nil {
			break
		}
	}
	origin := "type_fallback"
	switch d.Status {
	case model.DigestStatusDeterministicOnly:
		origin = "digest_deterministic"
	case model.DigestStatusLLMEnriched:
		origin = "digest_llm_enriched"
	case model.DigestStatusRejectedInvalid:
		origin = "digest_rejected_generation"
	}
	title := epPhaseLabel
	if title == "" && firstDelta != nil {
		title = HumanDeltaLabel(firstDelta.Label)
	}
	if title == "" {
		title = "摘要"
	}
	excerpt := ""
	if app.KeyInsight != nil && strings.TrimSpace(*app.KeyInsight) != "" {
		excerpt = strings.TrimSpace(*app.KeyInsight)
	} else if firstDelta != nil {
		excerpt = firstDelta.Value
	} else if app.Approach != nil {
		for _, line := range strings.Split(*app.Approach, "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				excerpt = trimmed
				break
			}
		}
	}
	if excerpt == "" {
		excerpt = epLocalGoal
	}
	return makeCardPreview(title, excerpt, origin, "", false, false)
}

func buildPreviewForProposal(p model.RevisionProposal) cardPreview {
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		ap := p.Payload.Atom
		if ap != nil && ap.Draft != nil {
			explicitAdd := slices.Contains(ap.Draft.Provenance, model.ProvenanceAgentClaimed)
			return makeCardPreview(ap.Draft.Value.Subject, ap.Draft.Value.Text, "stored_value", string(ap.Draft.Kind), false, explicitAdd)
		}
		if ap != nil && ap.Operation == model.ProposalOpDeprecate {
			return makeCardPreview("弃用提案", ap.Reason, "stored_value", "", false, false)
		}
		title := "提案参考"
		if ap != nil && ap.Operation == model.ProposalOpSplit {
			title = "拆分提案"
		}
		return makeCardPreview(title, "", "type_fallback", "", false, false)
	case model.ProposalTargetProcedure:
		pp := p.Payload.Procedure
		if pp != nil && pp.Draft != nil {
			return makeCardPreview(pp.Draft.Title, pp.Draft.Summary, "stored_value", string(pp.Draft.Kind), false, false)
		}
		if pp != nil && pp.Operation == model.ProposalOpDeprecate {
			return makeCardPreview("弃用方法提案", pp.Reason, "stored_value", "", false, false)
		}
		return makeCardPreview("方法提案参考", "", "type_fallback", "", false, false)
	case model.ProposalTargetCoreMembership:
		title := "规则冲突处理提案"
		if p.Payload.CoreMembership != nil && p.Payload.CoreMembership.Action == model.CoreActionCreate {
			title = "规则晋升提案"
		}
		return makeCardPreview(title, "", "type_fallback", "", false, false)
	default:
		return makeCardPreview("", "", "type_fallback", "", false, false)
	}
}

func (s *Server) enrichMemoryItem(rx *store.ReadTx, item store.MemoryBrowseItem) memoryCardRow {
	objKind := storeKindToObjectKind(item.Kind)
	row := memoryCardRow{
		item:        item,
		objectKind:  objKind,
		scopeRef:    scopeRefFromCols(item.ScopeKind, item.TaskID, item.RepositoryID, item.WorktreeID),
		eventTimeUS: item.OccurredAtUS,
	}
	switch item.Kind {
	case "atom":
		var a model.Atom
		if err := codec.UnmarshalStrict([]byte(item.PayloadJSON), &a); err == nil {
			row.epistemic = string(a.EpistemicStatus)
			row.authority = string(a.Authority)
			row.lifecycle = string(a.LifecycleStatus)
			row.subtypeBadge = string(a.Kind)
			row.preview = makeCardPreview(a.Value.Subject, a.Value.Text, "stored_value", string(a.Kind), false, false)
			if a.Scope.Kind == model.ScopeGlobal {
				row.scopeRef = "global"
			}
		} else {
			row.preview = cardPreview{State: "missing"}
		}
		row.vitalityState, row.vitalityReason, row.vitalityFadePct = s.lookupVitality(rx, "atom", item.ObjectID)
	case "procedure":
		var pr model.ProcedureRevision
		if err := codec.UnmarshalStrict([]byte(item.PayloadJSON), &pr); err == nil {
			row.subtypeBadge = string(pr.Draft.Kind)
			row.preview = makeCardPreview(pr.Draft.Title, pr.Draft.Summary, "stored_value", string(pr.Draft.Kind), false, false)
			if pr.Draft.Scope.Kind == model.ScopeGlobal {
				row.scopeRef = "global"
			}
		} else {
			row.preview = cardPreview{State: "missing"}
		}
		if cur, err := rx.GetCurrentProcedure(item.ObjectID); err == nil && cur != nil {
			row.publicationState = cur.PublicationState
		}
		row.vitalityState, row.vitalityReason, row.vitalityFadePct = s.lookupVitality(rx, "procedure", item.ObjectID)
	case "core_membership":
		var cm governance.ReviewCoreMembership
		if err := codec.UnmarshalStrict([]byte(item.PayloadJSON), &cm); err == nil {
			if cm.ScopeIdentity.Kind == model.ScopeGlobal {
				row.scopeRef = "global"
			}
			if _, atomObj, err := lookupAtomByRef(rx, cm.AtomRevisionID.String()); err == nil && atomObj != nil {
				row.epistemic = string(atomObj.EpistemicStatus)
				row.authority = string(atomObj.Authority)
				row.lifecycle = string(atomObj.LifecycleStatus)
				row.preview = makeCardPreview(atomObj.Value.Subject, atomObj.Value.Text, "stored_value", "", false, false)
			} else {
				row.preview = cardPreview{State: "missing"}
			}
		} else {
			row.preview = cardPreview{State: "missing"}
		}
	case "semantic_digest":
		var d model.SemanticDigest
		if err := codec.UnmarshalStrict([]byte(item.PayloadJSON), &d); err == nil {
			epLabel, epGoal := "", ""
			if d.EpisodeRevisionID != nil {
				if _, ep, err := lookupWorkEpisodeByRef(rx, d.EpisodeRevisionID.String()); err == nil && ep != nil {
					epLabel = ep.PhaseContract.PhaseLabel
					epGoal = ep.PhaseContract.LocalGoal
				}
			}
			row.preview = buildPreviewForDigest(d, epLabel, epGoal)
		} else {
			row.preview = cardPreview{State: "missing"}
		}
	case "proposal":
		var p model.RevisionProposal
		if err := codec.UnmarshalStrict([]byte(item.PayloadJSON), &p); err == nil {
			row.preview = buildPreviewForProposal(p)
			row.subtypeBadge = row.preview.Badge
			row.proposal = &ListProposalSummary{
				Status:      string(p.Status),
				Operation:   string(p.Operation),
				Eligibility: string(p.Eligibility),
				TargetKind:  string(p.TargetKind),
			}
		} else {
			row.preview = cardPreview{State: "missing"}
		}
	}
	return row
}

func (row memoryCardRow) toListItemView(reason *ReviewReasonView) ListItemView {
	targetKind := ""
	if row.proposal != nil {
		targetKind = row.proposal.TargetKind
	}
	pillLabel, pillTone := pillForObjectKind(row.objectKind, targetKind)
	vitTitle := row.vitalityReason
	if vitTitle == "" {
		vitTitle = row.vitalityState
	}
	var metaParts []string
	if row.authority != "" && row.authority != "none" {
		metaParts = append(metaParts, TranslateEnum(row.authority))
	}
	if ts := FormatUUID7Time(row.item.RevisionID, false); ts != "" {
		metaParts = append(metaParts, ts)
	} else if row.item.OccurredAtUS > 0 {
		metaParts = append(metaParts, FormatLocalTimeUS(row.item.OccurredAtUS, false))
	}
	if row.scopeRef != "" {
		metaParts = append(metaParts, row.scopeRef)
	}
	if row.item.UpdatedSeq > 0 {
		metaParts = append(metaParts, "#"+strconv.FormatInt(row.item.UpdatedSeq, 10))
	}
	return ListItemView{
		StableKey:        row.item.RowID,
		RevisionRef:      row.item.RevisionID,
		ObjectKind:       row.objectKind,
		ObjectRef:        row.item.ObjectID,
		Muted:            row.vitalityState == "dormant",
		Layer:            MemoryLayer(row.objectKind, targetKind),
		PillLabel:        pillLabel,
		PillTone:         pillTone,
		ExplicitAdd:      row.preview.ExplicitAdd,
		SubtypeBadge:     row.subtypeBadge,
		Proposal:         row.proposal,
		PublicationState: row.publicationState,
		Epistemic:        row.epistemic,
		VitalityState:    row.vitalityState,
		VitalityTitle:    vitTitle,
		PreviewState:     row.preview.State,
		PreviewTitle:     row.preview.Title,
		PreviewExcerpt:   row.preview.Excerpt,
		FallbackHeading:  TranslateEnum(row.objectKind) + " · " + ShortRef(row.item.ObjectID),
		ReviewReason:     reason,
		ScopeRef:         row.scopeRef,
		MetaLine:         strings.Join(metaParts, " · "),
	}
}

func (q normalizedMemoryQuery) hasPostEnrichFilters() bool {
	return q.EpistemicStatus != nil || q.Authority != nil || q.AtomLifecycle != nil || q.Vitality != nil
}

func (s *Server) queryRawMemories(
	rx *store.ReadTx,
	q normalizedMemoryQuery,
) (rawItems []store.MemoryBrowseItem, scopeAvailable bool, err error) {
	scopeAvailable = true
	if q.Selection.Kind == "repository" {
		purged, pErr := rx.IsRepositoryPurged(q.Selection.RepositoryID)
		if pErr != nil {
			return nil, false, pErr
		}
		if purged {
			return nil, false, nil
		}
		r, rErr := rx.GetRepository(q.Selection.RepositoryID)
		if rErr != nil || r == nil || r.UserDisabled || r.TrustRevoked {
			return nil, false, nil
		}
	} else if q.Selection.Kind == "worktree" {
		wt, wtErr := rx.GetCurrentWorktree(q.Selection.WorktreeID)
		if wtErr != nil || wt == nil {
			return nil, false, nil
		}
		purged, pErr := rx.IsRepositoryPurged(wt.RepositoryID)
		if pErr != nil {
			return nil, false, pErr
		}
		if purged {
			return nil, false, nil
		}
		r, rErr := rx.GetRepository(wt.RepositoryID)
		if rErr != nil || r == nil || r.UserDisabled || r.TrustRevoked {
			return nil, false, nil
		}
	} else if q.Selection.Kind == "task" {
		ok, tErr := rx.IsTaskReadable(q.Selection.TaskID)
		if tErr != nil {
			return nil, false, tErr
		}
		if !ok {
			return nil, false, nil
		}
	}

	var filters []store.MemoryBrowseFilter
	switch q.Kind {
	case "all":
		filters = []store.MemoryBrowseFilter{store.MemoryFilterAll}
	case "facts_and_constraints":
		filters = []store.MemoryBrowseFilter{store.MemoryFilterAtoms, store.MemoryFilterCore}
	case "methods":
		filters = []store.MemoryBrowseFilter{store.MemoryFilterProcedures}
	case "summaries":
		filters = []store.MemoryBrowseFilter{store.MemoryFilterSummaries}
	case "references":
		filters = []store.MemoryBrowseFilter{store.MemoryFilterReferences}
	default:
		filters = []store.MemoryBrowseFilter{store.MemoryFilterAll}
	}

	for _, f := range filters {
		sq := store.MemoryBrowseQuery{
			Order:         store.MemoryBrowseOrder(q.Order),
			Filter:        f,
			RepositoryID:  q.Selection.RepositoryID,
			WorktreeID:    q.Selection.WorktreeID,
			TaskID:        q.Selection.TaskID,
			IncludeGlobal: q.IncludeGlobal,
			Limit:         4096,
		}
		if q.TimeRange != nil {
			sq.TimeBasis = q.TimeRange.Basis
			sq.FromTimeUS = q.TimeRange.FromUS
			sq.UntilTimeUS = q.TimeRange.UntilUS
		}
		items, _, err := rx.ListMemories(sq)
		if err != nil {
			return nil, false, err
		}
		rawItems = append(rawItems, items...)
	}

	if q.Selection.Kind == "global" || q.Selection.Kind == "unassigned" {
		filtered := rawItems[:0]
		for _, it := range rawItems {
			if q.Selection.Kind == "global" && it.ScopeKind == "global" {
				filtered = append(filtered, it)
			} else if q.Selection.Kind == "unassigned" &&
				it.RepositoryID == nil && it.WorktreeID == nil && it.TaskID == nil && it.ScopeKind != "global" {
				filtered = append(filtered, it)
			}
		}
		rawItems = filtered
	}

	sortMemoryBrowseItems(rawItems, q.Order)
	return rawItems, scopeAvailable, nil
}

func (s *Server) enrichMemoryItems(rx *store.ReadTx, rawItems []store.MemoryBrowseItem) []memoryCardRow {
	rows := make([]memoryCardRow, 0, len(rawItems))
	for _, it := range rawItems {
		rows = append(rows, s.enrichMemoryItem(rx, it))
	}
	return rows
}

func (s *Server) filterEnrichedMemories(
	rx *store.ReadTx,
	rawItems []store.MemoryBrowseItem,
	q normalizedMemoryQuery,
) []memoryCardRow {
	matched := make([]memoryCardRow, 0, len(rawItems))
	for _, it := range rawItems {
		row := s.enrichMemoryItem(rx, it)
		if q.EpistemicStatus != nil && row.epistemic != *q.EpistemicStatus {
			continue
		}
		if q.Authority != nil && row.authority != *q.Authority {
			continue
		}
		if q.AtomLifecycle != nil && row.lifecycle != *q.AtomLifecycle {
			continue
		}
		if q.Vitality != nil {
			vit := row.vitalityState
			if vit == "" && (it.Kind == "atom" || it.Kind == "procedure") {
				vit = "active"
			}
			if vit != *q.Vitality {
				continue
			}
		}
		matched = append(matched, row)
	}
	return matched
}

func sortMemoryBrowseItems(items []store.MemoryBrowseItem, order string) {
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		switch order {
		case "recorded_oldest":
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq < b.UpdatedSeq
			}
			return a.RowID < b.RowID
		case "event_newest":
			if a.OccurredAtUS != b.OccurredAtUS {
				return a.OccurredAtUS > b.OccurredAtUS
			}
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq > b.UpdatedSeq
			}
			return a.RowID < b.RowID
		case "event_oldest":
			if a.OccurredAtUS != b.OccurredAtUS {
				return a.OccurredAtUS < b.OccurredAtUS
			}
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq < b.UpdatedSeq
			}
			return a.RowID < b.RowID
		default:
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq > b.UpdatedSeq
			}
			return a.RowID < b.RowID
		}
	})
}

type memoryListCursor struct {
	Frontier     uint64               `json:"frontier"`
	DataIdentity ipc.ReadDataIdentity `json:"data_identity"`
	After        struct {
		RowID          string `json:"row_id"`
		SourceEventSeq int64  `json:"source_event_seq"`
		EventTimeUS    int64  `json:"event_time_us"`
	} `json:"after"`
}

func (s *Server) handleReadList(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "after", "expected_frontier") {
		return nil, errInvalidInput()
	}
	expectedFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "expected_frontier", true)
	if err != nil {
		return nil, err
	}
	q, err := normalizeMemoryQuery(payload["query"])
	if err != nil {
		return nil, err
	}

	var cursor *memoryListCursor
	if hasAfter {
		var c memoryListCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &c); err != nil || c.After.RowID == "" {
			return nil, errInvalidInput()
		}
		cursor = &c
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}
	if cursor != nil {
		conflict, cErr := checkCursorState(state, cursor.DataIdentity, cursor.Frontier, cursorFrontierExact, expectedFrontier)
		if cErr != nil {
			return nil, cErr
		}
		if conflict {
			return map[string]any{"conflict": true}, nil
		}
	}
	if expectedFrontier != nil && *expectedFrontier > state.Frontier {
		return map[string]any{"conflict": true}, nil
	}

	const pageLimit = 32
	var (
		totalCount     int64
		matchingCount  int64
		rem            []memoryCardRow
		hasMore        bool
		cursorConflict bool
		scopeAvailable bool
		frontier       uint64
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		rawItems, avail, err := s.queryRawMemories(rx, q)
		if err != nil {
			return err
		}
		scopeAvailable = avail
		totalCount = int64(len(rawItems))

		if !q.hasPostEnrichFilters() {
			matchingCount = totalCount
			startIdx := 0
			if cursor != nil {
				found := false
				for i, it := range rawItems {
					if it.RowID == cursor.After.RowID && it.UpdatedSeq == cursor.After.SourceEventSeq {
						startIdx = i + 1
						found = true
						break
					}
				}
				if !found {
					cursorConflict = true
					return nil
				}
			}
			remRaw := rawItems[startIdx:]
			hasMore = len(remRaw) > pageLimit
			if hasMore {
				remRaw = remRaw[:pageLimit]
			}
			rem = s.enrichMemoryItems(rx, remRaw)
			return nil
		}

		matched := s.filterEnrichedMemories(rx, rawItems, q)
		matchingCount = int64(len(matched))
		startIdx := 0
		if cursor != nil {
			found := false
			for i, row := range matched {
				if row.item.RowID == cursor.After.RowID && row.item.UpdatedSeq == cursor.After.SourceEventSeq {
					startIdx = i + 1
					found = true
					break
				}
			}
			if !found {
				cursorConflict = true
				return nil
			}
		}
		rem = matched[startIdx:]
		hasMore = len(rem) > pageLimit
		if hasMore {
			rem = rem[:pageLimit]
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if cursorConflict {
		return map[string]any{"conflict": true}, nil
	}

	viewItems := make([]ListItemView, 0, len(rem))
	for _, r := range rem {
		viewItems = append(viewItems, r.toListItemView(nil))
	}

	emptyMsg := "当前范围暂无已沉淀的长期记忆（片段摘要请在「来源」或「最近」中查看，待确认提炼项会在「审核」中出现）。"
	if !scopeAvailable {
		emptyMsg = "所选范围不存在或当前不可用。"
	} else if totalCount > 0 {
		emptyMsg = "当前筛选条件下没有匹配记录，可尝试清空筛选条件。"
	}

	htmlStr, err := s.renderTemplate("list.html", ListData{
		Items:        viewItems,
		EmptyMessage: emptyMsg,
	})
	if err != nil {
		return nil, err
	}

	var nextCursor any
	if hasMore && len(rem) > 0 {
		last := rem[len(rem)-1]
		nc := memoryListCursor{Frontier: frontier, DataIdentity: state.DataIdentity}
		nc.After.RowID = last.item.RowID
		nc.After.SourceEventSeq = last.item.UpdatedSeq
		nc.After.EventTimeUS = last.eventTimeUS
		nextCursor = marshalCursorJSON(nc)
	}

	return map[string]any{
		"html":                   htmlStr,
		"frontier":               strconv.FormatUint(frontier, 10),
		"next_cursor":            nextCursor,
		"count":                  len(viewItems),
		"degraded":               false,
		"query":                  q.present(),
		"total_count":            strconv.FormatInt(totalCount, 10),
		"matching_count":         strconv.FormatInt(matchingCount, 10),
		"scope_available":        scopeAvailable,
		"counts_complete":        true,
		"unresolved_scope_count": "0",
	}, nil
}
