package web

import (
	"context"
	"encoding/json"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// --- Scope & Memory Query Normalization ---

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

func (n normalizedScope) toGovSelection() governance.MemoryScopeSelection {
	sel := governance.MemoryScopeSelection{Kind: governance.ScopeSelectionKind(n.Kind)}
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
			// Load referenced atom for preview text (mirrors memories.py:_card).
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

	// Filter global / unassigned scopes when explicitly requested.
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

	// Re-sort combined sets cleanly to guarantee exact ordering across merged filters.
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
		default: // recorded_newest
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
	expectedFrontier, err := parseFrontier(payload["expected_frontier"], true, false)
	if err != nil {
		return nil, err
	}
	afterRaw := payload["after"]
	if !validRef(afterRaw, true) {
		return nil, parseErrInvalidRead()
	}
	q, err := normalizeMemoryQuery(payload["query"])
	if err != nil {
		return nil, err
	}

	var cursor *memoryListCursor
	if afterStr, ok := afterRaw.(string); ok {
		var c memoryListCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &c); err != nil || c.After.RowID == "" {
			return nil, errInvalidInput()
		}
		if expectedFrontier != nil && *expectedFrontier != c.Frontier {
			return nil, errInvalidInput()
		}
		cursor = &c
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}
	if cursor != nil && (cursor.DataIdentity != state.DataIdentity || cursor.Frontier != state.Frontier) {
		return map[string]any{"conflict": true}, nil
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
		if b, mErr := json.Marshal(nc); mErr == nil {
			nextCursor = string(b)
		}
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

// --- Overview (4-Section Dashboard + Anti-Flicker Invariant) ---

func formatSectionCount(count *int64, complete bool, unit string) string {
	if count == nil {
		return "数量未知"
	}
	prefix := ""
	if !complete {
		prefix = "至少 "
	}
	return prefix + strconv.FormatInt(*count, 10) + " " + unit
}

var overviewGenObservationLabels = map[string]string{
	"no_inputs":                         "所选范围暂无可整理的工作片段输入。",
	"llm_disabled":                      "当前配置未启用大模型增强整理。",
	"episode_enrichment_disabled":       "当前配置未启用片段摘要增强。",
	"work_in_progress":                  "仍有进行中的工作片段，将在闭合后自动生成摘要。",
	"last_attempt_budget_exhausted":     "最近一次整理触发了每日预算上限。",
	"last_attempt_provider_unavailable": "最近一次整理时模型服务暂不可用。",
	"not_read":                          "部分后台生成状态暂未读取完成。",
}

func (s *Server) handleReadOverview(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "expected_frontier") {
		return nil, errInvalidInput()
	}
	expectedFrontier, err := parseFrontier(payload["expected_frontier"], true, false)
	if err != nil {
		return nil, err
	}

	sel := normalizedScope{Kind: "all"}
	includeGlobal := false
	var timeRange *normalizedTimeRange
	limit := 8
	if rawQ, exists := payload["query"]; exists && rawQ != nil {
		qm, ok := rawQ.(map[string]any)
		if !ok || !hasOnlyKeys(qm, "selection", "include_global", "time_range", "limit") {
			return nil, errInvalidInput()
		}
		if rawSel, ok := qm["selection"]; ok && rawSel != nil {
			sel, err = normalizeScopeInput(rawSel, false)
			if err != nil {
				return nil, err
			}
		}
		if rawIG, ok := qm["include_global"]; ok && rawIG != nil {
			b, ok := rawIG.(bool)
			if !ok {
				return nil, errInvalidInput()
			}
			includeGlobal = b
		}
		if rawTR, ok := qm["time_range"]; ok && rawTR != nil {
			timeRange, err = normalizeTimeRangeInput(rawTR)
			if err != nil {
				return nil, err
			}
		}
		if rawLim, ok := qm["limit"]; ok && rawLim != nil {
			n, err := parseExactInt(rawLim)
			if err != nil || n < 1 || n > 32 {
				return nil, errInvalidInput()
			}
			limit = int(n)
		}
	}

	useEvent := timeRange != nil && timeRange.Basis == "event"
	order := "recorded_newest"
	if useEvent {
		order = "event_newest"
	}

	var (
		frontier       uint64
		scopeAvailable bool
		summaries      []memoryCardRow
		changes        []memoryCardRow
		workRes        = &store.OverviewWorkResult{}
		reviewRes      = &store.OverviewReviewResult{}
		summaryTotal   int64
		formalTotal    int64
		reviewList     []ListItemView
		unresolvedList []ListItemView
	)

	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if expectedFrontier != nil && frontier < *expectedFrontier {
			return store.ErrConflict
		}

		baseQ := normalizedMemoryQuery{
			Selection:     sel,
			IncludeGlobal: includeGlobal,
			Order:         order,
			TimeRange:     timeRange,
		}
		sQ := baseQ
		sQ.Kind = "summaries"
		sRaw, sAvail, err := s.queryRawMemories(rx, sQ)
		if err != nil {
			return err
		}
		summaryTotal = int64(len(sRaw))
		if len(sRaw) > limit {
			sRaw = sRaw[:limit]
		}
		summaries = s.enrichMemoryItems(rx, sRaw)

		fQ := baseQ
		fQ.Kind = "facts_and_constraints"
		fRaw, fAvail, err := s.queryRawMemories(rx, fQ)
		if err != nil {
			return err
		}
		mQ := baseQ
		mQ.Kind = "methods"
		mRaw, mAvail, err := s.queryRawMemories(rx, mQ)
		if err != nil {
			return err
		}
		scopeAvailable = sAvail && fAvail && mAvail
		formalTotal = int64(len(fRaw) + len(mRaw))

		mergedRaw := make([]store.MemoryBrowseItem, 0, len(fRaw)+len(mRaw))
		mergedRaw = append(mergedRaw, fRaw...)
		mergedRaw = append(mergedRaw, mRaw...)
		sortMemoryBrowseItems(mergedRaw, order)
		if len(mergedRaw) > limit {
			mergedRaw = mergedRaw[:limit]
		}
		changes = s.enrichMemoryItems(rx, mergedRaw)

		if !scopeAvailable {
			return nil
		}

		workQ := store.OverviewWorkQuery{
			SelectionKind: sel.Kind,
			RepositoryID:  sel.RepositoryID,
			WorktreeID:    sel.WorktreeID,
			TaskID:        sel.TaskID,
			IncludeGlobal: includeGlobal,
			UseEventTime:  useEvent,
			Limit:         limit,
		}
		revQ := store.OverviewReviewQuery{
			SelectionKind: sel.Kind,
			RepositoryID:  sel.RepositoryID,
			WorktreeID:    sel.WorktreeID,
			TaskID:        sel.TaskID,
			IncludeGlobal: includeGlobal,
			UseEventTime:  useEvent,
			Limit:         limit,
		}
		if timeRange != nil {
			workQ.TimeBasis = timeRange.Basis
			workQ.FromTimeUS = timeRange.FromUS
			workQ.UntilTimeUS = timeRange.UntilUS
			revQ.TimeBasis = timeRange.Basis
			revQ.FromTimeUS = timeRange.FromUS
			revQ.UntilTimeUS = timeRange.UntilUS
		}

		workRes, err = rx.ListOverviewWorkQuery(workQ)
		if err != nil {
			return err
		}
		for _, wi := range workRes.Items {
			ep := wi.Episode
			var epModel model.WorkEpisode
			_ = codec.UnmarshalStrict([]byte(ep.PayloadJSON), &epModel)
			title := epModel.PhaseContract.PhaseLabel
			if title == "" {
				title = epModel.PhaseContract.LocalGoal
			}
			var excerptParts []string
			if epModel.PhaseContract.LocalGoal != "" && epModel.PhaseContract.LocalGoal != title {
				excerptParts = append(excerptParts, epModel.PhaseContract.LocalGoal)
			}
			if len(epModel.OpenLoops) > 0 {
				excerptParts = append(excerptParts, strings.Join(epModel.OpenLoops, "\n"))
			}
			prev := makeCardPreview(title, strings.Join(excerptParts, "\n"), "stored_value", "", false, false)
			row := memoryCardRow{
				item: store.MemoryBrowseItem{
					RowID:        "work_episode:" + ep.RevisionID,
					Kind:         "work_episode",
					ObjectID:     ep.EpisodeID,
					RevisionID:   ep.RevisionID,
					RepositoryID: ep.RepositoryID,
					WorktreeID:   ep.WorktreeID,
					OccurredAtUS: ep.OccurredAtUS,
					UpdatedSeq:   ep.UpdatedSeq,
				},
				objectKind:  "work_episode",
				preview:     prev,
				scopeRef:    scopeRefFromCols("task", &ep.TaskID, ep.RepositoryID, ep.WorktreeID),
				eventTimeUS: ep.OccurredAtUS,
			}
			unresolvedList = append(unresolvedList, row.toListItemView(nil))
		}

		reviewRes, err = rx.ListOverviewReviewPage(revQ)
		if err != nil {
			return err
		}
		for _, it := range reviewRes.Items {
			reviewList = append(reviewList, inboxItemToListItemView(it))
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	if len(summaries) > limit {
		summaries = summaries[:limit]
	}
	summaryViews := make([]ListItemView, 0, len(summaries))
	for _, r := range summaries {
		summaryViews = append(summaryViews, r.toListItemView(nil))
	}
	changeViews := make([]ListItemView, 0, len(changes))
	for _, r := range changes {
		changeViews = append(changeViews, r.toListItemView(nil))
	}

	loopCount := workRes.LoopCount
	reviewCount := reviewRes.TotalCount

	var genTexts []string
	var lastRunView *OverviewLastRunView
	if summaryTotal == 0 {
		if workRes.WorkCount == 0 {
			genTexts = append(genTexts, overviewGenObservationLabels["no_inputs"])
		}
		if s.cfgMgr != nil {
			cfg := s.cfgMgr.Admit().Config()
			if !cfg.Llm.Enabled {
				genTexts = append(genTexts, overviewGenObservationLabels["llm_disabled"])
			}
		}
		if workRes.OpenWorkCount > 0 {
			genTexts = append(genTexts, overviewGenObservationLabels["work_in_progress"])
		}
		for _, wi := range workRes.Items {
			if wi.LastRun != nil {
				ts := wi.LastRun.CreatedAtUS
				lastRunView = &OverviewLastRunView{
					RunID:       wi.LastRun.DerivationRunID,
					Status:      wi.LastRun.Status,
					CreatedAtUS: &ts,
				}
				break
			}
		}
		if len(genTexts) == 0 {
			genTexts = append(genTexts, overviewGenObservationLabels["not_read"])
		}
	}

	// Anti-flicker invariant: OverviewData intentionally omits observed_at_us!
	ovData := OverviewData{
		Frontier:       strconv.FormatUint(frontier, 10),
		ScopeAvailable: scopeAvailable,
		Complete:       scopeAvailable,
		Sections: []OverviewSectionView{
			{
				Key:            "summaries",
				LayerCode:      "L1",
				LayerTone:      "l1",
				Title:          "近期工作摘要",
				CountText:      formatSectionCount(&summaryTotal, true, "条"),
				List:           ListData{Items: summaryViews, Surface: "explorer", EmptyMessage: "当前范围暂无工作摘要。"},
				ShowGeneration: summaryTotal == 0,
			},
			{
				Key:       "changes",
				LayerCode: "L2/L3",
				LayerTone: "l2",
				Title:     "近期记忆与方法变更",
				CountText: formatSectionCount(&formalTotal, true, "条"),
				List:      ListData{Items: changeViews, Surface: "explorer", EmptyMessage: "当前范围暂无长期记忆或方法变更。"},
			},
			{
				Key:       "unresolved",
				LayerCode: "L1",
				LayerTone: "l1",
				Title:     "未解决事项",
				CountText: formatSectionCount(&loopCount, true, "项"),
				List:      ListData{Items: unresolvedList, Surface: "explorer", EmptyMessage: "当前没有未解决事项。"},
			},
			{
				Key:       "reviews",
				LayerCode: "L2/L3",
				LayerTone: "l2",
				Title:     "待审核项目",
				CountText: formatSectionCount(&reviewCount, true, "项"),
				List:      ListData{Items: reviewList, Surface: "inbox", EmptyMessage: "当前没有待审核项目。"},
			},
		},
		Generation: OverviewGenerationView{
			ObservationTexts: genTexts,
			LastRun:          lastRunView,
		},
	}

	htmlStr, err := s.renderTemplate("overview.html", ovData)
	if err != nil {
		return nil, err
	}

	observedAtUS := s.now().UnixMicro()
	queryOut := map[string]any{
		"selection":      sel.toMap(),
		"include_global": includeGlobal,
		"time_range":     timeRange.present(),
		"limit":          limit,
	}
	return map[string]any{
		"html":            htmlStr,
		"frontier":        strconv.FormatUint(frontier, 10),
		"observed_at_us":  strconv.FormatInt(observedAtUS, 10),
		"observed_label":  FormatLocalTimeUS(observedAtUS, true),
		"query":           queryOut,
		"scope_available": scopeAvailable,
		"complete":        scopeAvailable,
	}, nil
}

func inboxItemToListItemView(it store.InboxItem) ListItemView {
	if it.ItemKind == "proposal" {
		var p model.RevisionProposal
		if err := codec.UnmarshalStrict([]byte(it.PayloadJSON), &p); err == nil {
			prev := buildPreviewForProposal(p)
			pillLabel, pillTone := pillForObjectKind("revision_proposal_revision", string(p.TargetKind))
			return ListItemView{
				StableKey:       it.RowID,
				RevisionRef:     p.ProposalRevisionID.String(),
				ObjectKind:      "revision_proposal_revision",
				ObjectRef:       p.ProposalID.String(),
				Layer:           MemoryLayer("revision_proposal_revision", string(p.TargetKind)),
				PillLabel:       pillLabel,
				PillTone:        pillTone,
				ExplicitAdd:     prev.ExplicitAdd,
				SubtypeBadge:    prev.Badge,
				Proposal:        &ListProposalSummary{Status: string(p.Status), Operation: string(p.Operation), Eligibility: string(p.Eligibility), TargetKind: string(p.TargetKind)},
				PreviewState:    prev.State,
				PreviewTitle:    prev.Title,
				PreviewExcerpt:  prev.Excerpt,
				FallbackHeading: "待审提案 · " + ShortRef(p.ProposalID.String()),
				ReviewReason:    &ReviewReasonView{Kind: "proposal", Status: string(p.Status), Eligibility: string(p.Eligibility)},
				MetaLine:        firstNonEmpty(FormatUUID7Time(p.ProposalRevisionID.String(), false), ShortRef(p.ProposalID.String())),
			}
		}
	}
	kind := it.ItemKind
	return ListItemView{
		StableKey:       it.RowID,
		RevisionRef:     it.ObjectID,
		ObjectKind:      kind,
		ObjectRef:       it.ObjectID,
		Layer:           MemoryLayer(kind, ""),
		PillLabel:       TranslateEnum(kind),
		PillTone:        "atom",
		PreviewState:    "unsupported",
		FallbackHeading: TranslateEnum(kind) + " · " + ShortRef(it.ObjectID),
		MetaLine:        ShortRef(it.ObjectID),
	}
}

// --- Scopes Directory ---

func (s *Server) handleReadScopes(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "after", "expected_frontier", "limit") {
		return nil, errInvalidInput()
	}
	expectedFrontier, err := parseFrontier(payload["expected_frontier"], true, false)
	if err != nil {
		return nil, err
	}
	afterRaw := payload["after"]
	if !validRef(afterRaw, true) {
		return nil, parseErrInvalidRead()
	}
	limit := 32
	if rawLim, exists := payload["limit"]; exists && rawLim != nil {
		n, err := parseExactInt(rawLim)
		if err != nil || n < 1 || n > 64 {
			return nil, errInvalidInput()
		}
		limit = int(n)
	}

	var parent *normalizedScope
	nameFilter := ""
	if rawQ, exists := payload["query"]; exists && rawQ != nil {
		qm, ok := rawQ.(map[string]any)
		if !ok || !hasOnlyKeys(qm, "parent", "name") {
			return nil, errInvalidInput()
		}
		if rawP, exists := qm["parent"]; exists && rawP != nil {
			p, err := normalizeScopeInput(rawP, true)
			if err != nil {
				return nil, err
			}
			parent = &p
		}
		if rawN, exists := qm["name"]; exists && rawN != nil {
			ns, ok := rawN.(string)
			if !ok || len(ns) > 256 || ns != strings.TrimSpace(ns) {
				return nil, errInvalidInput()
			}
			for _, r := range ns {
				if r < 32 || (r >= 127 && r < 160) {
					return nil, errInvalidInput()
				}
			}
			nameFilter = ns
		}
	}

	afterCursor := ""
	if s, ok := afterRaw.(string); ok {
		if !strings.HasPrefix(s, "object:work:") {
			return nil, errInvalidInput()
		}
		afterCursor = s
	}

	var (
		frontier        uint64
		items           []ScopeItemView
		nextCur         any
		total           int64
		parentAvailable = true
		namesComplete   = true
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if expectedFrontier != nil && frontier < *expectedFrontier {
			return store.ErrConflict
		}
		var rawItems []store.ScopeDirectoryItem
		pageCur := ""
		for range 16 {
			chunk, hasMore, err := rx.ListScopes(pageCur, 64)
			if err != nil {
				return err
			}
			rawItems = append(rawItems, chunk...)
			if !hasMore || len(chunk) == 0 {
				break
			}
			pageCur = chunk[len(chunk)-1].CursorKey
		}

		if parent != nil {
			foundParent := false
			for _, it := range rawItems {
				if parent.Kind == "repository" && it.Kind == "repository" && it.ID == parent.RepositoryID {
					foundParent = true
					break
				}
				if parent.Kind == "worktree" && it.Kind == "worktree" && it.ID == parent.WorktreeID {
					foundParent = true
					break
				}
				if parent.Kind == "task" && it.Kind == "task" && it.ID == parent.TaskID {
					foundParent = true
					break
				}
			}
			if !foundParent {
				if afterCursor != "" {
					return errInvalidInput()
				}
				parentAvailable = false
				return nil
			}
		}

		// Parent-child link set across all 6 task-closure tables, excluding purged/blocked links.
		linkedIDs := map[string]bool{}
		if parent != nil && parent.Kind == "task" {
			taskOK, tErr := rx.IsTaskReadable(parent.TaskID)
			if tErr != nil {
				return tErr
			}
			if taskOK {
				repos, wts, lErr := rx.ResolveTaskScopeLinks(parent.TaskID)
				if lErr != nil {
					return lErr
				}
				for _, r := range repos {
					if ok, rErr := rx.IsRepositoryReadable(r); rErr == nil && ok {
						linkedIDs[r] = true
					}
				}
				for _, w := range wts {
					if ok, wErr := rx.IsScopeReadable("", w, ""); wErr == nil && ok {
						linkedIDs[w] = true
					}
				}
			}
		} else if parent != nil && parent.Kind == "worktree" {
			wtOK, wErr := rx.IsScopeReadable("", parent.WorktreeID, "")
			if wErr != nil {
				return wErr
			}
			if wtOK {
				taskIDs, lErr := rx.ListWorktreeLinkedTaskIDs(parent.WorktreeID)
				if lErr != nil {
					return lErr
				}
				for _, tid := range taskIDs {
					if ok, tErr := rx.IsTaskReadable(tid); tErr == nil && ok {
						linkedIDs[tid] = true
					}
				}
			}
		}

		type scopeEntry struct {
			cursorKey string
			view      ScopeItemView
		}
		all := make([]scopeEntry, 0, len(rawItems))
		lowerFilter := strings.ToLower(nameFilter)
		for _, it := range rawItems {
			// Match parent hierarchy:
			// parent==nil -> repositories & tasks;
			// parent==repo -> worktrees under that repo;
			// parent==task -> linked repositories/worktrees;
			// parent==worktree -> linked tasks.
			if parent == nil {
				if it.Kind != "repository" && it.Kind != "task" {
					continue
				}
			} else if parent.Kind == "repository" {
				if it.Kind != "worktree" || it.RepositoryID == nil || *it.RepositoryID != parent.RepositoryID {
					continue
				}
			} else if parent.Kind == "task" {
				if !linkedIDs[it.ID] {
					continue
				}
			} else if parent.Kind == "worktree" {
				if it.Kind != "task" || !linkedIDs[it.ID] {
					continue
				}
			} else {
				continue
			}

			view, nameOK := buildScopeItemView(rx, it)
			if !nameOK {
				namesComplete = false
			}
			if lowerFilter != "" {
				var matched bool
				if it.Kind == "task" && !nameOK {
					// Never allow query.name to probe a redacted task's canonical_goal.
					matched = strings.Contains(strings.ToLower(it.ID), lowerFilter)
				} else {
					matched = strings.Contains(strings.ToLower(view.Label), lowerFilter) ||
						strings.Contains(strings.ToLower(view.PathHint), lowerFilter) ||
						strings.Contains(strings.ToLower(it.ID), lowerFilter)
				}
				if !matched {
					continue
				}
			}
			all = append(all, scopeEntry{cursorKey: it.CursorKey, view: view})
		}
		total = int64(len(all))

		start := 0
		if afterCursor != "" {
			found := false
			for i, sc := range all {
				if sc.cursorKey == afterCursor {
					start = i + 1
					found = true
					break
				}
			}
			if !found {
				return errInvalidInput()
			}
		}
		rem := all[start:]
		if len(rem) > limit {
			nextCur = rem[limit-1].cursorKey
			rem = rem[:limit]
		}
		items = make([]ScopeItemView, 0, len(rem))
		for _, sc := range rem {
			items = append(items, sc.view)
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	htmlStr, err := s.renderTemplate("scopes.html", ScopesData{Items: items})
	if err != nil {
		return nil, err
	}
	var parentOut any
	if parent != nil {
		parentOut = parent.toMap()
	}
	queryOut := map[string]any{"parent": parentOut, "name": nameFilter}
	var matchingOut any
	accuracy := "exact"
	if nameFilter == "" || namesComplete {
		matchingOut = strconv.FormatInt(total, 10)
	} else {
		accuracy = "unknown"
	}
	return map[string]any{
		"html":             htmlStr,
		"query":            queryOut,
		"frontier":         strconv.FormatUint(frontier, 10),
		"next_cursor":      nextCur,
		"parent_available": parentAvailable,
		"complete":         parentAvailable,
		"names_complete":   namesComplete,
		"matching_count":   matchingOut,
		"count_basis": map[string]any{
			"unit":      "scope_identity",
			"parent":    parentOut,
			"time_kind": "current",
			"accuracy":  accuracy,
		},
	}, nil
}

func buildScopeItemView(rx *store.ReadTx, it store.ScopeDirectoryItem) (ScopeItemView, bool) {
	switch it.Kind {
	case "repository":
		sel := map[string]any{"kind": "repository", "repository_id": it.ID}
		label := it.ID
		pathHint := ""
		var restrictions []string
		if repo, err := rx.GetRepository(it.ID); err == nil && repo != nil {
			pathHint = repo.CurrentPath
			if base := path.Base(strings.TrimRight(repo.CurrentPath, "/")); base != "" && base != "." && base != "/" && base != ".." {
				label = base
			}
			if repo.UserDisabled {
				restrictions = append(restrictions, "已禁用读取")
			}
			if repo.TrustRevoked {
				restrictions = append(restrictions, "仓库信任已撤销")
			}
		}
		return ScopeItemView{
			Selection:         sel,
			Label:             SlicePrefix(label, 160),
			KindLabel:         "项目",
			Lifecycle:         "active",
			PathHint:          pathHint,
			TitleState:        "metadata",
			RestrictionLabels: restrictions,
			HasChildren:       it.HasChildren,
		}, true
	case "worktree":
		sel := map[string]any{"kind": "worktree", "worktree_id": it.ID}
		label := "工作树 " + it.ID
		pathHint := ""
		lifecycle := "active"
		var restrictions []string
		if wt, err := rx.GetCurrentWorktree(it.ID); err == nil && wt != nil {
			lifecycle = wt.Lifecycle
			if wt.CurrentPath != nil && *wt.CurrentPath != "" {
				pathHint = *wt.CurrentPath
				if base := path.Base(strings.TrimRight(*wt.CurrentPath, "/")); base != "" && base != "." && base != "/" && base != ".." {
					label = base
				}
			}
			if lifecycle != "active" {
				restrictions = append(restrictions, "工作树非活跃状态")
			}
		}
		return ScopeItemView{
			Selection:         sel,
			Label:             SlicePrefix(label, 160),
			KindLabel:         "分支",
			Lifecycle:         lifecycle,
			PathHint:          pathHint,
			TitleState:        "metadata",
			RestrictionLabels: restrictions,
			HasChildren:       it.HasChildren,
		}, true
	default: // task
		sel := map[string]any{"kind": "task", "task_id": it.ID}
		label := "任务 " + ShortRef(it.ID)
		lifecycle := "active"
		titleState := "metadata"
		nameComplete := true
		readable, rErr := rx.IsTaskReadable(it.ID)
		task, tErr := rx.GetCurrentTask(it.ID)
		if tErr == nil && task != nil {
			lifecycle = task.Lifecycle
		}
		if rErr != nil || !readable {
			titleState = "access_denied"
			nameComplete = false
		} else if tErr == nil && task != nil && strings.TrimSpace(task.CanonicalGoal) != "" {
			label = strings.Join(strings.Fields(task.CanonicalGoal), " ")
			titleState = "content_ready"
		}
		hasChildren := it.HasChildren
		if !readable {
			hasChildren = false
		}
		return ScopeItemView{
			Selection:   sel,
			Label:       SlicePrefix(label, 160),
			KindLabel:   "任务",
			Lifecycle:   lifecycle,
			TitleState:  titleState,
			HasChildren: hasChildren,
		}, nameComplete
	}
}

// resolveScopeDisplayTx resolves human-readable scope display labels ("仓库：EverTrace",
// "工作树：...", "任务 ...", "全局") using an already-open ReadTx without opening a nested tx.
func resolveScopeDisplayTx(rx *store.ReadTx, scope model.Scope) string {
	switch scope.Kind {
	case model.ScopeGlobal:
		return "全局"
	case model.ScopeTask:
		if scope.TaskID != "" {
			return "任务 " + ShortRef(scope.TaskID.String())
		}
		return "任务"
	case model.ScopeRepository, model.ScopeWorktree:
		prefix := "仓库"
		if scope.Kind == model.ScopeWorktree {
			prefix = "工作树"
		}
		repoID := scope.RepositoryID.String()
		if repoID == "" {
			return TranslateEnum(string(scope.Kind))
		}
		if rx != nil {
			if r, err := rx.GetRepository(repoID); err == nil && r != nil && r.CurrentPath != "" {
				base := path.Base(strings.TrimRight(r.CurrentPath, "/"))
				if base != "" && base != "." && base != "/" {
					return prefix + "：" + base
				}
			}
		}
		return prefix + "：" + ShortRef(repoID)
	default:
		return TranslateEnum(string(scope.Kind))
	}
}

// resolveScopeDisplay resolves human-readable scope display labels ("仓库：EverTrace",
// "工作树：...", "任务 ...", "全局") directly from SQLite. Callers already holding a
// *store.ReadTx MUST call resolveScopeDisplayTx(rx, scope) instead to avoid nested WithReadTx.
func (s *Server) resolveScopeDisplay(ctx context.Context, scope model.Scope) string {
	if scope.Kind != model.ScopeRepository && scope.Kind != model.ScopeWorktree {
		return resolveScopeDisplayTx(nil, scope)
	}
	if scope.RepositoryID.String() == "" {
		return TranslateEnum(string(scope.Kind))
	}
	out := resolveScopeDisplayTx(nil, scope)
	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		out = resolveScopeDisplayTx(rx, scope)
		return nil
	})
	return out
}
