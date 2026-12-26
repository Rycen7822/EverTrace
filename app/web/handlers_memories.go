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
	"evertrace/memory/forgetting"
	"evertrace/storage/store"
)

type scopeInput struct {
	Kind         string `json:"kind"`
	TaskID       string `json:"task_id,omitempty"`
	RepositoryID string `json:"repository_id,omitempty"`
	WorktreeID   string `json:"worktree_id,omitempty"`
}

func (n scopeInput) validate(boundary bool) error {
	switch n.Kind {
	case "all", "global", "unassigned":
		if boundary || n.TaskID != "" || n.RepositoryID != "" || n.WorktreeID != "" {
			return errInvalidInput()
		}
		return nil
	case "task":
		if !validPrefixedID(n.TaskID, "task:") || n.RepositoryID != "" || n.WorktreeID != "" {
			return errInvalidInput()
		}
		return nil
	case "repository":
		if !validPrefixedID(n.RepositoryID, "repo:") || n.TaskID != "" || n.WorktreeID != "" {
			return errInvalidInput()
		}
		return nil
	case "worktree":
		if !validPrefixedID(n.WorktreeID, "wt:") || n.TaskID != "" || n.RepositoryID != "" {
			return errInvalidInput()
		}
		return nil
	default:
		return errInvalidInput()
	}
}

func (n scopeInput) toOpsSelection() ops.MemoryScopeSelection {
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

type timeRangeInput struct {
	Basis   string     `json:"basis"`
	FromUS  *flexInt64 `json:"from_us"`
	UntilUS *flexInt64 `json:"until_us"`
}

type timeRangeOut struct {
	Basis   string  `json:"basis"`
	FromUS  *string `json:"from_us"`
	UntilUS *string `json:"until_us"`
}

type memoryQueryInput struct {
	Selection       *scopeInput     `json:"selection,omitempty"`
	IncludeGlobal   bool            `json:"include_global,omitempty"`
	Kind            string          `json:"kind,omitempty"`
	Order           string          `json:"order,omitempty"`
	EpistemicStatus *string         `json:"epistemic_status,omitempty"`
	Authority       *string         `json:"authority,omitempty"`
	AtomLifecycle   *string         `json:"atom_lifecycle,omitempty"`
	Vitality        *string         `json:"vitality,omitempty"`
	TimeRange       *timeRangeInput `json:"time_range,omitempty"`
}

type normalizedMemoryQuery struct {
	Selection       scopeInput
	IncludeGlobal   bool
	Kind            string
	Order           string
	EpistemicStatus *string
	Authority       *string
	AtomLifecycle   *string
	Vitality        *string
	TimeBasis       string
	FromUS          *int64
	UntilUS         *int64
}

func normalizeMemoryQuery(in *memoryQueryInput) (normalizedMemoryQuery, error) {
	out := normalizedMemoryQuery{
		Selection: scopeInput{Kind: "all"},
		Kind:      "all",
		Order:     "recorded_newest",
	}
	if in == nil {
		return out, nil
	}
	if in.Selection != nil {
		if err := in.Selection.validate(false); err != nil {
			return out, err
		}
		out.Selection = *in.Selection
	}
	out.IncludeGlobal = in.IncludeGlobal
	if in.Kind != "" {
		switch in.Kind {
		case "all", "facts_and_constraints", "methods", "summaries", "references":
			out.Kind = in.Kind
		default:
			return out, errInvalidInput()
		}
	}
	if in.Order != "" {
		switch in.Order {
		case "recorded_newest", "recorded_oldest", "event_newest", "event_oldest":
			out.Order = in.Order
		default:
			return out, errInvalidInput()
		}
	}
	if in.EpistemicStatus != nil {
		if !model.EpistemicStatus(*in.EpistemicStatus).Valid() {
			return out, errInvalidInput()
		}
		out.EpistemicStatus = in.EpistemicStatus
	}
	if in.Authority != nil {
		if !model.AtomAuthority(*in.Authority).Valid() {
			return out, errInvalidInput()
		}
		out.Authority = in.Authority
	}
	if in.AtomLifecycle != nil {
		if !model.AtomLifecycleStatus(*in.AtomLifecycle).Valid() {
			return out, errInvalidInput()
		}
		out.AtomLifecycle = in.AtomLifecycle
	}
	if in.Vitality != nil {
		switch *in.Vitality {
		case "active", "fading", "dormant":
			out.Vitality = in.Vitality
		default:
			return out, errInvalidInput()
		}
	}
	if in.TimeRange != nil {
		if in.TimeRange.Basis != "event" && in.TimeRange.Basis != "recorded" {
			return out, errInvalidInput()
		}
		out.TimeBasis = in.TimeRange.Basis
		if in.TimeRange.FromUS != nil {
			v := int64(*in.TimeRange.FromUS)
			out.FromUS = &v
		}
		if in.TimeRange.UntilUS != nil {
			v := int64(*in.TimeRange.UntilUS)
			out.UntilUS = &v
		}
	}
	return out, nil
}

func (q normalizedMemoryQuery) hasPostEnrichFilters() bool {
	return q.EpistemicStatus != nil || q.Authority != nil || q.AtomLifecycle != nil || q.Vitality != nil
}

func (q normalizedMemoryQuery) toJSON() map[string]any {
	var tr any
	if q.TimeBasis != "" {
		var fromStr, untilStr *string
		if q.FromUS != nil {
			s := strconv.FormatInt(*q.FromUS, 10)
			fromStr = &s
		}
		if q.UntilUS != nil {
			s := strconv.FormatInt(*q.UntilUS, 10)
			untilStr = &s
		}
		tr = timeRangeOut{Basis: q.TimeBasis, FromUS: fromStr, UntilUS: untilStr}
	}
	return map[string]any{
		"selection":        q.Selection,
		"include_global":   q.IncludeGlobal,
		"kind":             q.Kind,
		"order":            q.Order,
		"epistemic_status": q.EpistemicStatus,
		"authority":        q.Authority,
		"atom_lifecycle":   q.AtomLifecycle,
		"vitality":         q.Vitality,
		"time_range":       tr,
	}
}

type listProposalSummary struct {
	Status      string `json:"status"`
	Operation   string `json:"operation"`
	Eligibility string `json:"eligibility"`
	TargetKind  string `json:"target_kind"`
}

type memoryListItem struct {
	StableKey        string               `json:"stable_key"`
	RevisionRef      string               `json:"revision_ref"`
	ObjectKind       string               `json:"object_kind"`
	ObjectRef        string               `json:"object_ref"`
	Muted            bool                 `json:"muted,omitempty"`
	PillTone         string               `json:"pill_tone"`
	ExplicitAdd      bool                 `json:"explicit_add,omitempty"`
	SubtypeBadge     string               `json:"subtype_badge,omitempty"`
	Proposal         *listProposalSummary `json:"proposal,omitempty"`
	PublicationState string               `json:"publication_state,omitempty"`
	Epistemic        string               `json:"epistemic,omitempty"`
	Authority        string               `json:"authority,omitempty"`
	Lifecycle        string               `json:"lifecycle,omitempty"`
	VitalityState    string               `json:"vitality_state,omitempty"`
	VitalityReason   string               `json:"vitality_reason,omitempty"`
	VitalityFadePct  int                  `json:"vitality_fade_pct,omitempty"`
	PreviewState     string               `json:"preview_state"`
	Title            string               `json:"title,omitempty"`
	Excerpt          string               `json:"excerpt,omitempty"`
	ScopeRef         string               `json:"scope_ref,omitempty"`
	OccurredAtUS     int64                `json:"occurred_at_us,omitempty"`
	UpdatedSeq       int64                `json:"updated_seq,omitempty"`
	CreatedLabel     string               `json:"created_label,omitempty"`
}

type cardPreview struct {
	State       string
	Title       string
	Excerpt     string
	Badge       string
	ExplicitAdd bool
}

func makeCardPreview(title, excerpt, badge string, explicitAdd bool) cardPreview {
	if title != "" {
		clean := CleanPreviewText(title)
		clean = strings.ReplaceAll(clean, "；", ", ")
		clean = strings.ReplaceAll(clean, ";", ", ")
		title = strings.Join(strings.Fields(clean), " ")
	}
	if excerpt != "" {
		excerpt = CleanPreviewText(excerpt)
	}
	t, _ := TruncateUTF8(title, 512)
	e, _ := TruncateUTF8(excerpt, 1024)
	return cardPreview{State: "ready", Title: t, Excerpt: e, Badge: badge, ExplicitAdd: explicitAdd}
}

func (s *Server) lookupVitality(rx *store.ReadTx, objKind, objID string) (state, reason string, fadePct int) {
	if (objKind != "atom" && objKind != "procedure") || rx == nil {
		return "", "", 0
	}
	if mv, err := rx.GetMemoryVitality(objKind, objID); err == nil && mv != nil {
		return mv.State, derefStr(mv.DormantReason), int(forgetting.FadePenaltyPct(uint16(mv.FadeMultiplierBPS)))
	}
	return "", "", 0
}

func storeKindToObjectKind(k string) string {
	switch k {
	case "atom":
		return "atom_revision"
	case "procedure":
		return "procedure_revision"
	case "proposal":
		return "revision_proposal_revision"
	default:
		return k
	}
}

func pillToneForKind(objectKind, targetKind string) string {
	switch objectKind {
	case "procedure_revision":
		return "procedure"
	case "core_membership":
		return "rule"
	case "semantic_digest":
		return "digest"
	case "work_episode":
		return "episode"
	case "revision_proposal_revision":
		switch targetKind {
		case "procedure":
			return "procedure"
		case "core_membership":
			return "rule"
		default:
			return "atom"
		}
	default:
		return "atom"
	}
}

func scopeRefFromCols(scopeKind string, taskID, repoID, wtID *string) string {
	if scopeKind == "global" {
		return "global"
	}
	var parts []string
	for _, p := range []*string{taskID, repoID, wtID} {
		if p != nil && *p != "" {
			parts = append(parts, *p)
		}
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
	title := epPhaseLabel
	if title == "" && firstDelta != nil {
		title = strings.ReplaceAll(strings.TrimSpace(firstDelta.Label), "_", " ")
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
			if t := strings.TrimSpace(line); t != "" {
				excerpt = t
				break
			}
		}
	}
	if excerpt == "" {
		excerpt = epLocalGoal
	}
	return makeCardPreview(title, excerpt, "", false)
}

func buildPreviewForProposal(p model.RevisionProposal) cardPreview {
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if ap := p.Payload.Atom; ap != nil {
			if ap.Draft != nil {
				explicitAdd := slices.Contains(ap.Draft.Provenance, model.ProvenanceAgentClaimed)
				return makeCardPreview(ap.Draft.Value.Subject, ap.Draft.Value.Text, string(ap.Draft.Kind), explicitAdd)
			}
			if ap.Operation == model.ProposalOpDeprecate {
				return makeCardPreview("弃用提案", ap.Reason, "", false)
			}
			if ap.Operation == model.ProposalOpSplit {
				return makeCardPreview("拆分提案", "", "", false)
			}
		}
		return makeCardPreview("提案参考", "", "", false)
	case model.ProposalTargetProcedure:
		if pp := p.Payload.Procedure; pp != nil {
			if pp.Draft != nil {
				return makeCardPreview(pp.Draft.Title, pp.Draft.Summary, string(pp.Draft.Kind), false)
			}
			if pp.Operation == model.ProposalOpDeprecate {
				return makeCardPreview("弃用方法提案", pp.Reason, "", false)
			}
		}
		return makeCardPreview("方法提案参考", "", "", false)
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil && p.Payload.CoreMembership.Action == model.CoreActionCreate {
			return makeCardPreview("规则晋升提案", "", "", false)
		}
		return makeCardPreview("规则冲突处理提案", "", "", false)
	default:
		return makeCardPreview("", "", "", false)
	}
}

func (s *Server) enrichMemoryItem(rx *store.ReadTx, item store.MemoryBrowseItem) memoryListItem {
	objKind := storeKindToObjectKind(item.Kind)
	out := memoryListItem{
		StableKey:    item.RowID,
		RevisionRef:  item.RevisionID,
		ObjectKind:   objKind,
		ObjectRef:    item.ObjectID,
		ScopeRef:     scopeRefFromCols(item.ScopeKind, item.TaskID, item.RepositoryID, item.WorktreeID),
		OccurredAtUS: item.OccurredAtUS,
		UpdatedSeq:   item.UpdatedSeq,
		PreviewState: "missing",
	}
	if ts := FormatUUID7Time(item.RevisionID, false); ts != "" {
		out.CreatedLabel = ts
	} else if item.OccurredAtUS > 0 {
		out.CreatedLabel = FormatLocalTimeUS(item.OccurredAtUS, false)
	}
	var targetKind string
	switch item.Kind {
	case "atom":
		var a model.Atom
		if codec.UnmarshalStrict([]byte(item.PayloadJSON), &a) == nil {
			out.Epistemic = string(a.EpistemicStatus)
			out.Authority = string(a.Authority)
			out.Lifecycle = string(a.LifecycleStatus)
			out.SubtypeBadge = string(a.Kind)
			p := makeCardPreview(a.Value.Subject, a.Value.Text, string(a.Kind), false)
			out.PreviewState, out.Title, out.Excerpt = p.State, p.Title, p.Excerpt
			if a.Scope.Kind == model.ScopeGlobal {
				out.ScopeRef = "global"
			}
		}
		out.VitalityState, out.VitalityReason, out.VitalityFadePct = s.lookupVitality(rx, "atom", item.ObjectID)
	case "procedure":
		var pr model.ProcedureRevision
		if codec.UnmarshalStrict([]byte(item.PayloadJSON), &pr) == nil {
			out.SubtypeBadge = string(pr.Draft.Kind)
			p := makeCardPreview(pr.Draft.Title, pr.Draft.Summary, string(pr.Draft.Kind), false)
			out.PreviewState, out.Title, out.Excerpt = p.State, p.Title, p.Excerpt
			if pr.Draft.Scope.Kind == model.ScopeGlobal {
				out.ScopeRef = "global"
			}
		}
		if cur, err := rx.GetCurrentProcedure(item.ObjectID); err == nil && cur != nil {
			out.PublicationState = cur.PublicationState
		}
		out.VitalityState, out.VitalityReason, out.VitalityFadePct = s.lookupVitality(rx, "procedure", item.ObjectID)
	case "core_membership":
		var cm governance.ReviewCoreMembership
		if codec.UnmarshalStrict([]byte(item.PayloadJSON), &cm) == nil {
			if cm.ScopeIdentity.Kind == model.ScopeGlobal {
				out.ScopeRef = "global"
			}
			if _, atomObj, err := lookupAtomByRef(rx, cm.AtomRevisionID.String()); err == nil && atomObj != nil {
				out.Epistemic = string(atomObj.EpistemicStatus)
				out.Authority = string(atomObj.Authority)
				out.Lifecycle = string(atomObj.LifecycleStatus)
				p := makeCardPreview(atomObj.Value.Subject, atomObj.Value.Text, "", false)
				out.PreviewState, out.Title, out.Excerpt = p.State, p.Title, p.Excerpt
			}
		}
	case "semantic_digest":
		var d model.SemanticDigest
		if codec.UnmarshalStrict([]byte(item.PayloadJSON), &d) == nil {
			epLabel, epGoal := "", ""
			if d.EpisodeRevisionID != nil {
				if _, ep, err := lookupWorkEpisodeByRef(rx, d.EpisodeRevisionID.String()); err == nil && ep != nil {
					epLabel = ep.PhaseContract.PhaseLabel
					epGoal = ep.PhaseContract.LocalGoal
				}
			}
			p := buildPreviewForDigest(d, epLabel, epGoal)
			out.PreviewState, out.Title, out.Excerpt = p.State, p.Title, p.Excerpt
		}
	case "proposal":
		var p model.RevisionProposal
		if codec.UnmarshalStrict([]byte(item.PayloadJSON), &p) == nil {
			prev := buildPreviewForProposal(p)
			out.PreviewState, out.Title, out.Excerpt = prev.State, prev.Title, prev.Excerpt
			out.SubtypeBadge, out.ExplicitAdd = prev.Badge, prev.ExplicitAdd
			targetKind = string(p.TargetKind)
			out.Proposal = &listProposalSummary{
				Status:      string(p.Status),
				Operation:   string(p.Operation),
				Eligibility: string(p.Eligibility),
				TargetKind:  targetKind,
			}
		}
	}
	out.Muted = out.VitalityState == "dormant"
	out.PillTone = pillToneForKind(objKind, targetKind)
	return out
}

func (s *Server) queryRawMemories(rx *store.ReadTx, q normalizedMemoryQuery) ([]store.MemoryBrowseItem, bool, error) {
	switch q.Selection.Kind {
	case "repository":
		st, err := store.LoadRepositoryGateState(rx, q.Selection.RepositoryID)
		if err != nil || st.Blocked() {
			return nil, false, err
		}
	case "worktree":
		wt, err := rx.GetCurrentWorktree(q.Selection.WorktreeID)
		if err != nil || wt == nil {
			return nil, false, nil
		}
		st, err := store.LoadRepositoryGateState(rx, wt.RepositoryID)
		if err != nil || st.Blocked() {
			return nil, false, err
		}
	case "task":
		ok, err := rx.IsTaskReadable(q.Selection.TaskID)
		if err != nil || !ok {
			return nil, false, err
		}
	}

	var filters []store.MemoryBrowseFilter
	switch q.Kind {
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

	var rawItems []store.MemoryBrowseItem
	for _, f := range filters {
		sq := store.MemoryBrowseQuery{
			Order:         store.MemoryBrowseOrder(q.Order),
			Filter:        f,
			RepositoryID:  q.Selection.RepositoryID,
			WorktreeID:    q.Selection.WorktreeID,
			TaskID:        q.Selection.TaskID,
			IncludeGlobal: q.IncludeGlobal,
			TimeBasis:     q.TimeBasis,
			FromTimeUS:    q.FromUS,
			UntilTimeUS:   q.UntilUS,
			Limit:         4096,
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

	sort.Slice(rawItems, func(i, j int) bool {
		a, b := rawItems[i], rawItems[j]
		switch q.Order {
		case "recorded_oldest":
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq < b.UpdatedSeq
			}
		case "event_newest":
			if a.OccurredAtUS != b.OccurredAtUS {
				return a.OccurredAtUS > b.OccurredAtUS
			}
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq > b.UpdatedSeq
			}
		case "event_oldest":
			if a.OccurredAtUS != b.OccurredAtUS {
				return a.OccurredAtUS < b.OccurredAtUS
			}
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq < b.UpdatedSeq
			}
		default:
			if a.UpdatedSeq != b.UpdatedSeq {
				return a.UpdatedSeq > b.UpdatedSeq
			}
		}
		return a.RowID < b.RowID
	})
	return rawItems, true, nil
}

type readListReq struct {
	Kind  string            `json:"kind"`
	Query *memoryQueryInput `json:"query,omitempty"`
	After *string           `json:"after,omitempty"`
	Limit int               `json:"limit,omitempty"`
}

func (s *Server) handleReadList(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readListReq](raw)
	if err != nil {
		return nil, err
	}
	limit, err := clampLimit(req.Limit, 32, 64)
	if err != nil {
		return nil, err
	}
	q, err := normalizeMemoryQuery(req.Query)
	if err != nil {
		return nil, err
	}
	afterKey := derefStr(req.After)
	if req.After != nil && !validRef(afterKey) {
		return nil, errInvalidInput()
	}

	var (
		frontier       uint64
		totalCount     int64
		matchingCount  int64
		scopeAvailable bool
		items          []memoryListItem
		nextCursor     *string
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
			start := 0
			if afterKey != "" {
				found := false
				for i, it := range rawItems {
					if it.RowID == afterKey {
						start = i + 1
						found = true
						break
					}
				}
				if !found {
					return errInvalidInput()
				}
			}
			rem := rawItems[start:]
			if len(rem) > limit {
				rem = rem[:limit]
				c := rem[len(rem)-1].RowID
				nextCursor = &c
			}
			items = make([]memoryListItem, 0, len(rem))
			for _, it := range rem {
				items = append(items, s.enrichMemoryItem(rx, it))
			}
			return nil
		}

		matched := make([]memoryListItem, 0, len(rawItems))
		for _, it := range rawItems {
			row := s.enrichMemoryItem(rx, it)
			if q.EpistemicStatus != nil && row.Epistemic != *q.EpistemicStatus {
				continue
			}
			if q.Authority != nil && row.Authority != *q.Authority {
				continue
			}
			if q.AtomLifecycle != nil && row.Lifecycle != *q.AtomLifecycle {
				continue
			}
			if q.Vitality != nil {
				vit := row.VitalityState
				if vit == "" && (it.Kind == "atom" || it.Kind == "procedure") {
					vit = "active"
				}
				if vit != *q.Vitality {
					continue
				}
			}
			matched = append(matched, row)
		}
		matchingCount = int64(len(matched))
		start := 0
		if afterKey != "" {
			found := false
			for i, row := range matched {
				if row.StableKey == afterKey {
					start = i + 1
					found = true
					break
				}
			}
			if !found {
				return errInvalidInput()
			}
		}
		rem := matched[start:]
		if len(rem) > limit {
			rem = rem[:limit]
			c := rem[len(rem)-1].StableKey
			nextCursor = &c
		}
		items = rem
		return nil
	}); err != nil {
		return nil, err
	}

	return map[string]any{
		"items":           items,
		"frontier":        strconv.FormatUint(frontier, 10),
		"next_cursor":     nextCursor,
		"count":           len(items),
		"query":           q.toJSON(),
		"total_count":     strconv.FormatInt(totalCount, 10),
		"matching_count":  strconv.FormatInt(matchingCount, 10),
		"scope_available": scopeAvailable,
	}, nil
}
