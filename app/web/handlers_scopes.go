package web

import (
	"context"
	"strconv"
	"strings"

	"evertrace/storage/store"
)

type readScopesReq struct {
	Kind  string `json:"kind"`
	Query *struct {
		Parent *scopeInput `json:"parent,omitempty"`
		Name   *string     `json:"name,omitempty"`
	} `json:"query,omitempty"`
	After *string `json:"after,omitempty"`
	Limit int     `json:"limit,omitempty"`
}

type scopeItem struct {
	Selection         scopeInput `json:"selection"`
	Label             string     `json:"label"`
	KindLabel         string     `json:"kind_label"`
	Lifecycle         string     `json:"lifecycle"`
	PathHint          string     `json:"path_hint,omitempty"`
	TitleState        string     `json:"title_state"`
	RestrictionLabels []string   `json:"restriction_labels,omitempty"`
	HasChildren       bool       `json:"has_children"`
}

func (s *Server) handleReadScopes(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readScopesReq](raw)
	if err != nil {
		return nil, err
	}
	limit, err := clampLimit(req.Limit, 32, 64)
	if err != nil {
		return nil, err
	}

	var parent *scopeInput
	nameFilter := ""
	if req.Query != nil {
		if req.Query.Parent != nil {
			if err := req.Query.Parent.validate(true); err != nil {
				return nil, err
			}
			parent = req.Query.Parent
		}
		if req.Query.Name != nil {
			ns := *req.Query.Name
			if len(ns) > 256 || ns != strings.TrimSpace(ns) {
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

	afterCursor := derefStr(req.After)
	if afterCursor != "" && !strings.HasPrefix(afterCursor, "object:work:") {
		return nil, errInvalidInput()
	}

	var (
		frontier        uint64
		items           []scopeItem
		nextCur         *string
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
				if (parent.Kind == "repository" && it.Kind == "repository" && it.ID == parent.RepositoryID) ||
					(parent.Kind == "worktree" && it.Kind == "worktree" && it.ID == parent.WorktreeID) ||
					(parent.Kind == "task" && it.Kind == "task" && it.ID == parent.TaskID) {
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

		linkedIDs := map[string]bool{}
		if parent != nil && parent.Kind == "task" {
			if ok, err := rx.IsTaskReadable(parent.TaskID); err != nil {
				return err
			} else if ok {
				repos, wts, err := rx.ResolveTaskScopeLinks(parent.TaskID)
				if err != nil {
					return err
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
			if ok, err := rx.IsScopeReadable("", parent.WorktreeID, ""); err != nil {
				return err
			} else if ok {
				taskIDs, err := rx.ListWorktreeLinkedTaskIDs(parent.WorktreeID)
				if err != nil {
					return err
				}
				for _, tid := range taskIDs {
					if ok, tErr := rx.IsTaskReadable(tid); tErr == nil && ok {
						linkedIDs[tid] = true
					}
				}
			}
		}

		type entry struct {
			cursorKey string
			item      scopeItem
		}
		all := make([]entry, 0, len(rawItems))
		lowerFilter := strings.ToLower(nameFilter)
		for _, it := range rawItems {
			switch {
			case parent == nil:
				if it.Kind != "repository" && it.Kind != "task" {
					continue
				}
			case parent.Kind == "repository":
				if it.Kind != "worktree" || it.RepositoryID == nil || *it.RepositoryID != parent.RepositoryID {
					continue
				}
			case parent.Kind == "task":
				if !linkedIDs[it.ID] {
					continue
				}
			case parent.Kind == "worktree":
				if it.Kind != "task" || !linkedIDs[it.ID] {
					continue
				}
			default:
				continue
			}

			view, nameOK := buildScopeItem(rx, it)
			if !nameOK {
				namesComplete = false
			}
			if lowerFilter != "" {
				var matched bool
				if it.Kind == "task" && !nameOK {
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
			all = append(all, entry{cursorKey: it.CursorKey, item: view})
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
			c := rem[limit-1].cursorKey
			nextCur = &c
			rem = rem[:limit]
		}
		items = make([]scopeItem, 0, len(rem))
		for _, sc := range rem {
			items = append(items, sc.item)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	var matchingOut any
	if nameFilter == "" || namesComplete {
		matchingOut = strconv.FormatInt(total, 10)
	}
	return map[string]any{
		"items":            items,
		"query":            map[string]any{"parent": parent, "name": nameFilter},
		"frontier":         strconv.FormatUint(frontier, 10),
		"next_cursor":      nextCur,
		"parent_available": parentAvailable,
		"complete":         parentAvailable,
		"names_complete":   namesComplete,
		"matching_count":   matchingOut,
	}, nil
}

func buildScopeItem(rx *store.ReadTx, it store.ScopeDirectoryItem) (scopeItem, bool) {
	switch it.Kind {
	case "repository":
		label, pathHint := it.ID, ""
		var restrictions []string
		if repo, err := rx.GetRepository(it.ID); err == nil && repo != nil {
			pathHint = repo.CurrentPath
			if base, ok := pathBasename(repo.CurrentPath); ok {
				label = base
			}
			if repo.UserDisabled {
				restrictions = append(restrictions, "已禁用读取")
			}
			if repo.TrustRevoked {
				restrictions = append(restrictions, "仓库信任已撤销")
			}
		}
		return scopeItem{
			Selection:         scopeInput{Kind: "repository", RepositoryID: it.ID},
			Label:             SlicePrefix(label, 160),
			KindLabel:         "项目",
			Lifecycle:         "active",
			PathHint:          pathHint,
			TitleState:        "metadata",
			RestrictionLabels: restrictions,
			HasChildren:       it.HasChildren,
		}, true
	case "worktree":
		label, pathHint, lifecycle := "工作树 "+it.ID, "", "active"
		var restrictions []string
		if wt, err := rx.GetCurrentWorktree(it.ID); err == nil && wt != nil {
			lifecycle = wt.Lifecycle
			if wt.CurrentPath != nil && *wt.CurrentPath != "" {
				pathHint = *wt.CurrentPath
				if base, ok := pathBasename(*wt.CurrentPath); ok {
					label = base
				}
			}
			if lifecycle != "active" {
				restrictions = append(restrictions, "工作树非活跃状态")
			}
		}
		return scopeItem{
			Selection:         scopeInput{Kind: "worktree", WorktreeID: it.ID},
			Label:             SlicePrefix(label, 160),
			KindLabel:         "分支",
			Lifecycle:         lifecycle,
			PathHint:          pathHint,
			TitleState:        "metadata",
			RestrictionLabels: restrictions,
			HasChildren:       it.HasChildren,
		}, true
	default:
		label, lifecycle, titleState, nameComplete := "任务 "+ShortRef(it.ID), "active", "metadata", true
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
		return scopeItem{
			Selection:   scopeInput{Kind: "task", TaskID: it.ID},
			Label:       SlicePrefix(label, 160),
			KindLabel:   "任务",
			Lifecycle:   lifecycle,
			TitleState:  titleState,
			HasChildren: it.HasChildren && readable,
		}, nameComplete
	}
}
