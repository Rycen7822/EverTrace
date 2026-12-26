package web

import (
	"context"
	"path"
	"strconv"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/store"
)

func (s *Server) handleReadScopes(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "after", "expected_frontier", "limit") {
		return nil, errInvalidInput()
	}
	expectedFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "expected_frontier", true)
	if err != nil {
		return nil, err
	}
	limit, err := parseOptionalLimit(payload, 32, 64)
	if err != nil {
		return nil, err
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
	if hasAfter {
		if !strings.HasPrefix(afterStr, "object:work:") {
			return nil, errInvalidInput()
		}
		afterCursor = afterStr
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

func pathBasename(p string) (string, bool) {
	base := path.Base(strings.TrimRight(p, "/"))
	if base == "" || base == "." || base == "/" || base == ".." {
		return "", false
	}
	return base, true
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
				if base, ok := pathBasename(*wt.CurrentPath); ok {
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
	default:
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
				if base, ok := pathBasename(r.CurrentPath); ok {
					return prefix + "：" + base
				}
			}
		}
		return prefix + "：" + ShortRef(repoID)
	default:
		return TranslateEnum(string(scope.Kind))
	}
}
