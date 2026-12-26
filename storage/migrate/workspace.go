package migrate

import (
	"encoding/json"
	"fmt"

	"evertrace/storage/store"
)

func (m *migrator) migrateWorkspaceAndCatalog() error {
	repoRows, err := m.queryPrefixRows("object:work:repository:")
	if err != nil {
		return err
	}
	for _, r := range repoRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var repo struct {
			RepositoryID        string  `json:"repository_id"`
			RepositoryRevision  int64   `json:"repository_revision"`
			PredecessorRevision *int64  `json:"predecessor_revision"`
			DerivedFrom         *string `json:"derived_from"`
			ObjectFormat        *string `json:"object_format"`
			CommonDirFilesystem *struct {
				Device uint64 `json:"device"`
				Inode  uint64 `json:"inode"`
			} `json:"common_dir_filesystem"`
			CurrentPath     string `json:"current_path"`
			UserDisabled    bool   `json:"user_disabled"`
			CapabilityState *struct {
				TrustRevoked            bool    `json:"trust_revoked"`
				RevalidatedInventoryRef *string `json:"revalidated_inventory_ref"`
			} `json:"capability_state"`
			RecordedAtUS int64 `json:"recorded_at_us"`
		}
		if err := json.Unmarshal(rawVal, &repo); err != nil {
			return fmt.Errorf("migrate: parse repository %q: %w", r.RowID, err)
		}
		if m.purgedRepos[repo.RepositoryID] {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		objFmt := "sha1"
		if repo.ObjectFormat != nil && *repo.ObjectFormat != "" {
			objFmt = *repo.ObjectFormat
		}
		var dev, ino int64
		if repo.CommonDirFilesystem != nil {
			dev = int64(repo.CommonDirFilesystem.Device)
			ino = int64(repo.CommonDirFilesystem.Inode)
		}
		var trustRevoked bool
		var revalInv *string
		if repo.CapabilityState != nil {
			trustRevoked = repo.CapabilityState.TrustRevoked
			revalInv = repo.CapabilityState.RevalidatedInventoryRef
		}
		if err := m.tx.UpsertRepository(store.Repository{
			RepositoryID:           repo.RepositoryID,
			RepositoryRevision:     repo.RepositoryRevision,
			PredecessorRevision:    repo.PredecessorRevision,
			DerivedFrom:            repo.DerivedFrom,
			ObjectFormat:           objFmt,
			CommonDirDev:           dev,
			CommonDirIno:           ino,
			CurrentPath:            repo.CurrentPath,
			UserDisabled:           repo.UserDisabled,
			TrustRevoked:           trustRevoked,
			RevalidatedInventoryID: revalInv,
			RecordedAtUS:           repo.RecordedAtUS,
			UpdatedSeq:             r.Seq,
			PayloadJSON:            string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert repository %s: %w", repo.RepositoryID, err)
		}
		m.liveEntityIDs[repo.RepositoryID] = true
		m.report.Counts.Repositories++
	}

	wtRows, err := m.queryPrefixRows("object:work:worktree:")
	if err != nil {
		return err
	}
	wtByIDRev := make(map[string]store.Worktree)
	addWT := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wt struct {
			WorktreeID       string  `json:"worktree_instance_id"`
			WorktreeRevision int64   `json:"worktree_revision"`
			RepositoryID     string  `json:"repository_instance_id"`
			Kind             string  `json:"kind"`
			Lifecycle        string  `json:"lifecycle"`
			CurrentPath      *string `json:"current_path"`
			CurrentSnapshot  *string `json:"current_snapshot_id"`
			RecreatedFrom    *string `json:"recreated_from_worktree_instance_id"`
			RecordedAtUS     int64   `json:"recorded_at_us"`
		}
		if err := json.Unmarshal(rawVal, &wt); err != nil {
			return fmt.Errorf("migrate: parse worktree %q: %w", r.RowID, err)
		}
		if wt.WorktreeID == "" {
			return nil
		}
		if m.purgedRepos[wt.RepositoryID] || m.isRepoPurged(r.RepositoryID) {
			m.purgedWorktrees[wt.WorktreeID] = true
			m.purgedRevs[fmt.Sprintf("%s@%d", wt.WorktreeID, wt.WorktreeRevision)] = true
			m.report.Counts.FilteredPurgedRepoRows++
			return nil
		}
		m.worktreeRepoMap[wt.WorktreeID] = wt.RepositoryID
		key := fmt.Sprintf("%s@%d", wt.WorktreeID, wt.WorktreeRevision)
		wtByIDRev[key] = store.Worktree{
			WorktreeID:              wt.WorktreeID,
			WorktreeRevision:        wt.WorktreeRevision,
			RepositoryID:            wt.RepositoryID,
			Kind:                    wt.Kind,
			Lifecycle:               wt.Lifecycle,
			CurrentPath:             wt.CurrentPath,
			CurrentSnapshotID:       wt.CurrentSnapshot,
			RecreatedFromWorktreeID: wt.RecreatedFrom,
			RecordedAtUS:            wt.RecordedAtUS,
			UpdatedSeq:              r.Seq,
			PayloadJSON:             string(rawVal),
		}
		return nil
	}
	for _, r := range m.jData.historicalWTs {
		if err := addWT(r); err != nil {
			return err
		}
	}
	for _, r := range wtRows {
		if err := addWT(r); err != nil {
			return err
		}
	}
	wtList := make([]store.Worktree, 0, len(wtByIDRev))
	for _, wt := range wtByIDRev {
		wtList = append(wtList, wt)
	}
	sortAndMarkCurrent(wtList, func(w *store.Worktree) (string, int64, string) {
		return w.WorktreeID, w.WorktreeRevision, ""
	}, func(w *store.Worktree, cur bool) { w.IsCurrent = cur })
	for _, wt := range wtList {
		if err := m.tx.UpsertWorktree(wt); err != nil {
			return fmt.Errorf("migrate: upsert worktree %s: %w", wt.WorktreeID, err)
		}
		m.liveEntityIDs[fmt.Sprintf("%s@%d", wt.WorktreeID, wt.WorktreeRevision)] = true
		if wt.IsCurrent {
			m.liveEntityIDs[wt.WorktreeID] = true
			m.report.Counts.Worktrees++
		}
	}

	snapRows, err := m.queryPrefixRows("object:work:worktree_snapshot:")
	if err != nil {
		return err
	}
	for _, r := range snapRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var snap struct {
			SnapshotID    string  `json:"worktree_snapshot_id"`
			WorktreeID    string  `json:"worktree_instance_id"`
			BranchRef     *string `json:"branch_ref"`
			HeadOID       *string `json:"head_oid"`
			CaptureStatus string  `json:"capture_status"`
			CapturedAtUS  int64   `json:"captured_at_us"`
		}
		if err := json.Unmarshal(rawVal, &snap); err != nil {
			return fmt.Errorf("migrate: parse worktree_snapshot %q: %w", r.RowID, err)
		}
		repoID := ""
		if r.RepositoryID != nil {
			repoID = *r.RepositoryID
		}
		if repoID == "" {
			repoID = m.worktreeRepoMap[snap.WorktreeID]
		}
		if m.purgedRepos[repoID] || m.purgedWorktrees[snap.WorktreeID] || m.isWorktreePurged(r.WorktreeID) {
			if m.purgedRepos[repoID] && snap.WorktreeID != "" {
				m.purgedWorktrees[snap.WorktreeID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if err := m.tx.UpsertWorktreeSnapshot(store.WorktreeSnapshot{
			WorktreeSnapshotID: snap.SnapshotID,
			WorktreeID:         snap.WorktreeID,
			RepositoryID:       repoID,
			BranchRef:          snap.BranchRef,
			HeadOID:            snap.HeadOID,
			CaptureStatus:      snap.CaptureStatus,
			RecordedAtUS:       snap.CapturedAtUS,
			UpdatedSeq:         r.Seq,
			PayloadJSON:        string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert worktree_snapshot %s: %w", snap.SnapshotID, err)
		}
		m.liveEntityIDs[snap.SnapshotID] = true
		m.report.Counts.WorktreeSnapshots++
	}

	trRows, err := m.queryPrefixRows("object:work:worktree_transition:")
	if err != nil {
		return err
	}
	trByKey := make(map[string]store.WorktreeTransition)
	addTR := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var tr struct {
			ID                string  `json:"worktree_transition_id"`
			Revision          int64   `json:"transition_revision"`
			FromWorktreeID    string  `json:"from_worktree_instance_id"`
			ToWorktreeID      string  `json:"to_worktree_instance_id"`
			FromSnapshotID    *string `json:"from_snapshot_id"`
			ToSnapshotID      *string `json:"to_snapshot_id"`
			Kind              string  `json:"kind"`
			LineageAssessment string  `json:"lineage_assessment"`
			SourceWatermark   int64   `json:"source_watermark"`
			Actionable        bool    `json:"actionable"`
		}
		if err := json.Unmarshal(rawVal, &tr); err != nil {
			return fmt.Errorf("migrate: parse worktree_transition %q: %w", r.RowID, err)
		}
		if tr.ID == "" {
			return nil
		}
		if tr.Revision == 0 {
			tr.Revision = 1
		}
		if m.isRepoPurged(r.RepositoryID) || m.purgedWorktrees[tr.FromWorktreeID] || m.purgedWorktrees[tr.ToWorktreeID] {
			m.purgedRevs[fmt.Sprintf("%s@%d", tr.ID, tr.Revision)] = true
			m.report.Counts.FilteredPurgedRepoRows++
			return nil
		}
		key := fmt.Sprintf("%s@%d", tr.ID, tr.Revision)
		trByKey[key] = store.WorktreeTransition{
			WorktreeTransitionID: tr.ID,
			TransitionRevision:   tr.Revision,
			FromWorktreeID:       tr.FromWorktreeID,
			ToWorktreeID:         tr.ToWorktreeID,
			FromSnapshotID:       tr.FromSnapshotID,
			ToSnapshotID:         tr.ToSnapshotID,
			Kind:                 tr.Kind,
			LineageAssessment:    tr.LineageAssessment,
			SourceWatermark:      tr.SourceWatermark,
			Actionable:           tr.Actionable,
			UpdatedSeq:           r.Seq,
			PayloadJSON:          string(rawVal),
		}
		return nil
	}
	for _, r := range m.jData.historicalWTTrans {
		if err := addTR(r); err != nil {
			return err
		}
	}
	for _, r := range trRows {
		if err := addTR(r); err != nil {
			return err
		}
	}
	trList := make([]store.WorktreeTransition, 0, len(trByKey))
	for _, tr := range trByKey {
		trList = append(trList, tr)
	}
	sortAndMarkCurrent(trList, func(t *store.WorktreeTransition) (string, int64, string) {
		return t.WorktreeTransitionID, t.TransitionRevision, ""
	}, func(t *store.WorktreeTransition, cur bool) { t.IsCurrent = cur })
	for _, tr := range trList {
		if err := m.tx.UpsertWorktreeTransition(tr); err != nil {
			return fmt.Errorf("migrate: upsert worktree_transition %s: %w", tr.WorktreeTransitionID, err)
		}
		m.liveEntityIDs[fmt.Sprintf("%s@%d", tr.WorktreeTransitionID, tr.TransitionRevision)] = true
		if tr.IsCurrent {
			m.liveEntityIDs[tr.WorktreeTransitionID] = true
			m.report.Counts.WorktreeTransitions++
		}
	}

	invRows, err := m.queryPrefixRows("object:evidence:capability_inventory:")
	if err != nil {
		return err
	}
	for _, r := range invRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var inv struct {
			JobID        string `json:"job_id"`
			RepositoryID string `json:"repository_id"`
			WorktreeID   string `json:"worktree_id"`
			Cwd          string `json:"cwd"`
			Context      *struct {
				RepositoryID string `json:"repository_id"`
				WorktreeID   string `json:"worktree_id"`
				Cwd          string `json:"cwd"`
			} `json:"context"`
			RepositoryRevision int64  `json:"repository_revision"`
			SnapshotCasRef     string `json:"snapshot_cas_ref"`
			RecordedAtUS       int64  `json:"recorded_at_us"`
		}
		if err := json.Unmarshal(rawVal, &inv); err != nil {
			return fmt.Errorf("migrate: parse capability_inventory %q: %w", r.RowID, err)
		}
		if inv.Context != nil {
			if inv.RepositoryID == "" {
				inv.RepositoryID = inv.Context.RepositoryID
			}
			if inv.WorktreeID == "" {
				inv.WorktreeID = inv.Context.WorktreeID
			}
			if inv.Cwd == "" {
				inv.Cwd = inv.Context.Cwd
			}
		}
		if m.purgedRepos[inv.RepositoryID] || m.isRepoPurged(r.RepositoryID) ||
			m.purgedWorktrees[inv.WorktreeID] || m.isWorktreePurged(r.WorktreeID) {
			if (m.purgedRepos[inv.RepositoryID] || m.isRepoPurged(r.RepositoryID)) && inv.WorktreeID != "" {
				m.purgedWorktrees[inv.WorktreeID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if err := m.tx.UpsertCapabilityInventory(store.CapabilityInventory{
			JobID:              inv.JobID,
			RepositoryID:       inv.RepositoryID,
			WorktreeID:         inv.WorktreeID,
			Cwd:                inv.Cwd,
			RepositoryRevision: inv.RepositoryRevision,
			SnapshotCasRef:     inv.SnapshotCasRef,
			RecordedAtUS:       inv.RecordedAtUS,
			UpdatedSeq:         r.Seq,
			PayloadJSON:        string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert capability_inventory %s: %w", inv.JobID, err)
		}
		m.report.Counts.CapabilityInventories++
	}

	taskRows, err := m.queryPrefixRows("object:work:task:")
	if err != nil {
		return err
	}
	type taskScopeMembership struct {
		RepositoryInstanceID *string  `json:"repository_instance_id"`
		RepositoryID         *string  `json:"repository_id"`
		WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
		WorktreeID           *string  `json:"worktree_id"`
		WorktreeInstanceID   *string  `json:"worktree_instance_id"`
	}
	isTaskScopeMembershipPurged := func(sm taskScopeMembership) bool {
		repoID := firstNonEmptyPtr(sm.RepositoryInstanceID, sm.RepositoryID)
		if m.isRepoPurged(repoID) {
			return true
		}
		if hasNonEmptyPtr(repoID) {
			return false
		}
		wtCount := 0
		for _, wid := range sm.WorktreeInstanceIDs {
			if wid == "" {
				continue
			}
			wtCount++
			if !m.purgedWorktrees[wid] {
				return false
			}
		}
		for _, wptr := range []*string{sm.WorktreeID, sm.WorktreeInstanceID} {
			if !hasNonEmptyPtr(wptr) {
				continue
			}
			wtCount++
			if !m.purgedWorktrees[*wptr] {
				return false
			}
		}
		return wtCount > 0
	}
	taskByRev := make(map[string]store.Task)
	purgedTaskCandidates := make(map[string]bool)
	taskHasLiveScope := make(map[string]bool)
	addTask := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var tk struct {
			TaskID           string                `json:"task_id"`
			RevisionID       string                `json:"revision_id"`
			Lifecycle        string                `json:"lifecycle"`
			CanonicalGoal    string                `json:"canonical_goal"`
			CreatedAtUS      int64                 `json:"created_at_us"`
			ScopeMemberships []taskScopeMembership `json:"scope_memberships"`
		}
		if err := json.Unmarshal(rawVal, &tk); err != nil {
			return fmt.Errorf("migrate: parse task %q: %w", r.RowID, err)
		}
		if tk.RevisionID == "" || tk.TaskID == "" {
			return nil
		}
		revPurged := m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID)
		if !revPurged && len(tk.ScopeMemberships) > 0 {
			allPurged := true
			for _, sm := range tk.ScopeMemberships {
				if !isTaskScopeMembershipPurged(sm) {
					allPurged = false
					break
				}
			}
			revPurged = allPurged
		}
		if revPurged {
			if !m.purgedRevs[tk.RevisionID] {
				m.report.Counts.FilteredPurgedRepoRows++
			}
			m.purgedRevs[tk.RevisionID] = true
			purgedTaskCandidates[tk.TaskID] = true
			return nil
		}
		if len(tk.ScopeMemberships) > 0 || hasNonEmptyPtr(r.RepositoryID) || hasNonEmptyPtr(r.WorktreeID) {
			taskHasLiveScope[tk.TaskID] = true
		}
		occ, ing := m.timesForSeq(r.Seq, tk.CreatedAtUS)
		taskByRev[tk.RevisionID] = store.Task{
			RevisionID:    tk.RevisionID,
			TaskID:        tk.TaskID,
			Lifecycle:     tk.Lifecycle,
			CanonicalGoal: tk.CanonicalGoal,
			CreatedAtUS:   tk.CreatedAtUS,
			OccurredAtUS:  occ,
			IngestedAtUS:  ing,
			UpdatedSeq:    r.Seq,
			PayloadJSON:   string(rawVal),
		}
		return nil
	}
	for _, r := range m.jData.historicalTasks {
		if err := addTask(r); err != nil {
			return err
		}
	}
	for _, r := range taskRows {
		if err := addTask(r); err != nil {
			return err
		}
	}
	liveTaskIDs := make(map[string]bool, len(taskByRev))
	for _, tk := range taskByRev {
		liveTaskIDs[tk.TaskID] = true
	}
	for tid := range purgedTaskCandidates {
		if !liveTaskIDs[tid] {
			m.purgedTasks[tid] = true
		}
	}

	wsRows, err := m.queryPrefixRows("object:work:workstream:")
	if err != nil {
		return err
	}
	wsByRev := make(map[string]store.Workstream)
	purgedWSCandidates := make(map[string]bool)
	purgedRefTasks := make(map[string]bool)
	liveRefTasks := make(map[string]bool)
	addWS := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ws struct {
			WorkstreamID        string   `json:"workstream_id"`
			RevisionID          string   `json:"revision_id"`
			TaskID              string   `json:"task_id"`
			RepositoryID        *string  `json:"repository_instance_id"`
			ActiveWorktreeID    *string  `json:"active_worktree_instance_id"`
			WorktreeInstanceIDs []string `json:"worktree_instance_ids"`
			Status              string   `json:"status"`
		}
		if err := json.Unmarshal(rawVal, &ws); err != nil {
			return fmt.Errorf("migrate: parse workstream %q: %w", r.RowID, err)
		}
		if ws.RevisionID == "" || ws.WorkstreamID == "" {
			return nil
		}
		if ws.TaskID == "" && r.TaskID != nil {
			ws.TaskID = *r.TaskID
		}
		if ws.RepositoryID == nil {
			ws.RepositoryID = r.RepositoryID
		}
		if ws.ActiveWorktreeID == nil {
			ws.ActiveWorktreeID = r.WorktreeID
		}
		if m.isRepoPurged(ws.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(ws.ActiveWorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.anyWorktreePurged(ws.WorktreeInstanceIDs) || m.purgedTasks[ws.TaskID] {
			if !m.purgedRevs[ws.RevisionID] {
				m.report.Counts.FilteredPurgedRepoRows++
			}
			m.purgedRevs[ws.RevisionID] = true
			purgedWSCandidates[ws.WorkstreamID] = true
			if ws.TaskID != "" {
				purgedRefTasks[ws.TaskID] = true
			}
			return nil
		}
		if ws.TaskID != "" {
			liveRefTasks[ws.TaskID] = true
		}
		wsByRev[ws.RevisionID] = store.Workstream{
			RevisionID:   ws.RevisionID,
			WorkstreamID: ws.WorkstreamID,
			TaskID:       ws.TaskID,
			RepositoryID: ws.RepositoryID,
			WorktreeID:   ws.ActiveWorktreeID,
			Status:       ws.Status,
			UpdatedSeq:   r.Seq,
			PayloadJSON:  string(rawVal),
		}
		return nil
	}
	for _, r := range m.jData.historicalStreams {
		if err := addWS(r); err != nil {
			return err
		}
	}
	for _, r := range wsRows {
		if err := addWS(r); err != nil {
			return err
		}
	}
	liveWSIDs := make(map[string]bool, len(wsByRev))
	for _, ws := range wsByRev {
		liveWSIDs[ws.WorkstreamID] = true
	}
	for wsID := range purgedWSCandidates {
		if !liveWSIDs[wsID] {
			m.purgedWorkstreams[wsID] = true
		}
	}

	wbRows, err := m.queryPrefixRows("object:work:work_binding:")
	if err != nil {
		return err
	}
	m.cachedWBRows = wbRows
	for _, r := range wbRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wb struct {
			PrimaryBinding *struct {
				TaskID       *string `json:"task_id"`
				WorkstreamID *string `json:"workstream_id"`
			} `json:"primary_binding"`
		}
		if err := json.Unmarshal(rawVal, &wb); err != nil {
			continue
		}
		var pbTask, pbWS *string
		if wb.PrimaryBinding != nil {
			pbTask = wb.PrimaryBinding.TaskID
			pbWS = wb.PrimaryBinding.WorkstreamID
		}
		taskID := firstNonEmptyPtr(pbTask, r.TaskID)
		wsID := firstNonEmptyPtr(pbWS, r.WorkstreamID)
		if taskID == nil {
			continue
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isWorkstreamPurged(wsID) {
			purgedRefTasks[*taskID] = true
		} else if hasNonEmptyPtr(r.RepositoryID) || hasNonEmptyPtr(r.WorktreeID) ||
			(wsID != nil && liveWSIDs[*wsID]) {
			liveRefTasks[*taskID] = true
		}
	}
	for tid := range purgedRefTasks {
		if !taskHasLiveScope[tid] && !liveRefTasks[tid] {
			m.purgedTasks[tid] = true
		}
	}
	for revID, tk := range taskByRev {
		if m.purgedTasks[tk.TaskID] {
			delete(taskByRev, revID)
			m.purgedRevs[revID] = true
			m.report.Counts.FilteredPurgedRepoRows++
		}
	}
	for revID, ws := range wsByRev {
		if m.purgedTasks[ws.TaskID] {
			delete(wsByRev, revID)
			m.purgedRevs[revID] = true
			purgedWSCandidates[ws.WorkstreamID] = true
			m.report.Counts.FilteredPurgedRepoRows++
		}
	}
	clear(liveWSIDs)
	for _, ws := range wsByRev {
		liveWSIDs[ws.WorkstreamID] = true
	}
	for wsID := range purgedWSCandidates {
		if !liveWSIDs[wsID] {
			m.purgedWorkstreams[wsID] = true
		}
	}

	taskList := make([]store.Task, 0, len(taskByRev))
	for _, tk := range taskByRev {
		taskList = append(taskList, tk)
	}
	sortAndMarkCurrent(taskList, func(t *store.Task) (string, int64, string) {
		return t.TaskID, t.UpdatedSeq, t.RevisionID
	}, func(t *store.Task, cur bool) { t.IsCurrent = cur })
	for _, tk := range taskList {
		if err := m.tx.UpsertTask(tk); err != nil {
			return fmt.Errorf("migrate: upsert task %s: %w", tk.RevisionID, err)
		}
		m.searchInputs.tasks = append(m.searchInputs.tasks, tk)
		m.liveEntityIDs[tk.RevisionID] = true
		if tk.IsCurrent {
			m.liveEntityIDs[tk.TaskID] = true
			m.report.Counts.Tasks++
		}
	}

	wsList := make([]store.Workstream, 0, len(wsByRev))
	for _, ws := range wsByRev {
		wsList = append(wsList, ws)
	}
	sortAndMarkCurrent(wsList, func(w *store.Workstream) (string, int64, string) {
		return w.WorkstreamID, w.UpdatedSeq, w.RevisionID
	}, func(w *store.Workstream, cur bool) { w.IsCurrent = cur })
	for _, ws := range wsList {
		if err := m.tx.UpsertWorkstream(ws); err != nil {
			return fmt.Errorf("migrate: upsert workstream %s: %w", ws.RevisionID, err)
		}
		m.searchInputs.workstreams = append(m.searchInputs.workstreams, ws)
		m.liveEntityIDs[ws.RevisionID] = true
		if ws.IsCurrent {
			m.liveEntityIDs[ws.WorkstreamID] = true
			m.report.Counts.Workstreams++
		}
	}

	sessRows, err := m.queryPrefixRows("runtime:session_import:")
	if err != nil {
		return err
	}
	for _, r := range sessRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var sc struct {
			SessionID        string  `json:"session_id"`
			SourceInstanceID *string `json:"source_instance_id"`
			Revision         int64   `json:"revision"`
			AccessDecision   *string `json:"access_decision"`
			BodyState        string  `json:"body_state"`
			SourceEventSeq   int64   `json:"source_event_seq"`
			Metadata         struct {
				SourcePath              string  `json:"source_path"`
				SourceFormat            string  `json:"source_format"`
				StartedAtUS             *int64  `json:"started_at_us"`
				EndedAtUS               *int64  `json:"ended_at_us"`
				Host                    *string `json:"host"`
				ModelProfile            *string `json:"model_profile"`
				Title                   *string `json:"title"`
				IsSubagent              bool    `json:"is_subagent"`
				SourceMissing           bool    `json:"source_missing"`
				WorkspaceHint           *string `json:"workspace_hint"`
				WorkspaceResolutionKind string  `json:"workspace_resolution_kind"`
				ResolvedRepoID          *string `json:"resolved_repository_instance_id"`
				ResolvedWTID            *string `json:"resolved_worktree_instance_id"`
				ProspectiveOrigin       *struct {
					Closed bool `json:"closed"`
				} `json:"prospective_origin"`
				FileSize          int64  `json:"file_size"`
				FileMtimeUS       int64  `json:"file_mtime_us"`
				SourceFingerprint string `json:"source_fingerprint"`
				SourceRevision    string `json:"source_revision"`
				MetadataState     string `json:"metadata_state"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(rawVal, &sc); err != nil {
			return fmt.Errorf("migrate: parse session_import %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(sc.Metadata.ResolvedRepoID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(sc.Metadata.ResolvedWTID) || m.isWorktreePurged(r.WorktreeID) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		sourceKey := sc.SessionID
		if sc.SourceInstanceID != nil && *sc.SourceInstanceID != "" {
			sourceKey = *sc.SourceInstanceID
		}
		var prospClosed *bool
		if sc.Metadata.ProspectiveOrigin != nil {
			c := sc.Metadata.ProspectiveOrigin.Closed
			prospClosed = &c
		}
		seq := r.Seq
		if sc.SourceEventSeq > 0 {
			seq = sc.SourceEventSeq
		}
		updatedAt := store.ComputeSessionUpdatedAtUS(sc.Metadata.StartedAtUS, sc.Metadata.EndedAtUS, sc.Metadata.FileMtimeUS)
		if err := m.tx.UpsertSession(store.Session{
			SourceKey:               sourceKey,
			SessionID:               sc.SessionID,
			SourceInstanceID:        sc.SourceInstanceID,
			Revision:                sc.Revision,
			SourcePath:              sc.Metadata.SourcePath,
			SourceFormat:            sc.Metadata.SourceFormat,
			SourceRevision:          sc.Metadata.SourceRevision,
			SourceFingerprint:       sc.Metadata.SourceFingerprint,
			Host:                    sc.Metadata.Host,
			ModelProfile:            sc.Metadata.ModelProfile,
			Title:                   sc.Metadata.Title,
			IsSubagent:              sc.Metadata.IsSubagent,
			SourceMissing:           sc.Metadata.SourceMissing,
			MetadataState:           sc.Metadata.MetadataState,
			BodyState:               sc.BodyState,
			AccessDecision:          sc.AccessDecision,
			WorkspaceResolutionKind: sc.Metadata.WorkspaceResolutionKind,
			WorkspaceHint:           sc.Metadata.WorkspaceHint,
			ResolvedRepositoryID:    sc.Metadata.ResolvedRepoID,
			ResolvedWorktreeID:      sc.Metadata.ResolvedWTID,
			ProspectiveOriginClosed: prospClosed,
			FileSize:                sc.Metadata.FileSize,
			FileMtimeUS:             sc.Metadata.FileMtimeUS,
			StartedAtUS:             sc.Metadata.StartedAtUS,
			EndedAtUS:               sc.Metadata.EndedAtUS,
			UpdatedAtUS:             updatedAt,
			UpdatedSeq:              seq,
			MetadataJSON:            string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert session %s: %w", sourceKey, err)
		}
		m.report.Counts.Sessions++
	}

	wmRows, err := m.queryPrefixRows("runtime:watermark:source:")
	if err != nil {
		return err
	}
	for _, r := range wmRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wm struct {
			SourceInstanceID      string  `json:"source_instance_id"`
			SourceRevision        string  `json:"source_revision"`
			SourceSequence        int64   `json:"source_sequence"`
			ConfirmedPrefixDigest *string `json:"confirmed_prefix_digest"`
			EarlierPrefix         *struct {
				FenceByte    int64   `json:"fence_byte"`
				ThroughByte  int64   `json:"through_byte"`
				PrefixDigest *string `json:"prefix_digest"`
			} `json:"earlier_prefix"`
		}
		if err := json.Unmarshal(rawVal, &wm); err != nil {
			return fmt.Errorf("migrate: parse source_watermark %q: %w", r.RowID, err)
		}
		if wm.SourceInstanceID == "" || wm.SourceRevision == "" {
			continue
		}
		var ef, et *int64
		var ed *string
		if wm.EarlierPrefix != nil {
			f, t := wm.EarlierPrefix.FenceByte, wm.EarlierPrefix.ThroughByte
			ef, et, ed = &f, &t, wm.EarlierPrefix.PrefixDigest
		}
		if err := m.tx.UpsertSourceWatermark(store.SourceWatermark{
			SourceInstanceID:      wm.SourceInstanceID,
			SourceRevision:        wm.SourceRevision,
			RevisionMode:          "append",
			AdmissionSeq:          r.Seq,
			SourceSequence:        wm.SourceSequence,
			ConfirmedPrefixDigest: wm.ConfirmedPrefixDigest,
			EarlierFenceByte:      ef,
			EarlierThroughByte:    et,
			EarlierPrefixDigest:   ed,
			UpdatedSeq:            r.Seq,
		}); err != nil {
			return fmt.Errorf("migrate: upsert source_watermark %s/%s: %w", wm.SourceInstanceID, wm.SourceRevision, err)
		}
		m.report.Counts.SourceWatermarks++
	}

	laneRows, err := m.queryPrefixRows("object:work:execution_lane:")
	if err != nil {
		return err
	}
	receiptByLane := make(map[string]legacyObjectRow)
	capRecRows, err := m.queryPrefixRows("object:evidence:capture_receipt:")
	if err != nil {
		return err
	}
	for _, r := range capRecRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var cr struct {
			ExecutionLaneID string `json:"execution_lane_id"`
		}
		if json.Unmarshal(rawVal, &cr) == nil && cr.ExecutionLaneID != "" {
			if prev, exists := receiptByLane[cr.ExecutionLaneID]; !exists || r.Seq > prev.Seq || (r.Seq == prev.Seq && r.RowID > prev.RowID) {
				receiptByLane[cr.ExecutionLaneID] = r
			}
		}
	}
	for _, r := range laneRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var lane struct {
			ExecutionLaneID  string `json:"execution_lane_id"`
			LaneRevision     int64  `json:"lane_revision"`
			Status           string `json:"status"`
			ActiveReceiptRev string `json:"active_capture_receipt_revision_id"`
		}
		if err := json.Unmarshal(rawVal, &lane); err != nil {
			return fmt.Errorf("migrate: parse execution_lane %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		var recJSON *string
		var recRev *string
		if lane.ActiveReceiptRev != "" {
			recRev = strPtr(lane.ActiveReceiptRev)
		}
		if cr, ok := receiptByLane[lane.ExecutionLaneID]; ok {
			s := string(unwrapValueOrRaw(cr.PayloadJSON))
			recJSON = &s
		}
		if err := m.tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID:    lane.ExecutionLaneID,
			LaneRevision:       lane.LaneRevision,
			Status:             lane.Status,
			Actionable:         lane.Status == "unresolved" || lane.Status == "interrupted_unconfirmed",
			LatestReceiptRevID: recRev,
			UpdatedSeq:         r.Seq,
			LaneJSON:           string(rawVal),
			ReceiptJSON:        recJSON,
		}); err != nil {
			return fmt.Errorf("migrate: upsert capture_lane %s: %w", lane.ExecutionLaneID, err)
		}
		m.report.Counts.CaptureLanes++
	}

	gapRows, err := m.queryPrefixRows("object:evidence:capture_gap_marker:")
	if err != nil {
		return err
	}
	for _, r := range gapRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var gap struct {
			MarkerID               string  `json:"marker_id"`
			SourceInstanceID       *string `json:"source_instance_id"`
			SourceRevision         *string `json:"source_revision"`
			SessionRef             string  `json:"session_ref"`
			Reconciled             bool    `json:"reconciled"`
			ReconciliationRevision int64   `json:"reconciliation_revision"`
		}
		if err := json.Unmarshal(rawVal, &gap); err != nil {
			return fmt.Errorf("migrate: parse capture_gap %q: %w", r.RowID, err)
		}
		if gap.MarkerID == "" {
			continue
		}
		if err := m.tx.UpsertCaptureGap(store.CaptureGap{
			MarkerID:               gap.MarkerID,
			SourceInstanceID:       gap.SourceInstanceID,
			SourceRevision:         gap.SourceRevision,
			SessionRef:             gap.SessionRef,
			Reconciled:             gap.Reconciled,
			ReconciliationRevision: gap.ReconciliationRevision,
			UpdatedSeq:             r.Seq,
			PayloadJSON:            string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert capture_gap %s: %w", gap.MarkerID, err)
		}
		m.report.Counts.CaptureGaps++
	}

	return nil
}
