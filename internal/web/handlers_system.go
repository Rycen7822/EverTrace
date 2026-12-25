package web

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"github.com/pelletier/go-toml/v2"
)

var diagStateLabels = map[string]string{
	"checked":      "正常",
	"unavailable":  "暂不可用",
	"inconsistent": "存在异常",
	"not_checked":  "未抽检",
	"not_run":      "未运行",
	"disabled":     "未启用",
	"exhausted":    "配额已满",
	"historical":   "历史累计",
}

var diagStateTones = map[string]string{
	"checked":      "ok",
	"inconsistent": "danger",
	"exhausted":    "warn",
	"unavailable":  "warn",
}

var hostStatusLabels = map[string]string{
	"not_run":          "尚未运行检查",
	"running":          "正在检测",
	"unavailable":      "暂不可用",
	"budget_exceeded":  "超出检查预算",
	"evidence_missing": "未观测到完整回执",
	"timed_out":        "检测超时",
	"identity_changed": "客户端身份已变更",
	"interrupted":      "检测已中断",
	"observed":         "通信链路正常",
}

var diagTableLabels = []struct {
	name  string
	label string
}{
	{"journal", "事件日志（journal）"},
	{"objects", "记忆与对象（objects）"},
	{"relations", "关联关系（relations）"},
	{"search", "检索索引（search）"},
}

var diagCheckLabels = map[string]string{
	"projection_checkpoints":       "视图检查点",
	"fts_metadata":                 "全文索引状态",
	"journal_content":              "事件日志内容抽检",
	"objects_rows":                 "已存储对象记录数",
	"relations_content":            "关联关系内容抽检",
	"search_content":               "检索索引内容抽检",
	"spool_metadata":               "采集暂存目录状态",
	"cas_metadata":                 "正文归档目录状态",
	"spool_frames":                 "暂存队列帧抽检",
	"cas_content":                  "归档正文抽检",
	"jobs_queued":                  "当前排队任务（总计）",
	"jobs_queued_primary":          "待处理主任务（导入/AI/维护）",
	"jobs_queued_normalization":    "待整理底层消息格式",
	"jobs_leased":                  "当前执行中任务",
	"jobs_failed_history":          "历史失败任务",
	"background_scheduler":         "后台任务调度器",
	"backup_create_history":        "历史成功备份次数",
	"backup_verify_history":        "历史备份校验次数",
	"backup_content_current":       "当前备份内容校验",
	"backup_manifest_sample":       "最近备份快照水位",
	"backup_sample_declared_bytes": "最近备份声明大小",
	"purge_current":                "项目清空记录数",
	"object_deletion_current":      "记忆遗忘记录数",
	"native_history_cleanup":       "底层历史清理",
	"llm_daily_calls":              "今日大模型调用",
	"llm_daily_input_tokens":       "今日输入 Token",
	"llm_daily_output_tokens":      "今日输出 Token",
	"llm_daily_wall_time_us":       "今日大模型耗时",
	"provider_connectivity":        "模型服务连通性",
	"acceptance_a_f":               "自动验收检查",
	"runtime_generation":           "运行代次",
	"runtime_snapshot_version":     "运行快照版本",
	"recovery_classifier_revision": "恢复分类器版本",
	"spool_high_watermark_bytes":   "暂存队列高水位",
	"spool_low_watermark_bytes":    "暂存队列低水位",
	"spool_max_main_files":         "暂存主文件上限",
}

var registeredHostIDs = map[string]bool{
	"codex_installed": true,
	"pi_installed":    true,
	"agy_installed":   true,
}

const unlimitedCountThreshold uint64 = 4_294_967_295

func isUnlimitedLimit(name string, limit *uint64) bool {
	if limit == nil {
		return false
	}
	thresh := unlimitedCountThreshold
	if strings.HasSuffix(name, "_us") {
		thresh = unlimitedCountThreshold * 1_000_000
	}
	return *limit >= thresh
}

func formatCommaUint64(v uint64) string {
	s := strconv.FormatUint(v, 10)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatDurationUS(us uint64) string {
	secs := float64(us) / 1_000_000.0
	if secs < 60 {
		return fmt.Sprintf("%.1f 秒", secs)
	}
	if secs < 3600 {
		return fmt.Sprintf("%.1f 分钟", secs/60.0)
	}
	return fmt.Sprintf("%.2f 小时", secs/3600.0)
}

func formatCompactUint64(v uint64) string {
	if v >= 1_000_000 {
		return fmt.Sprintf("%.2fM", float64(v)/1_000_000.0)
	}
	if v >= 10_000 {
		return fmt.Sprintf("%.1fK", float64(v)/1_000.0)
	}
	return formatCommaUint64(v)
}

func formatMetricValue(name string, v *uint64) (string, bool) {
	if v == nil {
		return "", false
	}
	if strings.HasSuffix(name, "_us") {
		return formatDurationUS(*v), true
	}
	if strings.HasSuffix(name, "_bytes") {
		return HumanBytes(*v), true
	}
	return formatCommaUint64(*v), true
}

func (s *Server) readConfigDocument(ctx context.Context) *SystemConfigDocView {
	if s.configRead != nil {
		doc, err := s.configRead(ctx)
		if err != nil || doc == nil {
			return nil
		}
		pending := ""
		if doc.PendingHash != nil {
			pending = *doc.PendingHash
		}
		return &SystemConfigDocView{
			ActiveHash:  doc.ActiveHash,
			PendingHash: pending,
			FileHash:    doc.FileHash,
			Source:      doc.Source,
		}
	}
	if s.cfgMgr == nil {
		return nil
	}
	src, fileHash, err := s.cfgMgr.ReadEditable(ctx)
	if err != nil {
		return nil
	}
	active, pendingPtr := s.cfgMgr.Status()
	pending := ""
	if pendingPtr != nil {
		pending = hex.EncodeToString(pendingPtr[:])
	}
	return &SystemConfigDocView{
		ActiveHash:  hex.EncodeToString(active[:]),
		PendingHash: pending,
		FileHash:    fileHash,
		Source:      src,
	}
}

// --- System Diagnostics (/api/read kind="system_diagnostics") ---

func (s *Server) handleReadSystemDiagnostics(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind") {
		return nil, errInvalidInput()
	}
	report, err := s.ops.Diagnostics(ctx)
	if err != nil {
		return nil, err
	}
	repoOverview, err := s.ops.RepositoryAccessOverview(ctx, nil, 64)
	if err != nil {
		repoOverview = &governance.RepoAccessOverview{Frontier: report.Frontier}
	}
	configDoc := s.readConfigDocument(ctx)

	// Build checks list & lookup map.
	type checkAux struct {
		raw       ipc.HumanDiagnosticCheck
		view      SystemCheckView
		unlimited bool
	}
	byName := make(map[string]checkAux, len(report.Diagnostics.Checks))
	checkViews := make([]SystemCheckView, 0, len(report.Diagnostics.Checks))
	for _, chk := range report.Diagnostics.Checks {
		unlimited := isUnlimitedLimit(chk.Name, chk.Limit)
		dispName := diagCheckLabels[chk.Name]
		if dispName == "" {
			dispName = chk.Name
		}
		stStr := string(chk.State)
		stateLabel := diagStateLabels[stStr]
		if stateLabel == "" {
			stateLabel = stStr
		}
		stateTone := diagStateTones[stStr]
		if stateTone == "" {
			stateTone = "neutral"
		}
		if chk.Name == "background_scheduler" && chk.State == ipc.HumanDiagDisabled {
			stateLabel = "已暂停（仅浏览）"
			stateTone = "warn"
		}

		cntLbl, hasCnt := formatMetricValue(chk.Name, chk.Count)
		limLbl, hasLim := "", false
		if unlimited {
			limLbl = "无限制"
			hasLim = true
		} else {
			limLbl, hasLim = formatMetricValue(chk.Name, chk.Limit)
		}
		remLbl, hasRem := "", false
		if !unlimited && chk.Limit != nil && chk.Count != nil {
			var rem uint64
			if *chk.Limit > *chk.Count {
				rem = *chk.Limit - *chk.Count
			}
			remLbl, hasRem = formatMetricValue(chk.Name, &rem)
		}

		cv := SystemCheckView{
			Name:              chk.Name,
			DisplayName:       dispName,
			StateTone:         stateTone,
			StateLabel:        stateLabel,
			HasCountLabel:     hasCnt,
			CountLabel:        cntLbl,
			HasLimitLabel:     hasLim,
			LimitLabel:        limLbl,
			HasRemainingLabel: hasRem,
			RemainingLabel:    remLbl,
		}
		checkViews = append(checkViews, cv)
		byName[chk.Name] = checkAux{raw: chk, view: cv, unlimited: unlimited}
	}

	// Registered hosts ("受管接入" -> "自动集成").
	hosts := make([]RegisteredHostView, 0, len(report.RegisteredHosts))
	var connectedNames []string
	for _, h := range report.RegisteredHosts {
		lbl := h.Label
		if lbl == "" {
			lbl = h.HostID
		}
		disp := strings.ReplaceAll(lbl, "受管接入", "自动集成")
		hosts = append(hosts, RegisteredHostView{
			HostID:         h.HostID,
			DisplayLabel:   disp,
			WiringVerified: h.WiringVerified,
		})
		if h.WiringVerified {
			short := strings.SplitN(lbl, "(", 2)[0]
			short = strings.SplitN(short, "（", 2)[0]
			connectedNames = append(connectedNames, strings.TrimSpace(short))
		}
	}

	// Repositories & disambiguated worktree labels.
	repos := make([]SystemRepositoryView, 0, len(repoOverview.Items))
	for _, r := range repoOverview.Items {
		labelCounts := make(map[string]int, len(r.Worktrees))
		for _, wt := range r.Worktrees {
			lbl := wt.WorktreeID.String()
			if wt.Label != nil && *wt.Label != "" {
				lbl = *wt.Label
			}
			labelCounts[lbl]++
		}
		wts := make([]SystemWorktreeView, 0, len(r.Worktrees))
		for _, wt := range r.Worktrees {
			wtStr := wt.WorktreeID.String()
			tail := wtStr
			if idx := strings.LastIndexByte(wtStr, '-'); idx >= 0 {
				tail = wtStr[idx+1:]
			}
			if len(tail) > 8 {
				tail = tail[len(tail)-8:]
			}
			disp := "wt:" + tail
			if wt.Label != nil && *wt.Label != "" {
				if labelCounts[*wt.Label] > 1 {
					disp = *wt.Label + " (" + tail + ")"
				} else {
					disp = *wt.Label
				}
			}
			wts = append(wts, SystemWorktreeView{
				WorktreeID:   wtStr,
				DisplayLabel: disp,
				HasPath:      wt.HasPath,
			})
		}
		invs := make([]SystemInventoryRefView, 0, len(r.LatestInventoryRefs))
		for _, inv := range r.LatestInventoryRefs {
			invs = append(invs, SystemInventoryRefView{
				JobID:              inv.JobID.String(),
				RepositoryRevision: uint64(inv.RepositoryRevision),
			})
		}
		dispName := ""
		if r.DisplayName != nil {
			dispName = *r.DisplayName
		}
		repos = append(repos, SystemRepositoryView{
			RepositoryID:        r.RepositoryID.String(),
			RepositoryRevision:  uint64(r.RepositoryRevision),
			DisplayName:         dispName,
			Purged:              r.Purged,
			ReadAllowed:         r.ReadAllowed,
			Worktrees:           wts,
			LatestInventoryRefs: invs,
		})
	}

	// 4 canonical table checkpoints.
	tables := make([]SystemTableView, 0, len(report.Diagnostics.Tables))
	for i, tbl := range report.Diagnostics.Tables {
		name, disp := fmt.Sprintf("table_%d", i), fmt.Sprintf("table_%d", i)
		if i < len(diagTableLabels) {
			name = diagTableLabels[i].name
			disp = diagTableLabels[i].label
		}
		var verPtr *int
		if tbl.Version != nil {
			v := int(*tbl.Version)
			verPtr = &v
		}
		var cpPtr *int64
		if tbl.Checkpoint != nil {
			v := int64(*tbl.Checkpoint)
			cpPtr = &v
		}
		tables = append(tables, SystemTableView{
			Name:        name,
			DisplayName: disp,
			Version:     verPtr,
			Checkpoint:  cpPtr,
		})
	}

	// Build KPI metrics matching system.py:_build_overview_metrics.
	schedAux, hasSched := byName["background_scheduler"]
	schedulerPaused := report.SchedulerPaused || (hasSched && schedAux.raw.State == ipc.HumanDiagDisabled)

	var primaryCount, normCount, leasedCount, failedCount, backupCount int64
	if a, ok := byName["jobs_queued_primary"]; ok && a.raw.Count != nil {
		primaryCount = int64(*a.raw.Count)
	} else if a, ok := byName["jobs_queued"]; ok && a.raw.Count != nil {
		primaryCount = int64(*a.raw.Count)
	}
	if a, ok := byName["jobs_queued_normalization"]; ok && a.raw.Count != nil {
		normCount = int64(*a.raw.Count)
	}
	if !schedulerPaused {
		if a, ok := byName["jobs_leased"]; ok && a.raw.Count != nil {
			leasedCount = int64(*a.raw.Count)
		}
	}
	activeTabJobs := int64(0)
	if !schedulerPaused {
		activeTabJobs = primaryCount + leasedCount
	}
	if a, ok := byName["jobs_failed_history"]; ok && a.raw.Count != nil {
		failedCount = int64(*a.raw.Count)
	}
	if a, ok := byName["backup_create_history"]; ok && a.raw.Count != nil {
		backupCount = int64(*a.raw.Count)
	}

	var callsPct *int
	llmState := "unavailable"
	llmStateLabel := "未知"
	hasLLMCallsCount := false
	llmCallsCount, llmCallsLimit := "", ""
	llmCallsUnlimited := false
	if a, ok := byName["llm_daily_calls"]; ok {
		llmState = string(a.raw.State)
		llmStateLabel = a.view.StateLabel
		hasLLMCallsCount = a.view.HasCountLabel
		llmCallsCount = a.view.CountLabel
		llmCallsLimit = a.view.LimitLabel
		llmCallsUnlimited = a.unlimited
		if !a.unlimited && a.raw.Count != nil && a.raw.Limit != nil && *a.raw.Limit > 0 {
			pct := int(math.Round(float64(*a.raw.Count) * 100.0 / float64(*a.raw.Limit)))
			if pct > 100 {
				pct = 100
			}
			callsPct = &pct
		}
	}
	llmWallCount, llmWallLimit := "", ""
	if a, ok := byName["llm_daily_wall_time_us"]; ok {
		llmWallCount = a.view.CountLabel
		if !a.unlimited {
			llmWallLimit = a.view.LimitLabel
		}
	}
	var inTok, outTok uint64
	if a, ok := byName["llm_daily_input_tokens"]; ok && a.raw.Count != nil {
		inTok = *a.raw.Count
	}
	if a, ok := byName["llm_daily_output_tokens"]; ok && a.raw.Count != nil {
		outTok = *a.raw.Count
	}
	tokenSummary := ""
	if inTok > 0 || outTok > 0 {
		tokenSummary = fmt.Sprintf("输入 %s · 输出 %s Token", formatCompactUint64(inTok), formatCompactUint64(outTok))
	}

	var hostDiag *HostDiagnosticView
	if rh := report.Diagnostics.Host; rh != nil {
		st := string(rh.Status)
		lbl := hostStatusLabels[st]
		if lbl == "" {
			lbl = st
		}
		hostDiag = &HostDiagnosticView{
			StatusLabel:         lbl,
			IsOK:                rh.Status == ipc.HostCanaryObserved,
			NativeOK:            rh.NativeDeliveryObserved,
			McpOK:               rh.McpClaimConsumed,
			HasCaptureOK:        true,
			CaptureOK:           rh.CaptureReceiptObserved,
			SimulatedLocalSmoke: rh.SimulatedLocalSmoke,
		}
	}

	pU := uint64(max(primaryCount, 0))
	nU := uint64(max(normCount, 0))
	lU := uint64(max(leasedCount, 0))
	fU := uint64(max(failedCount, 0))
	primaryLbl, _ := formatMetricValue("jobs_queued_primary", &pU)
	normLbl, _ := formatMetricValue("jobs_queued_normalization", &nU)
	leasedLbl, _ := formatMetricValue("jobs_leased", &lU)
	failedLbl, _ := formatMetricValue("jobs_failed_history", &fU)

	metrics := SystemMetricsView{
		ObjectsCountLabel:  byName["objects_rows"].view.CountLabel,
		SchedulerPaused:    schedulerPaused,
		ConnectedHostCount: len(connectedNames),
		TotalHostCount:     len(hosts),
		ConnectedHostNames: connectedNames,
		LLMState:           llmState,
		LLMStateLabel:      llmStateLabel,
		HasLLMCallsCount:   hasLLMCallsCount,
		LLMCallsCount:      llmCallsCount,
		LLMCallsLimit:      llmCallsLimit,
		LLMCallsUnlimited:  llmCallsUnlimited,
		LLMCallsPct:        callsPct,
		LLMWallCount:       llmWallCount,
		LLMWallLimit:       llmWallLimit,
		LLMTokensSummary:   tokenSummary,
		JobsLeased:         leasedCount,
		JobsLeasedLabel:    leasedLbl,
		JobsPrimary:        primaryCount,
		JobsPrimaryLabel:   primaryLbl,
		JobsNorm:           normCount,
		JobsNormLabel:      normLbl,
		JobsFailed:         failedCount,
		JobsFailedLabel:    failedLbl,
		ActiveTabJobs:      activeTabJobs,
		BackupCount:        backupCount,
		BackupSizeLabel:    byName["backup_sample_declared_bytes"].view.CountLabel,
		RepoCount:          len(repos),
		HostDiagnostic:     hostDiag,
	}

	frontier := max(report.Frontier, repoOverview.Frontier)
	frontierStr := strconv.FormatUint(frontier, 10)
	vm := SystemOverviewData{
		Frontier: frontierStr,
		Diagnostics: SystemDiagnosticsMeta{
			ConfigVersion:     int(report.Diagnostics.ConfigVersion),
			AlgorithmRevision: int(report.Diagnostics.AlgorithmRevision),
			ConfigHash:        report.Diagnostics.ConfigHash,
		},
		Metrics:         metrics,
		Tables:          tables,
		Checks:          checkViews,
		RegisteredHosts: hosts,
		Repositories:    repos,
		ConfigDoc:       configDoc,
	}
	htmlStr, err := s.renderTemplate("system_overview.html", vm)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":        htmlStr,
		"frontier":    frontierStr,
		"config_hash": report.Diagnostics.ConfigHash,
	}, nil
}

// --- Background Jobs (/api/read kind="jobs" | "job") ---

func parseJobTerminal(raw *string) (reason string, resultRef string, resultView *JobResultView) {
	if raw == nil || *raw == "" {
		return "", "", nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(*raw), &m); err != nil {
		return "", "", nil
	}
	if r, ok := m["reason"].(string); ok {
		reason = r
	}
	if ref, ok := m["result_ref"].(string); ok {
		resultRef = ref
	}
	if resObj, ok := m["result"].(map[string]any); ok {
		rv := parseJobResultView(resObj)
		resultView = rv
	}
	return reason, resultRef, resultView
}

func parseJobResultView(m map[string]any) *JobResultView {
	kind, _ := m["kind"].(string)
	switch kind {
	case "backup":
		b := &BackupResultSummary{}
		if v, ok := m["frontier"].(float64); ok {
			b.Frontier = uint64(v)
		}
		if v, ok := m["file_count"].(float64); ok {
			b.FileCount = int64(v)
		}
		if v, ok := m["total_bytes"].(float64); ok {
			b.TotalBytes = int64(v)
		}
		if v, ok := m["required_space_bytes"].(float64); ok {
			b.RequiredSpaceBytes = int64(v)
		}
		if v, ok := m["available_space_bytes_at_preflight"].(float64); ok {
			b.AvailableSpaceBytesAtPreflight = int64(v)
		}
		verify, _ := m["verify_job"].(bool)
		return &JobResultView{Kind: "backup", VerifyJob: verify, Backup: b, RawSummary: m}
	case "gc":
		g := &GCResultSummary{}
		if v, ok := m["examined_files"].(float64); ok {
			g.ExaminedFiles = int64(v)
		}
		if v, ok := m["marked_candidates"].(float64); ok {
			g.MarkedCandidates = int64(v)
		}
		if v, ok := m["deleted_count"].(float64); ok {
			g.DeletedCount = int64(v)
		}
		if v, ok := m["deleted_bytes"].(float64); ok {
			g.DeletedBytes = int64(v)
		}
		if v, ok := m["unknown_count"].(float64); ok {
			g.UnknownCount = int64(v)
		}
		return &JobResultView{Kind: "gc", GC: g, RawSummary: m}
	case "history_cleanup_unverified", "unavailable":
		return &JobResultView{Kind: kind, RawSummary: m}
	default:
		return nil
	}
}

type jobsWireCursor struct {
	Frontier     uint64               `json:"frontier"`
	DataIdentity ipc.ReadDataIdentity `json:"data_identity"`
	After        string               `json:"after"`
}

func (s *Server) handleReadJobs(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "after", "expected_frontier") {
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

	var state *ipc.ObjectReadState
	afterJobID := ""
	if afterStr, ok := afterRaw.(string); ok {
		var cur jobsWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil || cur.After == "" {
			return nil, errInvalidInput()
		}
		if expectedFrontier != nil && *expectedFrontier != cur.Frontier {
			return nil, errInvalidInput()
		}
		state, err = s.readCurrentState(ctx)
		if err != nil {
			return nil, err
		}
		if cur.DataIdentity != state.DataIdentity || cur.Frontier > state.Frontier {
			return map[string]any{"conflict": true}, nil
		}
		afterJobID = cur.After
	}

	page, err := s.ops.ReadJobsPage(ctx, afterJobID, 64)
	if err != nil {
		return nil, err
	}
	if expectedFrontier != nil && page.Frontier < *expectedFrontier {
		return map[string]any{"conflict": true}, nil
	}

	nowUS := s.now().UnixMicro()
	buildItem := func(jv governance.JobView) JobListItemView {
		reason, _, _ := parseJobTerminal(jv.Job.TerminalJSON)
		return JobListItemView{
			JobID:          jv.Job.JobID,
			Kind:           jv.Job.Kind,
			State:          jv.Job.State,
			Status:         PresentJobStatus(jv.Job.State, jv.Job.LeaseUntilUS, nowUS),
			TargetRevision: jv.Job.TargetRevision,
			Attempt:        int(jv.Job.Attempt),
			TerminalReason: reason,
			BackoffUntilUS: jv.Job.BackoffUntilUS,
			CreatedLabel:   FormatUUID7Time(jv.Job.JobID, false),
		}
	}

	mainJobs := make([]JobListItemView, 0, len(page.PrimaryJobs))
	for _, jv := range page.PrimaryJobs {
		mainJobs = append(mainJobs, buildItem(jv))
	}
	normJobs := make([]JobListItemView, 0, len(page.NormalizationJobs))
	for _, jv := range page.NormalizationJobs {
		normJobs = append(normJobs, buildItem(jv))
	}

	htmlStr, err := s.renderTemplate("jobs.html", JobsData{
		MainJobs: mainJobs,
		NormJobs: normJobs,
	})
	if err != nil {
		return nil, err
	}

	var nextCur any
	if page.NextCursor != nil {
		if state == nil {
			state, _ = s.readCurrentState(ctx)
		}
		if state != nil {
			if b, mErr := json.Marshal(jobsWireCursor{
				Frontier:     page.Frontier,
				DataIdentity: state.DataIdentity,
				After:        *page.NextCursor,
			}); mErr == nil {
				nextCur = string(b)
			}
		}
	}

	total := len(mainJobs) + len(normJobs)
	return map[string]any{
		"html":        htmlStr,
		"frontier":    strconv.FormatUint(page.Frontier, 10),
		"next_cursor": nextCur,
		"count":       total,
		"total_count": total,
		"degraded":    false,
	}, nil
}

func (s *Server) handleReadJob(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind", "job_id", "frontier") {
		return nil, errInvalidInput()
	}
	jobID, ok := payload["job_id"].(string)
	if !ok {
		return nil, errInvalidInput()
	}
	minFrontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}
	if state.Frontier < *minFrontier {
		return map[string]any{"conflict": true}, nil
	}

	jv, err := s.ops.ReadJobDetail(ctx, jobID)
	if err != nil {
		var domErr *model.DomainError
		if asDomainError(err, &domErr) && domErr.Code == model.ErrorNotFound {
			htmlStr, rErr := s.renderTemplate("job_detail.html", JobDetailData{})
			if rErr != nil {
				return nil, rErr
			}
			return map[string]any{"html": htmlStr, "selection": nil}, nil
		}
		return nil, err
	}

	reason, resultRef, resultView := parseJobTerminal(jv.Job.TerminalJSON)
	modelID := ""
	if jv.Job.ModelID != nil {
		modelID = *jv.Job.ModelID
	}
	algRev, _ := strconv.Atoi(jv.Job.AlgorithmRevision)
	if algRev == 0 {
		algRev = 1
	}

	nowUS := s.now().UnixMicro()
	vm := JobDetailData{
		Job: &JobDetailView{
			JobID:             jv.Job.JobID,
			Kind:              jv.Job.Kind,
			Attempt:           int(jv.Job.Attempt),
			ModelID:           modelID,
			TerminalReason:    reason,
			TerminalResultRef: resultRef,
			TargetRevision:    jv.Job.TargetRevision,
			TargetWatermark:   uint64(max(jv.Job.TargetWatermark, 0)),
			TargetGeneration:  uint64(max(jv.Job.TargetGeneration, 0)),
			BackoffUntilUS:    jv.Job.BackoffUntilUS,
			LeaseUntilUS:      jv.Job.LeaseUntilUS,
			AlgorithmRevision: algRev,
		},
		Status:       PresentJobStatus(jv.Job.State, jv.Job.LeaseUntilUS, nowUS),
		CreatedLabel: FormatUUID7Time(jv.Job.JobID, true),
		Result:       resultView,
	}
	htmlStr, err := s.renderTemplate("job_detail.html", vm)
	if err != nil {
		return nil, err
	}
	key := "runtime:job:" + jobID
	return map[string]any{
		"html": htmlStr,
		"selection": map[string]any{
			"key": key, "revision": nil, "object": key, "kind": "job", "surface": "system",
		},
	}, nil
}

// --- Forget & Purge Previews ---

func parseForgetTarget(v any) (model.ObjectDeletionTarget, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return model.ObjectDeletionTarget{}, errInvalidInput()
	}
	kind, _ := m["kind"].(string)
	switch kind {
	case "atom":
		if !hasExactKeys(m, "kind", "atom_id") || !validPrefixedID(m["atom_id"], "atom:") {
			return model.ObjectDeletionTarget{}, errInvalidInput()
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(m["atom_id"].(string))}, nil
	case "procedure":
		if !hasExactKeys(m, "kind", "procedure_id") || !validPrefixedID(m["procedure_id"], "proc:") {
			return model.ObjectDeletionTarget{}, errInvalidInput()
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(m["procedure_id"].(string))}, nil
	case "core_membership":
		if !hasExactKeys(m, "kind", "core_membership_id") || !validPrefixedID(m["core_membership_id"], "coremem:") {
			return model.ObjectDeletionTarget{}, errInvalidInput()
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: model.CoreMembershipID(m["core_membership_id"].(string))}, nil
	default:
		return model.ObjectDeletionTarget{}, errInvalidInput()
	}
}

func (s *Server) handleReadForgetPreview(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind", "target") {
		return nil, errInvalidInput()
	}
	target, err := parseForgetTarget(payload["target"])
	if err != nil {
		return nil, err
	}
	res, err := s.ops.ForgetPreview(ctx, target)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"frontier":                      strconv.FormatUint(res.Frontier, 10),
		"status":                        res.Status,
		"preview":                       res.Preview,
		"current_revision_ref":          res.CurrentRevisionRef,
		"core_membership_atom_retained": target.Kind == model.ProposalTargetCoreMembership,
	}, nil
}

func (s *Server) handleReadPurgePreview(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind", "repository_id", "repository_revision") {
		return nil, errInvalidInput()
	}
	if !validPrefixedID(payload["repository_id"], "repo:") {
		return nil, errInvalidInput()
	}
	rev, err := parseExactInt(payload["repository_revision"])
	if err != nil || rev <= 0 {
		return nil, errInvalidInput()
	}
	res, err := s.ops.PurgePreview(ctx, model.RepositoryID(payload["repository_id"].(string)), uint32(rev))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"frontier":             strconv.FormatUint(res.Frontier, 10),
		"status":               res.Status,
		"preview":              res.Preview,
		"permits_pending":      res.PermitsPending,
		"current_revision_ref": res.CurrentRevisionRef,
	}, nil
}

// --- System & Governance Action Endpoints ---

func (s *Server) handleSessionImportAdmin(ctx context.Context, payload map[string]any) (int, any) {
	if !hasExactKeys(payload, "request_id", "session_id", "action") {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	reqID, _ := payload["request_id"].(string)
	sessionID, _ := payload["session_id"].(string)
	action, _ := payload["action"].(string)
	if !validUUID7(reqID) || !validWireRef(sessionID) || (action != "queue_import" && action != "revoke_access") {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}

	var (
		resp *ipc.SessionImportAdminResponse
		err  error
	)
	if action == "queue_import" {
		if s.queueSessionImport == nil {
			err = model.NewError(model.ErrorInternal, "session import handler not wired")
		} else {
			resp, err = s.queueSessionImport(ctx, reqID, sessionID)
		}
	} else {
		if s.revokeSessionAccess == nil {
			err = model.NewError(model.ErrorInternal, "session revoke handler not wired")
		} else {
			resp, err = s.revokeSessionAccess(ctx, reqID, sessionID)
		}
	}
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	if resp == nil {
		return 200, map[string]any{"status": "unknown", "request_id": reqID}
	}
	out := map[string]any{
		"status":     string(resp.Status),
		"request_id": reqID,
		"session_id": sessionID,
		"action":     action,
	}
	if resp.Status == ipc.SessionImportPartial && resp.Partial != nil {
		out["changed"] = resp.Partial.Changed
		out["unavailable"] = resp.Partial.Unavailable
		out["remaining"] = resp.Partial.Remaining
	}
	return 200, out
}

func (s *Server) handleRepositoryAccess(ctx context.Context, payload map[string]any) (int, any) {
	if !hasOnlyKeys(payload, "request_id", "frontier", "repository_id", "repository_revision", "action", "worktree_id", "inventory_ref") {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	for _, k := range []string{"request_id", "frontier", "repository_id", "repository_revision", "action"} {
		if _, ok := payload[k]; !ok {
			return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
		}
	}
	reqID, _ := payload["request_id"].(string)
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	rev, err := parseExactInt(payload["repository_revision"])
	if err != nil || rev <= 0 || !validUUID7(reqID) || !validPrefixedID(payload["repository_id"], "repo:") {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	action, _ := payload["action"].(string)
	if action != "disable" && action != "enable" && action != "rescan" {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	var wtPtr *model.WorktreeID
	if rawWT, ok := payload["worktree_id"]; ok && rawWT != nil {
		if !validPrefixedID(rawWT, "wt:") {
			return mapUncertainWriteError(errInvalidInput(), reqID)
		}
		w := model.WorktreeID(rawWT.(string))
		wtPtr = &w
	}
	var invPtr *model.JobID
	if rawInv, ok := payload["inventory_ref"]; ok && rawInv != nil {
		if !validUUID7(rawInv) {
			return mapUncertainWriteError(errInvalidInput(), reqID)
		}
		j := model.JobID(rawInv.(string))
		invPtr = &j
	}
	if action == "disable" && (wtPtr != nil || invPtr != nil) {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	if action != "disable" && wtPtr == nil {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}

	res, err := s.ops.SetRepositoryAccess(ctx, governance.RepoAccessRequest{
		RequestID:                  model.RequestID(reqID),
		ExpectedFrontier:           *frontier,
		RepositoryID:               model.RepositoryID(payload["repository_id"].(string)),
		ExpectedRepositoryRevision: uint32(rev),
		Action:                     ipc.RepositoryAccessAction(action),
		WorktreeID:                 wtPtr,
		InventoryRef:               invPtr,
		Actor:                      "web_user",
	})
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	return 200, mergeActionResult(reqID, res)
}

func (s *Server) handleForgetObject(ctx context.Context, payload map[string]any) (int, any) {
	if !hasExactKeys(payload, "request_id", "frontier", "target", "expected_revision_ids", "expected_deletion_generation") {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	reqID, _ := payload["request_id"].(string)
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	target, err := parseForgetTarget(payload["target"])
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	gen, err := parseExactInt(payload["expected_deletion_generation"])
	if err != nil || gen <= 0 || !validUUID7(reqID) {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	rawRevs, ok := parseStringSlice(payload["expected_revision_ids"])
	if !ok || len(rawRevs) == 0 || len(rawRevs) > 256 {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	revs := make([]model.RevisionID, len(rawRevs))
	for i, rv := range rawRevs {
		if !validUUID7(rv) {
			return mapUncertainWriteError(errInvalidInput(), reqID)
		}
		revs[i] = model.RevisionID(rv)
	}
	res, err := s.ops.ForgetObject(ctx, governance.ForgetObjectRequest{
		RequestID:                  model.RequestID(reqID),
		ExpectedFrontier:           *frontier,
		Target:                     target,
		ExpectedRevisionIDs:        revs,
		ExpectedDeletionGeneration: uint64(gen),
		Actor:                      "web_user",
	})
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	return 200, mergeActionResult(reqID, res)
}

func (s *Server) handleWakeMemory(ctx context.Context, payload map[string]any) (int, any) {
	if !hasExactKeys(payload, "request_id", "frontier", "target") {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	reqID, _ := payload["request_id"].(string)
	frontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	target, err := parseForgetTarget(payload["target"])
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	// Core membership is exempt and cannot be woken via /api/wake-memory (400).
	if !validUUID7(reqID) || (target.Kind != model.ProposalTargetAtom && target.Kind != model.ProposalTargetProcedure) {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	res, err := s.ops.WakeMemory(ctx, governance.WakeMemoryRequest{
		RequestID:        model.RequestID(reqID),
		ExpectedFrontier: *frontier,
		Target:           target,
		Actor:            "web_user",
	})
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	// Sync in-memory forgetting overlay if present.
	if s.forgetting != nil && res != nil && res.Status == ipc.HumanActionApplied {
		_ = s.forgetting.WakeManual(ctx, string(target.Kind), target.ObjectRef(), s.now().UnixMicro())
	}
	return 200, mergeActionResult(reqID, res)
}

func (s *Server) handlePurgeRepository(ctx context.Context, payload map[string]any) (int, any) {
	if !hasExactKeys(payload, "request_id", "frontier", "repository_id", "repository_confirmation", "repository_revision", "expected_deletion_generation") {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	reqID, _ := payload["request_id"].(string)
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	repoID, _ := payload["repository_id"].(string)
	confirm, _ := payload["repository_confirmation"].(string)
	rev, err1 := parseExactInt(payload["repository_revision"])
	gen, err2 := parseExactInt(payload["expected_deletion_generation"])
	if err1 != nil || err2 != nil || rev <= 0 || gen <= 0 ||
		!validUUID7(reqID) || !validPrefixedID(repoID, "repo:") || confirm != repoID {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	res, err := s.ops.PurgeRepository(ctx, governance.PurgeRepositoryRequest{
		RequestID:                  model.RequestID(reqID),
		ExpectedFrontier:           *frontier,
		RepositoryID:               model.RepositoryID(repoID),
		RepositoryConfirmation:     confirm,
		ExpectedRepositoryRevision: uint32(rev),
		ExpectedDeletionGeneration: uint64(gen),
		Actor:                      "web_user",
	})
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	return 200, mergeActionResult(reqID, res)
}

func (s *Server) handleMaintenanceJob(ctx context.Context, payload map[string]any) (int, any) {
	if !hasOnlyKeys(payload, "request_id", "frontier", "job_kind", "backup_job_id") {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	for _, k := range []string{"request_id", "frontier", "job_kind"} {
		if _, ok := payload[k]; !ok {
			return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
		}
	}
	reqID, _ := payload["request_id"].(string)
	frontier, err := parseFrontier(payload["frontier"], false, true)
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	jobKind, _ := payload["job_kind"].(string)
	if !validUUID7(reqID) || (jobKind != "create_backup" && jobKind != "verify_backup" && jobKind != "collect_garbage") {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	var backupJobPtr *model.JobID
	if rawBJ, ok := payload["backup_job_id"]; ok && rawBJ != nil {
		if !validUUID7(rawBJ) {
			return mapUncertainWriteError(errInvalidInput(), reqID)
		}
		j := model.JobID(rawBJ.(string))
		backupJobPtr = &j
	}
	if (jobKind == "verify_backup") != (backupJobPtr != nil) {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}
	res, err := s.ops.EnqueueMaintenanceJob(ctx, governance.MaintenanceJobRequest{
		RequestID:        model.RequestID(reqID),
		ExpectedFrontier: *frontier,
		JobKind:          governance.MaintenanceJobKind(jobKind),
		BackupJobID:      backupJobPtr,
		Actor:            "web_user",
	})
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	out := mergeActionResult(reqID, res)
	out["job_kind"] = jobKind
	return 200, out
}

func mergeActionResult(reqID string, res *ipc.HumanActionResult) map[string]any {
	if res == nil {
		return map[string]any{"status": "unknown", "request_id": reqID}
	}
	return map[string]any{
		"request_id":           reqID,
		"status":               string(res.Status),
		"current_revision_ref": res.CurrentRevisionRef,
		"audit_event_ref":      res.AuditEventRef,
		"reason":               res.Reason,
	}
}

// --- Configuration Precheck, Optimistic Write & Reload ---

func (s *Server) handleConfigPrecheck(payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "source") {
		return nil, errInvalidInput()
	}
	src, ok := payload["source"].(string)
	if !ok {
		return nil, errInvalidInput()
	}
	if len(src) > config.MaxEditableConfigBytes {
		return map[string]any{
			"valid":         false,
			"error":         "配置草稿超过 128 KiB 限制",
			"authoritative": false,
		}, nil
	}
	var parsed map[string]any
	if err := toml.Unmarshal([]byte(src), &parsed); err != nil {
		return map[string]any{
			"valid":         false,
			"error":         fmt.Sprintf("TOML 语法错误（非权威预检）: %v", err),
			"authoritative": false,
		}, nil
	}
	v, hasVer := parsed["config_version"]
	verInt, isInt := v.(int64)
	if !hasVer || !isInt || verInt != 1 {
		return map[string]any{
			"valid":         false,
			"error":         "config_version 必须为 1（仍须由 Native 最终裁决）",
			"authoritative": false,
		}, nil
	}
	// Also run full schema check so unknown fields are surfaced early.
	if _, err := config.ParseTOML(src); err != nil {
		return map[string]any{
			"valid":         false,
			"error":         fmt.Sprintf("配置校验错误（非权威预检）: %v", err),
			"authoritative": false,
		}, nil
	}
	return map[string]any{
		"valid":         true,
		"error":         nil,
		"authoritative": false,
	}, nil
}

func (s *Server) handleConfigWrite(ctx context.Context, payload map[string]any) (int, any) {
	if !hasExactKeys(payload, "request_id", "source", "expected_file_hash") {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	reqID, _ := payload["request_id"].(string)
	src, okSrc := payload["source"].(string)
	expHash, _ := payload["expected_file_hash"].(string)
	if !validUUID7(reqID) || !okSrc || len(src) > config.MaxEditableConfigBytes || !validHex64(expHash) {
		return mapUncertainWriteError(errInvalidInput(), reqID)
	}

	var (
		outcome     string
		activeHash  string
		pendingHash any
	)
	if s.configWriteOptimistic != nil {
		res, err := s.configWriteOptimistic(ctx, reqID, src, expHash)
		if err != nil {
			return mapUncertainWriteError(err, reqID)
		}
		outcome = string(res.Outcome)
		activeHash = hex.EncodeToString(res.ActiveHash[:])
		if res.PendingHash != nil {
			pendingHash = hex.EncodeToString(res.PendingHash[:])
		}
	} else if s.cfgMgr != nil {
		res, err := s.cfgMgr.WriteOptimisticWithSource(ctx, src, expHash, config.ReloadSourceWeb, reqID)
		if err != nil {
			return mapUncertainWriteError(err, reqID)
		}
		outcome = string(res.Outcome)
		activeHash = hex.EncodeToString(res.ActiveHash[:])
		if res.PendingHash != nil {
			pendingHash = hex.EncodeToString(res.PendingHash[:])
		}
	} else {
		return mapUncertainWriteError(model.NewError(model.ErrorInternal, "config manager not wired"), reqID)
	}

	if outcome == "applied" || outcome == "restart_required" {
		s.bumpCacheEpoch(activeHash)
	}
	doc := s.readConfigDocument(ctx)
	fileHash, docSrc := "", ""
	if doc != nil {
		fileHash = doc.FileHash
		docSrc = doc.Source
	}
	return 200, map[string]any{
		"request_id":   reqID,
		"outcome":      outcome,
		"active_hash":  activeHash,
		"pending_hash": pendingHash,
		"file_hash":    fileHash,
		"source":       docSrc,
	}
}

func (s *Server) handleConfigReload(ctx context.Context, payload map[string]any) (int, any) {
	if !hasExactKeys(payload, "request_id") || !validUUID7(payload["request_id"]) {
		return mapUncertainWriteError(errInvalidInput(), payload["request_id"])
	}
	reqID := payload["request_id"].(string)

	var (
		outcome     string
		activeHash  string
		pendingHash any
	)
	if s.configReload != nil {
		res, err := s.configReload(ctx, reqID)
		if err != nil {
			return mapUncertainWriteError(err, reqID)
		}
		outcome = string(res.Outcome)
		activeHash = hex.EncodeToString(res.ActiveHash[:])
		if res.PendingHash != nil {
			pendingHash = hex.EncodeToString(res.PendingHash[:])
		}
	} else if s.cfgMgr != nil {
		res, err := s.cfgMgr.ReloadWithRequestID(ctx, config.ReloadSourceWeb, reqID)
		if err != nil {
			return mapUncertainWriteError(err, reqID)
		}
		outcome = string(res.Outcome)
		activeHash = hex.EncodeToString(res.ActiveHash[:])
		if res.PendingHash != nil {
			pendingHash = hex.EncodeToString(res.PendingHash[:])
		}
	} else {
		return mapUncertainWriteError(model.NewError(model.ErrorInternal, "config manager not wired"), reqID)
	}

	if outcome == "applied" || outcome == "restart_required" {
		s.bumpCacheEpoch(activeHash)
	}
	doc := s.readConfigDocument(ctx)
	fileHash, docSrc := "", ""
	if doc != nil {
		fileHash = doc.FileHash
		docSrc = doc.Source
	}
	return 200, map[string]any{
		"request_id":   reqID,
		"outcome":      outcome,
		"active_hash":  activeHash,
		"pending_hash": pendingHash,
		"file_hash":    fileHash,
		"source":       docSrc,
	}
}

// --- Selective Export (Path Strictly Redacted on Web!) ---

func (s *Server) handleExport(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "selections") {
		return nil, errInvalidInput()
	}
	rawSels, ok := payload["selections"].([]any)
	if !ok || len(rawSels) == 0 || len(rawSels) > governance.MaxExportSelections {
		return nil, errInvalidInput()
	}
	sels := make([]ipc.HumanExportSelection, 0, len(rawSels))
	for _, item := range rawSels {
		m, ok := item.(map[string]any)
		if !ok || !hasOnlyKeys(m, "object_ref", "expected_revision_ref") {
			return nil, errInvalidInput()
		}
		if !validWireRef(m["object_ref"]) {
			return nil, errInvalidInput()
		}
		var revPtr *string
		if rawRev, exists := m["expected_revision_ref"]; exists && rawRev != nil {
			if !validWireRef(rawRev) {
				return nil, errInvalidInput()
			}
			rv := rawRev.(string)
			revPtr = &rv
		}
		sels = append(sels, ipc.HumanExportSelection{
			ObjectRef:           m["object_ref"].(string),
			ExpectedRevisionRef: revPtr,
		})
	}

	res, err := s.ops.ExportForWeb(ctx, sels)
	if err != nil {
		return nil, err
	}
	// Guarantee local path is NEVER disclosed to Web clients.
	res.Result.Path = nil

	return map[string]any{
		"status":       string(res.Result.Status),
		"export_id":    res.Result.ExportID,
		"frontier":     strconv.FormatUint(res.Result.Frontier, 10),
		"object_count": res.Result.ObjectCount,
		"total_bytes":  res.Result.TotalBytes,
		"reason":       res.Result.Reason,
		"files":        res.Files,
	}, nil
}

// --- Host Check & Deep Dream Trigger ---

func (s *Server) handleHostCheck(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "host_id") {
		return nil, errInvalidInput()
	}
	hostID, ok := payload["host_id"].(string)
	if !ok || !registeredHostIDs[hostID] {
		return nil, errInvalidInput()
	}
	if s.runHostCanary == nil {
		return nil, model.NewError(model.ErrorInternal, "host canary handler not wired")
	}
	diag, err := s.runHostCanary(ctx, hostID)
	if err != nil {
		return nil, err
	}
	if diag == nil {
		return nil, model.NewError(model.ErrorInternal, "empty host canary diagnostic")
	}
	st := string(diag.Status)
	lbl := hostStatusLabels[st]
	if lbl == "" {
		lbl = st
	}
	return map[string]any{
		"host_id":                  hostID,
		"diagnostic":               diag,
		"status_label":             lbl,
		"paid_provider_authorized": false,
	}, nil
}

func (s *Server) handleTriggerDeepDream(ctx context.Context, payload map[string]any) (int, any) {
	if !hasOnlyKeys(payload, "repository_id") {
		return mapUncertainWriteError(errInvalidInput(), nil)
	}
	var repoPtr *model.RepositoryID
	if rawRepo, exists := payload["repository_id"]; exists && rawRepo != nil {
		if !validPrefixedID(rawRepo, "repo:") {
			return mapUncertainWriteError(errInvalidInput(), nil)
		}
		rid := model.RepositoryID(rawRepo.(string))
		repoPtr = &rid
	}
	if s.triggerDeepDream == nil {
		return mapUncertainWriteError(model.NewError(model.ErrorInternal, "deep dream handler not wired"), nil)
	}
	res, err := s.triggerDeepDream(ctx, repoPtr)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	if res == nil {
		return 200, map[string]any{"status": "unknown", "request_id": nil}
	}
	jobIDs := make([]string, len(res.QueuedJobIDs))
	for i, j := range res.QueuedJobIDs {
		jobIDs[i] = j.String()
	}
	return 200, map[string]any{
		"status":               string(res.Status),
		"queued_job_ids":       jobIDs,
		"skipped_repositories": res.SkippedRepositories,
	}
}
