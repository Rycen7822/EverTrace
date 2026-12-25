package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"evertrace/internal/model"
)

// TemplateFuncs returns the exact 15 custom template functions required by
// internal/web/templates/*.html.
func TemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"add":          func(a, b int) int { return a + b },
		"sub":          func(a, b int) int { return a - b },
		"join":         strings.Join,
		"hasPrefix":    strings.HasPrefix,
		"slicePrefix":  SlicePrefix,
		"dict":         templateDict,
		"shortRef":     ShortRef,
		"zhEnum":       TranslateEnum,
		"localTime":    func(us any) string { return FormatLocalTimeAny(us, false) },
		"localTimeSec": func(us any) string { return FormatLocalTimeAny(us, true) },
		"humanBytes":   HumanBytes,
		"humanProse":   HumanProse,
		"wbrSnake":     WbrSnake,
		"pretty":       PrettyJSON,
		"jsonAttr":     JSONAttr,
	}
}

func templateDict(kv ...any) (map[string]any, error) {
	if len(kv)%2 != 0 {
		return nil, errors.New("dict requires an even number of arguments")
	}
	out := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, fmt.Errorf("dict key at index %d must be string, got %T", i, kv[i])
		}
		out[k] = kv[i+1]
	}
	return out, nil
}

// SlicePrefix safely returns the first n runes of s without panicking.
func SlicePrefix(s string, n int) string {
	if n <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}

// ShortRef matches server.py:_shorten_ref verbatim.
func ShortRef(s string) string {
	if prefix, rest, ok := strings.Cut(s, ":"); ok {
		restRunes := []rune(rest)
		if len(restRunes) > 14 {
			return prefix + ":" + string(restRunes[:8])
		}
	}
	runes := []rune(s)
	if len(runes) > 20 {
		return string(runes[:12]) + "…"
	}
	return s
}

var enumLabels = map[string]string{
	"active": "活跃", "fading": "变淡", "dormant": "已休眠",
	"idle_expired": "长期未用休眠", "scope_closed": "任务/工作树已结束",
	"probationary_idle": "试用期长期未用", "probationary_no_positive": "试用期多次未见正向结果",
	"dream_mechanical_expired":        "提案超时自动关闭",
	"dream_mechanical_deferred_limit": "提案多次延后自动关闭",
	"active_probationary":             "试用中", "active_stable": "已稳定",
	"review_hold": "待复核", "suspended": "已停用", "rolled_back": "已回滚",
	"superseded": "已被替代", "deprecated": "已弃用", "immutable": "已定稿",
	"derived": "自动摘要", "not_applicable": "不适用", "unverified": "未验证",
	"supported": "有支持", "disputed": "有争议", "refuted": "已反驳",
	"user_explicit": "用户明确授权", "project_policy": "项目策略",
	"objective_evidence": "客观证据", "agent_inferred": "模型归纳", "imported_claim": "导入声明",
	"pending": "待审核", "accepted": "已接受", "rejected": "已拒绝", "deferred": "已延期",
	"manual_required": "需人工确认", "auto_eligible": "可自动接受", "blocked": "已拦截",
	"create": "新建", "replace": "替换", "merge": "合并", "split": "拆分", "deprecate": "弃用",
	"procedure": "方法", "atom": "记忆", "core_membership": "长期规则",
	"constraint": "约束", "decision": "决策", "failure": "避坑", "fact": "事实",
	"outcome": "结果", "result": "产物", "hypothesis": "假设", "claim": "断言",
	"rationale": "理由", "annotation": "注释",
	"workflow": "工作流", "guardrail": "护栏", "checklist": "检查清单", "playbook": "手册",
	"complete": "完整", "partial": "部分", "unknown": "未知", "opaque": "不可解析",
	"user": "用户", "assistant": "助手", "tool": "工具", "system": "系统", "host": "宿主", "imported": "导入",
	"message": "对话消息", "tool_call": "工具调用", "tool_result": "工具结果", "intent": "工具意图",
	"ambiguous": "归属待定", "verified": "已核验", "non_repository": "非仓库目录",
	"valid": "有效", "insufficient": "支持不足", "invalidated": "已失效", "revalidation_pending": "待复验",
	"user_statement": "用户原话", "agent_claim": "助手陈述", "observed": "客观观察",
	"completed": "正常完成", "unsupported": "不支持", "budget_exhausted": "预算不足",
	"stale_generation": "版本已过期", "source_unavailable": "来源不可用",
	"source_replaced": "来源已改写", "revoked": "已撤销", "integrity_failure": "完整性校验失败",
	"inventory_missing": "缺少库存快照", "historical_capture_unobserved": "历史未观测",
	"natural_execution_unobserved": "自然执行未观测",
	"revision_proposal_revision":   "待审提案修订", "semantic_digest": "会话摘要",
	"work_episode": "工作片段", "diagnostic": "诊断", "current": "当前",
	"procedure_revision": "正式方法", "atom_revision": "记忆条目",
	"source_observation": "来源观察", "source_receipt": "来源回执",
	"proposal": "提案", "none": "无", "available": "可执行",
	"repository": "仓库", "worktree": "工作树", "task": "任务",
	"session_import_v1": "导入会话", "message_normalize_v1": "消息归一化",
	"physical_normalization":          "消息格式整理",
	"capture_reconciliation":          "采集归档核对",
	"semantic_synthesis_v1":           "AI 整理摘要",
	"phase_refinement_v1":             "AI 细化片段阶段",
	"procedure_review_v1":             "AI 方法提案复核",
	"asset_extraction_v1":             "AI 提炼长期记忆",
	"procedure_distillation_v1":       "方法提炼",
	"deep_dream_v1":                   "深度整理",
	"mechanical_forgetting_v1":        "记忆自动休眠巡检",
	"core_automatic_membership_v1":    "核心记忆自动归属",
	"capability_inventory_v1":         "代码库能力清单扫描",
	"repository_scope_purge_v1":       "清空项目数据",
	"object_forget_v1":                "记忆遗忘清理",
	"two_pass_gc_v1":                  "存储空间回收",
	"orphan_gc_v1":                    "清理冗余临时文件",
	"quiesced_backup_create_v1":       "创建后台备份",
	"quiesced_backup_verify_v1":       "校验备份",
	"deep_dream_descriptive":          "深度整理自动接受",
	"deep_dream_merged":               "深度整理已合并",
	"session_episode_segmentation_v1": "会话片段切分",
	"episode_finalization":            "片段闭合整理", "budget_backstop": "窗口上限整理",
	"manual": "手动整理", "source_archive": "归档整理",
	"orient": "定位", "inspect": "检查", "reproduce": "复现", "diagnose": "诊断",
	"design": "设计", "implement": "实现", "verify": "验证", "execute": "执行",
	"analyze": "分析", "recover": "恢复", "deliver": "交付",
	"open": "进行中", "closed": "已闭合",
	"provisional": "暂定边界", "candidate": "候选边界", "confirmed": "已确认边界",
	"deterministic_only": "基础汇总", "llm_enriched": "AI 已整理", "rejected_invalid": "生成未通过校验",
	"exact": "完整存档", "redacted": "已脱敏存档", "truncated": "截断存档",
	"scope": "适用范围", "trigger": "触发条件", "condition": "前置条件", "reason": "原因",
	"exception": "例外情况", "fallback": "兜底方案", "impact": "影响", "environment": "运行环境",
	"context": "上下文", "component": "涉及组件", "category": "分类", "source": "来源",
	"status": "状态", "version": "版本", "target": "目标",
}

// TranslateEnum translates canonical internal enum values to Chinese UI labels.
func TranslateEnum(s string) string {
	if lbl, ok := enumLabels[s]; ok {
		return lbl
	}
	return s
}

func extractInt64Any(v any) (int64, bool) {
	switch x := v.(type) {
	case nil:
		return 0, false
	case int64:
		return x, true
	case *int64:
		if x == nil {
			return 0, false
		}
		return *x, true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case *uint64:
		if x == nil || *x > math.MaxInt64 {
			return 0, false
		}
		return int64(*x), true
	case int:
		return int64(x), true
	case *int:
		if x == nil {
			return 0, false
		}
		return int64(*x), true
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

// FormatLocalTimeAny formats Unix microseconds to local time; nil yields "未记录".
func FormatLocalTimeAny(v any, seconds bool) string {
	us, ok := extractInt64Any(v)
	if !ok {
		if v == nil {
			return "未记录"
		}
		switch p := v.(type) {
		case *int64:
			if p == nil {
				return "未记录"
			}
		case *uint64:
			if p == nil {
				return "未记录"
			}
		case *int:
			if p == nil {
				return "未记录"
			}
		}
		return fmt.Sprint(v)
	}
	return FormatLocalTimeUS(us, seconds)
}

// FormatLocalTimeUS formats Unix microseconds to local YYYY-MM-DD HH:MM[:SS].
func FormatLocalTimeUS(us int64, seconds bool) string {
	layout := "2006-01-02 15:04"
	if seconds {
		layout = "2006-01-02 15:04:05"
	}
	return time.UnixMicro(us).In(time.Local).Format(layout)
}

// FormatUUID7Time extracts the 48-bit Unix millisecond timestamp from a UUIDv7
// (optionally prefixed with "<kind>:"). Returns "" if invalid.
func FormatUUID7Time(ref string, seconds bool) string {
	if ref == "" {
		return ""
	}
	tail := ref
	if idx := strings.LastIndexByte(ref, ':'); idx >= 0 {
		tail = ref[idx+1:]
	}
	if _, err := model.ParseUUIDv7(tail); err != nil {
		return ""
	}
	msHex := tail[:8] + tail[9:13]
	ms, err := strconv.ParseInt(msHex, 16, 64)
	if err != nil {
		return ""
	}
	return FormatLocalTimeUS(ms*1000, seconds)
}

// FormatEpisodeTimeRange matches server.py:_format_episode_time_range.
func FormatEpisodeTimeRange(startedUS, endedUS *int64) *EpisodeTimeRangeView {
	if startedUS == nil && endedUS == nil {
		return nil
	}
	var sUS, eUS int64
	if startedUS == nil {
		sUS = *endedUS
		eUS = *endedUS
	} else if endedUS == nil {
		sUS = *startedUS
		eUS = *startedUS
	} else {
		sUS = *startedUS
		eUS = *endedUS
	}
	start := time.UnixMicro(sUS).In(time.Local)
	end := time.UnixMicro(eUS).In(time.Local)
	if end.Before(start) {
		start, end = end, start
	}
	fullStart := start.Format("2006-01-02 15:04:05")
	fullEnd := end.Format("2006-01-02 15:04:05")
	full := fullStart
	if fullStart != fullEnd {
		full = fullStart + " ~ " + fullEnd
	}
	var short string
	switch {
	case fullStart == fullEnd:
		short = fullStart
	case start.Format("2006-01-02") == end.Format("2006-01-02"):
		if start.Format("15:04") == end.Format("15:04") {
			short = fullStart + " ~ " + end.Format("15:04:05")
		} else {
			short = start.Format("2006-01-02 15:04") + " ~ " + end.Format("15:04")
		}
	case start.Year() == end.Year():
		short = start.Format("2006-01-02 15:04") + " ~ " + end.Format("01-02 15:04")
	default:
		short = start.Format("2006-01-02 15:04") + " ~ " + end.Format("2006-01-02 15:04")
	}
	return &EpisodeTimeRangeView{Short: short, Full: full}
}

// HumanBytes matches sources.py:_human_size verbatim.
func HumanBytes(v any) string {
	size, ok := extractInt64Any(v)
	if !ok {
		return fmt.Sprint(v)
	}
	if size < 1024 {
		return fmt.Sprintf("%d B", size)
	}
	f := float64(size)
	for _, unit := range []string{"KB", "MB", "GB"} {
		f /= 1024.0
		if f < 1024.0 || unit == "GB" {
			return fmt.Sprintf("%.1f %s", f, unit)
		}
	}
	return fmt.Sprintf("%.1f GB", f)
}

var (
	reMDLink     = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	reInlineCode = regexp.MustCompile("`([^`\n]+?)`")
	reBold       = regexp.MustCompile(`\*\*([^\n*]+?)\*\*`)
	reLeadingRef = regexp.MustCompile(`^(?:proposal|sdig|proc|atom|obs|src):[0-9a-f-]{12,}\s*`)
	rePrevFence  = regexp.MustCompile("```[A-Za-z0-9_-]*")
)

// HumanProse HTML-escapes FIRST, then formats inline Markdown links, code, and bold.
func HumanProse(s string) template.HTML {
	escaped := html.EscapeString(s)
	escaped = reMDLink.ReplaceAllString(escaped, `<span class="prose-link">$1</span>`)
	escaped = reInlineCode.ReplaceAllString(escaped, `<code class="inline-code">$1</code>`)
	escaped = reBold.ReplaceAllString(escaped, `<strong>$1</strong>`)
	return template.HTML(escaped)
}

// WbrSnake HTML-escapes FIRST, then inserts <wbr> after underscores.
func WbrSnake(s string) template.HTML {
	return template.HTML(strings.ReplaceAll(html.EscapeString(s), "_", "_<wbr>"))
}

// PrettyJSON formats v as 2-space indented JSON without escaping HTML so
// html/template performs the single authoritative HTML escape.
func PrettyJSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Sprint(v)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// JSONAttr encodes v as compact JSON without escaping HTML so html/template
// escapes quotes cleanly for HTML data-* attributes.
func JSONAttr(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "{}"
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// MemoryLayer maps objectKind / targetKind to L0–L3 visual badge metadata.
func MemoryLayer(objectKind, targetKind string) *MemoryLayerView {
	type spec struct{ code, name, desc string }
	var s spec
	var ok bool
	if objectKind == "revision_proposal_revision" {
		switch targetKind {
		case "core_membership":
			s, ok = spec{"L3", "规则提案", "候选提案：拟纳入仓库或全局 Core 的核心规则，待审"}, true
		case "procedure":
			s, ok = spec{"L2", "方法提案", "候选提案：拟沉淀为正式方法，审核通过前仅作参考"}, true
		default:
			s, ok = spec{"L2", "记忆提案", "候选提案：拟沉淀为长期记忆条目，审核通过前仅作参考"}, true
		}
	} else {
		switch objectKind {
		case "source_observation":
			s, ok = spec{"L0", "原始证据", "原始证据：采集或导入的原始对话与工具记录"}, true
		case "source_receipt":
			s, ok = spec{"L0", "原始证据", "原始证据：受保护的来源导入与采集回执"}, true
		case "evidence_surface":
			s, ok = spec{"L0", "原始对话", "原始对话：可供追溯检索的原始会话正文"}, true
		case "work_episode":
			s, ok = spec{"L1", "工作片段", "片段与摘要：按阶段切分的工作过程片段"}, true
		case "semantic_digest":
			s, ok = spec{"L1", "摘要", "片段与摘要：从会话或工作片段整理出的摘要"}, true
		case "atom_revision":
			s, ok = spec{"L2", "长期记忆", "长期资产：经确认生效的长期事实、决策或约束"}, true
		case "procedure_revision":
			s, ok = spec{"L2", "正式方法", "长期资产：跨多次实践沉淀的可复用方法"}, true
		case "core_membership":
			s, ok = spec{"L3", "核心规则", "核心规则：经授权纳入仓库或全局 Core 的长期约束"}, true
		}
	}
	if !ok {
		return nil
	}
	return &MemoryLayerView{
		Code:  s.code,
		Label: s.code + " " + s.name,
		Tone:  strings.ToLower(s.code),
		Desc:  s.code + " " + s.desc,
	}
}

// PresentJobStatus formats job state and expired-lease warnings verbatim with jobs.py.
func PresentJobStatus(state string, leaseUntilUS *int64, nowUS int64) JobStatusView {
	if state == "leased" && nowUS > 0 && leaseUntilUS != nil && *leaseUntilUS <= nowUS {
		return JobStatusView{
			LeaseExpired:     true,
			StateLabel:       "租约已过期",
			DetailStateLabel: "租约已过期（等待后台调度恢复）",
			StateTone:        "warn",
		}
	}
	switch state {
	case "queued":
		return JobStatusView{StateLabel: "排队中", DetailStateLabel: "排队中", StateTone: "warn"}
	case "leased":
		return JobStatusView{StateLabel: "执行中", DetailStateLabel: "执行中", StateTone: "active"}
	case "succeeded":
		return JobStatusView{StateLabel: "已完成", DetailStateLabel: "已完成", StateTone: "ok"}
	case "failed":
		return JobStatusView{StateLabel: "失败", DetailStateLabel: "失败", StateTone: "danger"}
	default:
		return JobStatusView{StateLabel: state, DetailStateLabel: state, StateTone: "muted"}
	}
}

// HumanDeltaLabel converts ASCII snake_case delta keys into spaced labels.
func HumanDeltaLabel(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	if strings.ContainsRune(trimmed, '_') {
		allASCII := true
		for i := 0; i < len(trimmed); i++ {
			c := trimmed[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				allASCII = false
				break
			}
		}
		if allASCII {
			return strings.ReplaceAll(trimmed, "_", " ")
		}
	}
	return trimmed
}

// FormatValidityInterval formats an Atom ValidityInterval to Chinese readable text.
func FormatValidityInterval(vi *model.ValidityInterval) string {
	if vi == nil {
		return "未记录"
	}
	start := FormatLocalTimeUS(vi.ValidFromUS, true)
	end := "长期有效"
	if vi.ValidUntilUS != nil {
		end = FormatLocalTimeUS(*vi.ValidUntilUS, true)
	}
	return start + " — " + end
}

// FormatHumanApplicability produces a concise Chinese summary for simple phase/verifier constraints.
func FormatHumanApplicability(expr model.ApplicabilityExpr) string {
	if expr.Kind == model.ApplicabilityKindAlways || expr.Constraint == nil {
		return ""
	}
	inner := expr.Constraint
	field := string(inner.Field)
	fieldLabel := field
	switch field {
	case "phase_kind":
		fieldLabel = "阶段"
	case "verifier_state":
		fieldLabel = "验证状态"
	}
	translateVal := func(v model.ConstraintValue) string {
		raw := ""
		if v.Kind == model.ConstraintValueBoolean {
			if v.Boolean {
				raw = "true"
			} else {
				raw = "false"
			}
		} else {
			raw = v.Text
		}
		if field == "phase_kind" || field == "verifier_state" {
			return TranslateEnum(raw)
		}
		return raw
	}
	if inner.Op == model.OpEq && inner.Value.Kind != "" {
		return fieldLabel + "：" + translateVal(inner.Value)
	}
	if inner.Op == model.OpIn && len(inner.Values) > 0 {
		vals := make([]string, 0, len(inner.Values))
		for _, v := range inner.Values {
			vals = append(vals, translateVal(v))
		}
		return fieldLabel + "：" + strings.Join(vals, " / ")
	}
	return ""
}

// FormatReviewReason formats proposal review_reason strings (including deep_dream_v1:<detail>).
func FormatReviewReason(s string) string {
	text := strings.TrimSpace(s)
	if text == "" {
		return ""
	}
	if strings.HasPrefix(text, "deep_dream_v1:") {
		detail := strings.TrimSpace(strings.TrimPrefix(text, "deep_dream_v1:"))
		if detail != "" {
			return "深度整理：" + detail
		}
		return "深度整理"
	}
	return TranslateEnum(text)
}

var omissionCategories = map[string]string{
	"episode_input_budget": "部分工具输出已裁剪",
	"baseline":             "缺少基线对照",
	"generalization":       "泛化范围受限",
	"provenance":           "来源证明未闭环",
	"open":                 "未完结事项",
}

var omissionReasons = map[string]string{
	"Large tool-call outputs were pre-compressed and oversized fields were head+tail trimmed within the provider budget.": "过长的工具调用输出在输入模型前已按长度上限做预压缩与首尾裁剪，原内容仍可在原对话中查看。",
	"Large tool-call outputs were selectively pre-compressed within the provider budget.":                                 "过长的工具调用输出在输入模型前已按预算做选择性预压缩，原内容仍可在原对话中查看。",
	"Oversized protected fields were head+tail trimmed within the provider budget.":                                       "部分超长原始字段在输入模型前已按长度上限做首尾裁剪，原内容仍可在原对话中查看。",
}

// HumanOmissionCategory translates digest omission category labels.
func HumanOmissionCategory(s string) string {
	text := strings.TrimSpace(s)
	if v, ok := omissionCategories[text]; ok {
		return v
	}
	if lbl := HumanDeltaLabel(text); lbl != "" {
		return lbl
	}
	return text
}

// HumanOmissionReason translates standard digest omission reason strings.
func HumanOmissionReason(s string) string {
	text := strings.TrimSpace(s)
	if v, ok := omissionReasons[text]; ok {
		return v
	}
	return text
}

// CleanSearchHit strips leading ref prefixes and unverified method hypothesis disclaimers.
func CleanSearchHit(text string) (badge string, cleaned string) {
	body := reLeadingRef.ReplaceAllString(strings.TrimSpace(text), "")
	const disclaimer = "Unaccepted method hypothesis; effectiveness unverified."
	if strings.HasPrefix(body, disclaimer) {
		badge = "待审核假设"
		body = strings.TrimSpace(body[len(disclaimer):])
	}
	return badge, body
}

// CleanPreviewText strips lightweight markdown syntax for list card previews.
func CleanPreviewText(s string) string {
	s = rePrevFence.ReplaceAllString(s, "")
	s = reMDLink.ReplaceAllString(s, "$1")
	s = reBold.ReplaceAllString(s, "$1")
	s = reInlineCode.ReplaceAllString(s, "$1")
	return strings.TrimSpace(s)
}

// TruncateUTF8 truncates s at or below maxBytes on a valid UTF-8 rune boundary.
func TruncateUTF8(s string, maxBytes int) (string, bool) {
	if s == "" || len(s) <= maxBytes {
		return s, false
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	cut := strings.TrimRight(s[:end], " \t\r\n")
	if cut == "" {
		return "", true
	}
	return cut + "…", true
}
