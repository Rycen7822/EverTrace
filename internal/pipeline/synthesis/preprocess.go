package synthesis

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"unicode"

	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/store"
)

// RoleDefaultLimit returns the default byte cap for r in Step 3 role-aware trimming.
func RoleDefaultLimit(r segment.SynthesisRole) int {
	switch r {
	case segment.RoleUser:
		return UserItemMaxBytes
	case segment.RoleAssistant:
		return AssistantItemMaxBytes
	case segment.RoleToolCall:
		return ToolCallItemMaxBytes
	case segment.RoleToolResult:
		return ToolResultItemMaxBytes
	case segment.RoleContext:
		return ContextItemMaxBytes
	default:
		return ContextItemMaxBytes
	}
}

// RoleMinLimit returns the minimum scaled floor byte cap for r in Step 5 proportional scaling.
func RoleMinLimit(r segment.SynthesisRole) int {
	switch r {
	case segment.RoleUser:
		return UserItemFloorBytes
	case segment.RoleAssistant:
		return AssistantItemFloorBytes
	case segment.RoleToolCall:
		return ToolCallItemFloorBytes
	case segment.RoleToolResult:
		return ToolResultItemFloorBytes
	case segment.RoleContext:
		return ContextItemFloorBytes
	default:
		return ContextItemFloorBytes
	}
}

func toolNameTail(name string) string {
	trimmed := strings.TrimSpace(name)
	idx := strings.LastIndexAny(trimmed, ":./")
	if idx >= 0 {
		trimmed = trimmed[idx+1:]
	}
	return strings.ToLower(trimmed)
}

// IsReadOnlyToolName reports whether name matches one of the 15 compactable read-only tools.
func IsReadOnlyToolName(name string) bool {
	switch toolNameTail(name) {
	case "read",
		"read_file",
		"view_file",
		"view_file_outline",
		"view_code_item",
		"list_dir",
		"ls",
		"glob",
		"find_by_name",
		"find_files",
		"rg",
		"grep",
		"grep_search",
		"search_files",
		"ripgrep":
		return true
	default:
		return false
	}
}

func isEditToolTail(tail string) bool {
	switch tail {
	case "edit_file",
		"write_file",
		"replace_file_content",
		"multi_replace_file_content",
		"apply_patch",
		"write_to_file",
		"edit",
		"write":
		return true
	default:
		return false
	}
}

func isShellToolTail(tail string) bool {
	switch tail {
	case "run_command", "bash", "shell", "exec":
		return true
	default:
		return false
	}
}

var toolTargetKeys = []string{
	"Path",
	"path",
	"file_path",
	"AbsolutePath",
	"DirectoryPath",
	"SearchPath",
	"Query",
	"query",
	"Pattern",
	"pattern",
	"CommandLine",
	"command",
}

// ParseToolCallNameAndTarget parses `[tool_call:<name>] <args>` and extracts the
// primary path/query/command target (capped at ReadOnlyActionTargetBytes = 160B).
func ParseToolCallNameAndTarget(text string) (name string, target string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(text, "[tool_call:")
	if !hasPrefix {
		return "", "", false
	}
	end := strings.IndexByte(rest, ']')
	if end < 0 {
		return "", "", false
	}
	name = strings.TrimSpace(rest[:end])
	args := strings.TrimSpace(rest[end+1:])
	if args == "" {
		return name, "", true
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(args), &obj) == nil && obj != nil {
		for _, key := range toolTargetKeys {
			if raw, exists := obj[key]; exists {
				var s string
				if json.Unmarshal(raw, &s) == nil {
					return name, SanitizeSingleLineText(s, ReadOnlyActionTargetBytes), true
				}
			}
		}
	}
	return name, SanitizeSingleLineText(args, ReadOnlyActionTargetBytes), true
}

// IsErrorToolResult scans the first 512 bytes (UTF-8 safe) of a tool result for
// error markers. Error results are NEVER compacted by Step 2.
func IsErrorToolResult(text string) bool {
	limit := min(512, len(text))
	head := text[:segment.FloorCharBoundary(text, limit)]
	lower := strings.ToLower(head)
	if strings.HasPrefix(head, "[tool_output:err") || strings.Contains(lower, ":err]") {
		return true
	}
	if strings.Contains(lower, "exit_code=") && !strings.Contains(lower, "exit_code=0") {
		return true
	}
	if strings.Contains(lower, "exited with code ") && !strings.Contains(lower, "exited with code 0") {
		return true
	}
	return strings.Contains(lower, "error:") ||
		strings.Contains(lower, "panic") ||
		strings.Contains(lower, "failed")
}

// Step 1: ExtractTouchedArtifacts MUST run BEFORE compaction.
// Extracts deterministic code-work anchors: branch_hints (<=4), edited_paths (<=24),
// and verification_commands (<=8) tagged [ok], [failed], or [unobserved].
func ExtractTouchedArtifacts(entries []TrajectoryEntry, ep model.WorkEpisode) *llm.EpisodeTouchedArtifacts {
	branchHints := make(map[string]struct{})
	editedPaths := make(map[string]struct{})
	var verifyCmds []string
	seenCmds := make(map[string]struct{})

	for _, target := range ep.PhaseContract.PrimaryTargets {
		clean := SanitizeSingleLineText(target, ReadOnlyActionTargetBytes)
		if clean != "" && len(editedPaths) < 24 {
			editedPaths[clean] = struct{}{}
		}
	}

	branchKeywords := []string{
		"git checkout ",
		"git switch ",
		"git checkout -b ",
		"git switch -c ",
	}

	for idx, entry := range entries {
		if entry.Role != segment.RoleToolCall {
			continue
		}
		name, target, ok := ParseToolCallNameAndTarget(entry.Text)
		if !ok {
			continue
		}
		tail := toolNameTail(name)
		if isEditToolTail(tail) {
			if target != "" && len(editedPaths) < 24 {
				editedPaths[target] = struct{}{}
			}
			continue
		}
		if isShellToolTail(tail) && target != "" {
			for _, kw := range branchKeywords {
				if pos := strings.Index(target, kw); pos >= 0 {
					after := strings.TrimLeftFunc(target[pos+len(kw):], unicode.IsSpace)
					fields := strings.Fields(after)
					if len(fields) > 0 && !strings.HasPrefix(fields[0], "-") && len(branchHints) < 4 {
						if cleanBranch := SanitizeSingleLineText(fields[0], 80); cleanBranch != "" {
							branchHints[cleanBranch] = struct{}{}
						}
					}
				}
			}
			lowerCmd := strings.ToLower(target)
			isVerify := strings.Contains(lowerCmd, "cargo ") ||
				strings.Contains(lowerCmd, "pytest") ||
				strings.Contains(lowerCmd, "npm test") ||
				strings.Contains(lowerCmd, "npm run test") ||
				strings.Contains(lowerCmd, "git commit") ||
				strings.Contains(lowerCmd, "git push")
			if isVerify && len(verifyCmds) < 8 {
				status := "unobserved"
				if idx+1 < len(entries) && entries[idx+1].Role == segment.RoleToolResult {
					if IsErrorToolResult(entries[idx+1].Text) {
						status = "failed"
					} else {
						status = "ok"
					}
				}
				label := fmt.Sprintf("%s [%s]", target, status)
				if _, dup := seenCmds[label]; !dup {
					seenCmds[label] = struct{}{}
					verifyCmds = append(verifyCmds, label)
				}
			}
		}
	}

	branches := sortedSetKeys(branchHints)
	edited := sortedSetKeys(editedPaths)
	if len(branches) == 0 && len(edited) == 0 && len(verifyCmds) == 0 {
		return nil
	}
	return &llm.EpisodeTouchedArtifacts{
		BranchHints:          branches,
		EditedPaths:          edited,
		VerificationCommands: verifyCmds,
	}
}

// Step 2: CompactLowSignalToolEntries compacts the 15 read-only tools and their
// non-error results (> 240 bytes) while strictly preserving ALL error tool results verbatim.
func CompactLowSignalToolEntries(entries []TrajectoryEntry) int {
	compacted := 0
	var activeRO *struct {
		name   string
		target string
	}
	for i := range entries {
		entry := &entries[i]
		switch entry.Role {
		case segment.RoleToolCall:
			name, target, ok := ParseToolCallNameAndTarget(entry.Text)
			if ok && IsReadOnlyToolName(name) {
				compactCall := "[action] " + name
				if target != "" {
					compactCall += " " + target
				}
				if len(entry.Text) > len(compactCall) {
					entry.Text = compactCall
					compacted++
				}
				activeRO = &struct {
					name   string
					target string
				}{name: name, target: target}
			} else {
				activeRO = nil
			}
		case segment.RoleToolResult:
			// Preserve ALL errors verbatim!
			if IsErrorToolResult(entry.Text) {
				activeRO = nil
				continue
			}
			var resultTool string
			if rest, hasPrefix := strings.CutPrefix(entry.Text, "[tool_output:"); hasPrefix {
				end := strings.IndexAny(rest, "]:")
				if end > 0 {
					cand := rest[:end]
					if IsReadOnlyToolName(cand) {
						resultTool = cand
					}
				}
			}
			if activeRO != nil {
				if len(entry.Text) > ReadOnlyCompactionMinBytes {
					if activeRO.target == "" {
						entry.Text = fmt.Sprintf("[action_ok] %s (%d bytes)", activeRO.name, len(entry.Text))
					} else {
						entry.Text = fmt.Sprintf("[action_ok] %s %s (%d bytes)", activeRO.name, activeRO.target, len(entry.Text))
					}
					compacted++
				}
			} else if resultTool != "" && len(entry.Text) > ReadOnlyCompactionMinBytes {
				entry.Text = fmt.Sprintf("[action_ok] %s (%d bytes)", resultTool, len(entry.Text))
				compacted++
			}
		default:
			activeRO = nil
		}
	}
	return compacted
}

// SelectBoundedDirectRefs selects up to cap sorted unique obs: references in priority order:
// (1) priorityRefs -> (2) all User/Assistant messages -> (3) non-compacted error ToolResults
// and ToolCalls -> (4) remaining entries.
func SelectBoundedDirectRefs(entries []TrajectoryEntry, priorityRefs map[string]struct{}, cap int) []string {
	if cap <= 0 {
		return nil
	}
	chosen := make(map[string]struct{}, min(cap, len(entries)+len(priorityRefs)))
	add := func(ref string) bool {
		if ref == "" {
			return len(chosen) < cap
		}
		if _, exists := chosen[ref]; exists {
			return true
		}
		if len(chosen) >= cap {
			return false
		}
		chosen[ref] = struct{}{}
		return len(chosen) < cap
	}

	if len(priorityRefs) > 0 {
		for _, ref := range sortedSetKeys(priorityRefs) {
			if !add(ref) {
				return sortedSetKeys(chosen)
			}
		}
	}
	for i := range entries {
		if entries[i].Role.IsMessage() {
			if !add(entries[i].Reference) {
				return sortedSetKeys(chosen)
			}
		}
	}
	for i := range entries {
		e := &entries[i]
		if !e.Role.IsMessage() &&
			!strings.HasPrefix(e.Text, "[action") &&
			(IsErrorToolResult(e.Text) || e.Role == segment.RoleToolCall) {
			if !add(e.Reference) {
				return sortedSetKeys(chosen)
			}
		}
	}
	for i := range entries {
		if !add(entries[i].Reference) {
			return sortedSetKeys(chosen)
		}
	}
	return sortedSetKeys(chosen)
}

// Step 3 (and Step 5 with scale < 1.0): ApplyRoleAwareTrim clips each entry's
// text using multiline head+tail truncation respecting per-role defaults, floors,
// and head/tail ratios (ToolResult 60/40, all other roles 70/30).
func ApplyRoleAwareTrim(entries []TrajectoryEntry, scale float64) []string {
	var truncatedRefs []string
	for i := range entries {
		e := &entries[i]
		base := RoleDefaultLimit(e.Role)
		floor := RoleMinLimit(e.Role)
		limit := base
		if scale < 0.999 {
			scaled := int(math.Round(float64(base) * scale))
			if scaled < floor {
				scaled = floor
			}
			limit = scaled
		}
		headRatio := 0.7
		if e.Role == segment.RoleToolResult {
			headRatio = 0.6
		}
		trimmed, wasCut := BoundedMultilineHeadTail(e.Text, limit, headRatio)
		e.Text = trimmed
		if wasCut && e.Reference != "" {
			truncatedRefs = append(truncatedRefs, e.Reference)
		}
	}
	slices.Sort(truncatedRefs)
	return slices.Compact(truncatedRefs)
}

// BoundedMultilineHeadTail normalizes line endings/tabs/control chars and applies
// UTF-8 safe head+tail clipping with "\n... [omitted middle] ...\n" when over maxBytes.
func BoundedMultilineHeadTail(raw string, maxBytes int, headRatio float64) (string, bool) {
	const omitted = "\n... [omitted middle] ...\n"
	clean := SanitizeMultilineUnbounded(raw)
	if len(clean) <= maxBytes {
		return clean, false
	}
	if maxBytes <= len(omitted)+4 {
		end := segment.FloorCharBoundary(clean, maxBytes)
		return strings.TrimRightFunc(clean[:end], unicode.IsSpace), true
	}
	ratio := headRatio
	if ratio < 0.1 {
		ratio = 0.1
	} else if ratio > 0.9 {
		ratio = 0.9
	}
	budget := maxBytes - len(omitted)
	headBudget := int(math.Round(float64(budget) * ratio))
	tailBudget := max(budget-headBudget, 0)
	headEnd := segment.FloorCharBoundary(clean, min(headBudget, len(clean)))
	tailStart := segment.CeilCharBoundary(clean, max(len(clean)-tailBudget, 0))
	head := strings.TrimRightFunc(clean[:headEnd], unicode.IsSpace)
	tail := strings.TrimLeftFunc(clean[tailStart:], unicode.IsSpace)
	var out strings.Builder
	out.Grow(len(head) + len(omitted) + len(tail))
	out.WriteString(head)
	out.WriteString(omitted)
	out.WriteString(tail)
	return out.String(), true
}

// SanitizeMultilineUnbounded normalizes CRLF/CR to LF, tabs to two spaces, drops
// other control characters, and trims outer whitespace.
func SanitizeMultilineUnbounded(raw string) string {
	var out strings.Builder
	out.Grow(len(raw))
	runes := []rune(raw)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == '\r':
			if i+1 < len(runes) && runes[i+1] == '\n' {
				i++
			}
			out.WriteByte('\n')
		case r == '\n':
			out.WriteByte('\n')
		case r == '\t':
			out.WriteString("  ")
		case unicode.IsControl(r):
			// drop
		default:
			out.WriteRune(r)
		}
	}
	return strings.TrimSpace(out.String())
}

// SanitizeMultiline normalizes multiline text and truncates at UTF-8 boundary <= maxBytes.
func SanitizeMultiline(raw string, maxBytes int) string {
	clean := SanitizeMultilineUnbounded(raw)
	if len(clean) <= maxBytes {
		return clean
	}
	end := segment.FloorCharBoundary(clean, maxBytes)
	return strings.TrimRightFunc(clean[:end], unicode.IsSpace)
}

// SanitizeSingleLineText sanitizes raw to a single line clipped to maxBytes.
func SanitizeSingleLineText(raw string, maxBytes int) string {
	clean, _ := segment.BoundedProtectedTextWithLimit(raw, maxBytes)
	return clean
}

func collectToolGroups(entries []TrajectoryEntry) [][]int {
	var groups [][]int
	for i := 0; i < len(entries); {
		if entries[i].Role == segment.RoleToolCall {
			group := []int{i}
			j := i + 1
			for j < len(entries) && entries[j].Role == segment.RoleToolResult {
				group = append(group, j)
				j++
			}
			groups = append(groups, group)
			i = j
		} else if entries[i].Role == segment.RoleToolResult {
			groups = append(groups, []int{i})
			i++
		} else {
			i++
		}
	}
	return groups
}

// Step 4: SelectivePreCompressTools groups adjacent ToolCall+ToolResult* runs,
// and when total tool bytes > 192 KiB selects largest groups until estimated total
// <= 192 KiB (assuming 90% compression), skips items < 200B, packs <= 96 KiB chunks,
// and calls client.CompressToolChunk in parallel (capped by maxExtraCalls and 4).
// Any chunk error silently preserves original text.
func SelectivePreCompressTools(
	ctx context.Context,
	entries []TrajectoryEntry,
	client llm.SemanticClient,
	maxExtraCalls int,
	admit llm.AdmissionFunc,
) (llm.Usage, bool) {
	if client == nil || maxExtraCalls <= 0 {
		return llm.Usage{}, false
	}
	groups := collectToolGroups(entries)
	if len(groups) == 0 {
		return llm.Usage{}, false
	}

	type groupSize struct {
		gi    int
		bytes int
	}
	sizes := make([]groupSize, len(groups))
	totalToolBytes := 0
	for gi, idxs := range groups {
		sum := 0
		for _, idx := range idxs {
			sum += len(entries[idx].Text)
		}
		sizes[gi] = groupSize{gi: gi, bytes: sum}
		totalToolBytes += sum
	}
	if totalToolBytes <= PreCompressTriggerBytes {
		return llm.Usage{}, false
	}

	ranked := slices.Clone(sizes)
	slices.SortFunc(ranked, func(a, b groupSize) int {
		if c := cmp.Compare(b.bytes, a.bytes); c != 0 {
			return c
		}
		return cmp.Compare(a.gi, b.gi)
	})

	chosenGroups := make(map[int]struct{})
	estTotal := float64(totalToolBytes)
	for _, g := range ranked {
		if estTotal <= float64(PreCompressTriggerBytes) {
			break
		}
		chosenGroups[g.gi] = struct{}{}
		estTotal -= float64(g.bytes) * 0.9
	}

	var chunks [][]llm.ToolPreCompressItem
	var curChunk []llm.ToolPreCompressItem
	curBytes := 0
	for gi, idxs := range groups {
		if _, ok := chosenGroups[gi]; !ok {
			continue
		}
		var groupItems []llm.ToolPreCompressItem
		groupBytes := 0
		for _, idx := range idxs {
			if len(entries[idx].Text) < PreCompressShortKeepBytes {
				continue
			}
			groupItems = append(groupItems, llm.ToolPreCompressItem{
				Idx:  uint32(idx),
				Role: entries[idx].Role.String(),
				Text: entries[idx].Text,
			})
			groupBytes += len(entries[idx].Text) + 64
		}
		if len(groupItems) == 0 {
			continue
		}
		if len(curChunk) > 0 && curBytes+groupBytes > PreCompressChunkBytes {
			chunks = append(chunks, curChunk)
			curChunk = nil
			curBytes = 0
		}
		curBytes += groupBytes
		curChunk = append(curChunk, groupItems...)
	}
	if len(curChunk) > 0 {
		chunks = append(chunks, curChunk)
	}
	capCalls := min(maxExtraCalls, PreCompressMaxParallel)
	if len(chunks) > capCalls {
		chunks = chunks[:capCalls]
	}
	if len(chunks) == 0 {
		return llm.Usage{}, false
	}

	type chunkResult struct {
		items []llm.CompressedToolItem
		usage llm.Usage
		err   error
	}
	results := make([]chunkResult, len(chunks))
	var wg sync.WaitGroup
	for i, chunk := range chunks {
		wg.Add(1)
		go func(slot int, items []llm.ToolPreCompressItem) {
			defer wg.Done()
			compressed, u, err := client.CompressToolChunk(ctx, items, admit)
			results[slot] = chunkResult{items: compressed, usage: u, err: err}
		}(i, chunk)
	}
	wg.Wait()

	var totalUsage llm.Usage
	anyCompressed := false
	for slot, res := range results {
		if res.err != nil {
			if res.usage.Calls > 0 || res.usage.InputTokens > 0 || res.usage.OutputTokens > 0 {
				totalUsage = llm.AddUsage(totalUsage, res.usage)
			}
			continue
		}
		if res.usage.Calls == 0 {
			res.usage.Calls = 1
		}
		totalUsage = llm.AddUsage(totalUsage, res.usage)
		allowed := make(map[int]struct{}, len(chunks[slot]))
		for _, sent := range chunks[slot] {
			allowed[int(sent.Idx)] = struct{}{}
		}
		for _, item := range res.items {
			idx := int(item.Idx)
			if _, ok := allowed[idx]; !ok {
				continue
			}
			if idx >= 0 && idx < len(entries) {
				clean := SanitizeMultiline(item.Text, RoleDefaultLimit(entries[idx].Role))
				if clean != "" {
					entries[idx].Text = clean
					anyCompressed = true
				}
			}
		}
	}
	return totalUsage, anyCompressed
}

// BuildTrajectoryInput assembles the EpisodeTrajectoryInput payload for Stage 2b LLM synthesis.
func BuildTrajectoryInput(
	ep model.WorkEpisode,
	entries []TrajectoryEntry,
	repositoryName *string,
	priorContext *llm.EpisodePriorContext,
	touchedArtifacts *llm.EpisodeTouchedArtifacts,
) llm.EpisodeTrajectoryInput {
	startTS := llm.FormatPromptTimestamp(0)
	if len(entries) > 0 {
		startTS = llm.FormatPromptTimestamp(entries[0].EventTimeUS)
	}
	messages := make([]llm.EpisodeTrajectoryItem, len(entries))
	for i, e := range entries {
		messages[i] = llm.EpisodeTrajectoryItem{
			Idx:       uint32(i),
			Role:      e.Role.String(),
			Timestamp: llm.FormatPromptTimestamp(e.EventTimeUS),
			Text:      e.Text,
		}
	}
	var epLabel, epGoal *string
	if strings.TrimSpace(ep.PhaseContract.PhaseLabel) != "" {
		s := ep.PhaseContract.PhaseLabel
		epLabel = &s
	}
	if strings.TrimSpace(ep.PhaseContract.LocalGoal) != "" {
		s := ep.PhaseContract.LocalGoal
		epGoal = &s
	}
	return llm.EpisodeTrajectoryInput{
		RepositoryName:        repositoryName,
		EpisodeLabel:          epLabel,
		EpisodeGoal:           epGoal,
		PriorContext:          priorContext,
		TouchedArtifacts:      touchedArtifacts,
		ConversationStartTime: startTS,
		Messages:              messages,
	}
}

// Step 5: BuildAndScaleTrajectory builds EpisodeTrajectoryInput and, if its
// serialized JSON exceeds FinalInputMaxBytes (360 KiB), proportionally rescales
// entries via ApplyRoleAwareTrim (respecting per-role floors) and rebuilds it.
func BuildAndScaleTrajectory(
	ep model.WorkEpisode,
	entries []TrajectoryEntry,
	repositoryName *string,
	priorContext *llm.EpisodePriorContext,
	touchedArtifacts *llm.EpisodeTouchedArtifacts,
) (trajectory llm.EpisodeTrajectoryInput, serializedLen int, scaleTrimmed bool) {
	trajectory = BuildTrajectoryInput(ep, entries, repositoryName, priorContext, touchedArtifacts)
	raw, err := codec.MarshalCanonical(trajectory)
	if err != nil {
		serializedLen = math.MaxInt
	} else {
		serializedLen = len(raw)
	}
	if serializedLen > FinalInputMaxBytes {
		scale := float64(FinalInputMaxBytes) / float64(serializedLen)
		ApplyRoleAwareTrim(entries, scale)
		trajectory = BuildTrajectoryInput(ep, entries, repositoryName, priorContext, touchedArtifacts)
		if raw2, err := codec.MarshalCanonical(trajectory); err == nil {
			serializedLen = len(raw2)
		}
		scaleTrimmed = true
	}
	return trajectory, serializedLen, scaleTrimmed
}

// CollectPriorContext loads read-only continuity context (<= 4 KiB) from the most
// recent closed episode in the same workstream (preferred) or task with
// source_watermark < ep.SourceWatermark.
func CollectPriorContext(
	r store.Reader,
	cas segment.CASReader,
	ep model.WorkEpisode,
) *llm.EpisodePriorContext {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json
		FROM work_episodes
		WHERE is_current = 1
		  AND lifecycle_status = 'closed'
		  AND episode_id <> ?
		  AND source_watermark < ?
		  AND (workstream_id = ? OR task_id = ?)
	`)
	if err != nil {
		return nil
	}
	stmt.BindText(1, ep.EpisodeID.String())
	stmt.BindInt64(2, int64(ep.SourceWatermark))
	stmt.BindText(3, ep.WorkstreamID.String())
	stmt.BindText(4, ep.TaskID.String())

	var best *model.WorkEpisode
	for stmt.Step() {
		var cand model.WorkEpisode
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &cand) != nil {
			continue
		}
		if best == nil || isBetterPriorEpisode(&cand, best, ep.WorkstreamID) {
			cp := cand
			best = &cp
		}
	}
	stmt.Close()
	if best == nil {
		return nil
	}

	var prevDigest *model.SemanticDigest
	if len(best.SemanticDigestRefs) > 0 {
		for i := len(best.SemanticDigestRefs) - 1; i >= 0; i-- {
			digID, err := model.ParseSemanticDigestID(best.SemanticDigestRefs[i])
			if err != nil {
				continue
			}
			if d := loadSemanticDigestByID(r.Conn(), digID.String()); d != nil {
				prevDigest = d
				break
			}
		}
	}

	var prevLabel *string
	if strings.TrimSpace(best.PhaseContract.PhaseLabel) != "" {
		s := SanitizeSingleLineText(best.PhaseContract.PhaseLabel, 256)
		if s != "" {
			prevLabel = &s
		}
	}

	var prevInsight *string
	var prevOpenLoops []string
	if prevDigest != nil {
		if prevDigest.Application.KeyInsight != nil {
			s := SanitizeSingleLineText(*prevDigest.Application.KeyInsight, 512)
			if s != "" {
				prevInsight = &s
			}
		}
		for i, o := range prevDigest.Application.OpenLoops {
			if i >= 4 {
				break
			}
			s := SanitizeSingleLineText(o.Label+": "+o.Value, 320)
			if s != "" {
				prevOpenLoops = append(prevOpenLoops, s)
			}
		}
	}

	usedBytes := 0
	if prevLabel != nil {
		usedBytes += len(*prevLabel)
	}
	if prevInsight != nil {
		usedBytes += len(*prevInsight)
	}
	for _, loop := range prevOpenLoops {
		usedBytes += len(loop)
	}

	var trailingTurns []string
	if prevPrep, err := CollectEpisode(r, cas, *best, model.DigestTriggerEpisodeFinal); err == nil && prevPrep != nil {
		type indexedEntry struct {
			idx   int
			entry TrajectoryEntry
		}
		var lastUsers []indexedEntry
		for i := len(prevPrep.Entries) - 1; i >= 0 && len(lastUsers) < 2; i-- {
			if prevPrep.Entries[i].Role == segment.RoleUser {
				lastUsers = append(lastUsers, indexedEntry{idx: i, entry: prevPrep.Entries[i]})
			}
		}
		var selected []indexedEntry
		selected = append(selected, lastUsers...)
		for i := len(prevPrep.Entries) - 1; i >= 0; i-- {
			if prevPrep.Entries[i].Role == segment.RoleAssistant {
				selected = append(selected, indexedEntry{idx: i, entry: prevPrep.Entries[i]})
				break
			}
		}
		slices.SortFunc(selected, func(a, b indexedEntry) int {
			return cmp.Compare(a.idx, b.idx)
		})

		for _, sel := range selected {
			remaining := PriorContextMaxBytes - usedBytes
			if remaining < 128 {
				break
			}
			capBytes := min(remaining, 1200)
			snippet := SanitizeMultiline(sel.entry.Text, capBytes)
			if snippet == "" {
				continue
			}
			line := fmt.Sprintf("[%s] %s", sel.entry.Role.String(), snippet)
			usedBytes += len(line)
			trailingTurns = append(trailingTurns, line)
		}
	}

	if prevLabel == nil && prevInsight == nil && len(prevOpenLoops) == 0 && len(trailingTurns) == 0 {
		return nil
	}
	return &llm.EpisodePriorContext{
		PreviousEpisodeLabel: prevLabel,
		PreviousKeyInsight:   prevInsight,
		PreviousOpenLoops:    prevOpenLoops,
		TrailingTurns:        trailingTurns,
	}
}

func isBetterPriorEpisode(cand, best *model.WorkEpisode, targetWS model.WorkstreamID) bool {
	candSameWS := cand.WorkstreamID == targetWS
	bestSameWS := best.WorkstreamID == targetWS
	if candSameWS != bestSameWS {
		return candSameWS
	}
	if cand.SourceWatermark != best.SourceWatermark {
		return cand.SourceWatermark > best.SourceWatermark
	}
	return cand.RevisionGeneration > best.RevisionGeneration
}

func sortedSetKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
