package llm

import (
	"embed"
	"time"

	"evertrace/core/canonical"
)

//go:embed prompts/*.txt
var promptFS embed.FS

var (
	PromptEpisodeSummary         string
	PromptToolPreCompress        string
	PromptAssetExtraction        string
	PromptAssetReconcile         string
	PromptProcedureDistillation  string
	PromptDeepDreamCleanup       string
	PromptDeepDreamActiveInspect string
	PromptDeepSearch             string
	PromptSessionBoundary        string

	episodeSummaryPromptHash [32]byte
)

func init() {
	PromptEpisodeSummary = mustReadPrompt("prompts/episode_summary.txt")
	PromptToolPreCompress = mustReadPrompt("prompts/tool_pre_compress.txt")
	PromptAssetExtraction = mustReadPrompt("prompts/asset_extraction.txt")
	PromptAssetReconcile = mustReadPrompt("prompts/asset_reconcile.txt")
	PromptProcedureDistillation = mustReadPrompt("prompts/procedure_distillation.txt")
	PromptDeepDreamCleanup = mustReadPrompt("prompts/deep_dream_cleanup.txt")
	PromptDeepDreamActiveInspect = mustReadPrompt("prompts/deep_dream_active_inspect.txt")
	PromptDeepSearch = mustReadPrompt("prompts/deep_search.txt")
	PromptSessionBoundary = mustReadPrompt("prompts/session_boundary.txt")
	episodeSummaryPromptHash = PromptHash(PromptEpisodeSummary)
}

func mustReadPrompt(path string) string {
	data, err := promptFS.ReadFile(path)
	if err != nil {
		panic("llm: missing embedded prompt " + path + ": " + err.Error())
	}
	return string(data)
}

func PromptHash(prompt string) [32]byte {
	sum, err := canonical.SHA256(
		"evertrace.semantic_provider.prompt",
		1,
		canonical.Bytes([]byte(prompt)),
	)
	if err != nil {
		panic("llm: canonical prompt hash failed: " + err.Error())
	}
	return sum
}

func EpisodeSummaryPromptHash() [32]byte {
	return episodeSummaryPromptHash
}

func FormatPromptTimestamp(timestampUS int64) string {
	return time.UnixMicro(timestampUS).UTC().Format("2006-01-02 15:04 UTC (Monday)")
}

func divEuclid(a, b int64) int64 {
	q := a / b
	if a%b < 0 {
		q--
	}
	return q
}
