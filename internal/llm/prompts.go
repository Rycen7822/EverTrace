package llm

import (
	"embed"
	"fmt"

	"evertrace/internal/canonical"
)

//go:embed prompts/*.txt
var promptFS embed.FS

// All 9 verbatim active Go v2 system prompts (byte-identical to Rust provider.rs,
// with zero trailing newline and zero wire suffix baked in).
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

// PromptHash computes the canonical ETC1 SHA-256 digest of a raw prompt string
// using schema tag "evertrace.semantic_provider.prompt" v1, byte-compatible with Rust.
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

// EpisodeSummaryPromptHash returns the precomputed ETC1 SHA-256 hash of
// episode_summary.txt (must match Rust's episode_summary_prompt_hash()).
func EpisodeSummaryPromptHash() [32]byte {
	return episodeSummaryPromptHash
}

// FormatPromptTimestamp formats a Unix microsecond timestamp as
// "YYYY-MM-DD HH:MM UTC (Weekday)" using Howard Hinnant's civil-from-days
// algorithm, matching Rust provider.rs:format_prompt_timestamp byte-for-byte.
func FormatPromptTimestamp(timestampUS int64) string {
	totalSecs := divEuclid(timestampUS, 1_000_000)
	days := divEuclid(totalSecs, 86_400)
	secOfDay := remEuclid(totalSecs, 86_400)
	hour := secOfDay / 3_600
	minute := (secOfDay % 3_600) / 60

	// Howard Hinnant civil-from-days algorithm (days since 1970-01-01).
	z := days + 719_468
	var era int64
	if z >= 0 {
		era = z / 146_097
	} else {
		era = (z - 146_096) / 146_097
	}
	doe := uint64(z - era*146_097)
	yoe := (doe - doe/1460 + doe/36524 - doe/146_096) / 365
	y := int64(yoe) + era*400
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	day := doy - (153*mp+2)/5 + 1
	var month uint64
	if mp < 10 {
		month = mp + 3
	} else {
		month = mp - 9
	}
	year := y
	if month <= 2 {
		year++
	}

	var weekday string
	switch remEuclid(days+4, 7) {
	case 0:
		weekday = "Sunday"
	case 1:
		weekday = "Monday"
	case 2:
		weekday = "Tuesday"
	case 3:
		weekday = "Wednesday"
	case 4:
		weekday = "Thursday"
	case 5:
		weekday = "Friday"
	default:
		weekday = "Saturday"
	}
	return fmt.Sprintf("%04d-%02d-%02d %02d:%02d UTC (%s)", year, month, day, hour, minute, weekday)
}

func divEuclid(a, b int64) int64 {
	q := a / b
	if a%b < 0 {
		q--
	}
	return q
}

func remEuclid(a, b int64) int64 {
	r := a % b
	if r < 0 {
		r += b
	}
	return r
}
