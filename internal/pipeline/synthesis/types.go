// Package synthesis implements EverTrace Go v2 high-fidelity single-hop L1
// episode synthesis + single-hop L2 Atom candidate materialization
// (SINGLE_HOP_SCHEMA_VERSION = 2), completely retiring legacy v1 two-hop
// synthesis and source-level summaries.
package synthesis

import (
	"context"
	"errors"

	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/store"
)

const (
	// JobKind is the canonical durable job kind for L1 episode synthesis.
	JobKind = llm.JobKindSemanticSynthesis
	// SingleHopSchemaVersion is the active v2 single-hop synthesis schema version.
	SingleHopSchemaVersion = model.SingleHopSchemaVersion

	MaxSelectedDirectRefs = model.MaxSelectedDirectRefs // 256

	MicroEpisodeMaxMessages = 2
	MicroEpisodeMaxBytes    = 120

	UserItemMaxBytes       = 24 * 1024
	AssistantItemMaxBytes  = 16 * 1024
	ToolCallItemMaxBytes   = 4 * 1024
	ToolResultItemMaxBytes = 6 * 1024
	ContextItemMaxBytes    = 4 * 1024

	UserItemFloorBytes       = 8 * 1024
	AssistantItemFloorBytes  = 6 * 1024
	ToolCallItemFloorBytes   = 1024
	ToolResultItemFloorBytes = 2048
	ContextItemFloorBytes    = 1024

	PriorContextMaxBytes       = 4 * 1024
	ReadOnlyActionTargetBytes  = 160
	ReadOnlyCompactionMinBytes = 240

	PreCompressTriggerBytes   = 192 * 1024
	PreCompressChunkBytes     = 96 * 1024
	PreCompressShortKeepBytes = 200
	PreCompressMaxParallel    = 4
	FinalInputMaxBytes        = 360 * 1024

	MaxApproachBytes      = model.MaxApproachTextBytes   // 16 KiB
	MaxDeltaValueBytes    = model.MaxDeltaValueTextBytes // 8 KiB
	MaxTextBytes          = model.MaxDigestTextBytes     // 4 KiB
	MaxDeltaItems         = model.MaxDigestItems         // 64
	MaxProposalSourceRefs = 12
	MaxSingleHopAtoms     = 2

	// AgentOnlyMaxOutcomeScore caps outcome_score for agent-only episodes without
	// tool results, observed host/tool grounding, or post-action user messages,
	// keeping unverified assistant self-claims below the 60-point distillation bar.
	AgentOnlyMaxOutcomeScore uint8 = 59

	SynthesisJobMaxInputTokens  = llm.SynthesisJobMaxInputTokens  // 100_000
	SynthesisJobMaxOutputTokens = llm.SynthesisJobMaxOutputTokens // 8_192

	MaxTransientRetryAttempts int64 = 6
	MaxSchemaRetryAttempts    int64 = 2
	AdmissionChunkSize              = 64
)

var (
	ErrInvalidInput    = errors.New("synthesis: invalid input")
	ErrBaseConflict    = errors.New("synthesis: episode revision is stale or conflicted")
	ErrStore           = errors.New("synthesis: store error")
	ErrBudgetExhausted = errors.New("synthesis: daily LLM budget exhausted")
	ErrNotAdmitted     = errors.New("synthesis: pre-call admission denied")
)

// TrajectoryEntry is one chronological, wrapper-stripped entry in an episode trajectory.
type TrajectoryEntry struct {
	Reference             string
	Role                  segment.SynthesisRole
	EventTimeUS           int64
	Text                  string
	IsOtherRole           bool
	HasObjectiveGrounding bool
}

// PreparedEpisode holds a collected, deduplicated episode trajectory prior to preprocessing.
type PreparedEpisode struct {
	Episode            model.WorkEpisode
	Trigger            model.SemanticDigestTrigger
	Entries            []TrajectoryEntry
	SelectedDirectRefs []string
	UserMessageCount   int
	MessageCount       int
	ToolCallRounds     int
	TotalTextBytes     int
}

// IsTrivialMicroEpisode reports whether p qualifies for the 0-LLM deterministic skip:
// tool_call_rounds == 0 && message_count <= 2 && total_text_bytes < 120.
func (p *PreparedEpisode) IsTrivialMicroEpisode() bool {
	if p == nil {
		return false
	}
	return p.ToolCallRounds == 0 &&
		p.MessageCount <= MicroEpisodeMaxMessages &&
		p.TotalTextBytes < MicroEpisodeMaxBytes
}

// AdmissionCheckFunc verifies that a chunk of obs: references remains admissible
// (not deleted, purged, or trust-revoked) immediately before/after outbound LLM traffic.
type AdmissionCheckFunc func(ctx context.Context, obsRefs []string) error

// ExecuteOutcome summarizes the result of executing one semantic_synthesis_v1 job.
type ExecuteOutcome struct {
	Digest             *model.SemanticDigest
	Run                *model.SemanticDerivationRun
	Successor          *model.WorkEpisode
	Job                store.Job
	TotalUsage         llm.Usage
	DeterministicMicro bool
	NoDelta            bool
	PreCompressed      bool
	ScaleTrimmed       bool
	TerminalReason     string
}
