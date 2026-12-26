package synthesis

import (
	"context"
	"errors"

	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/segment"
	"evertrace/storage/store"
)

const (
	JobKind                = llm.JobKindSemanticSynthesis
	SingleHopSchemaVersion = model.SingleHopSchemaVersion

	MaxSelectedDirectRefs = model.MaxSelectedDirectRefs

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

	MaxApproachBytes      = model.MaxApproachTextBytes
	MaxDeltaValueBytes    = model.MaxDeltaValueTextBytes
	MaxTextBytes          = model.MaxDigestTextBytes
	MaxDeltaItems         = model.MaxDigestItems
	MaxProposalSourceRefs = 12
	MaxSingleHopAtoms     = 2

	AgentOnlyMaxOutcomeScore uint8 = 59

	SynthesisJobMaxInputTokens  = llm.SynthesisJobMaxInputTokens
	SynthesisJobMaxOutputTokens = llm.SynthesisJobMaxOutputTokens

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

type TrajectoryEntry struct {
	Reference             string
	Role                  segment.SynthesisRole
	EventTimeUS           int64
	Text                  string
	IsOtherRole           bool
	HasObjectiveGrounding bool
}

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

func (p *PreparedEpisode) IsTrivialMicroEpisode() bool {
	if p == nil {
		return false
	}
	return p.ToolCallRounds == 0 &&
		p.MessageCount <= MicroEpisodeMaxMessages &&
		p.TotalTextBytes < MicroEpisodeMaxBytes
}

type AdmissionCheckFunc func(ctx context.Context, obsRefs []string) error

type ExecuteOutcome struct {
	Digest                *model.SemanticDigest
	Run                   *model.SemanticDerivationRun
	Successor             *model.WorkEpisode
	Job                   store.Job
	TotalUsage            llm.Usage
	CreatedProposals      int
	CorroboratedAtoms     []model.AtomID
	CorroboratedProposals []extract.CorroboratedProposal
	DeterministicMicro    bool
	NoDelta               bool
	PreCompressed         bool
	ScaleTrimmed          bool
	TerminalReason        string
}
