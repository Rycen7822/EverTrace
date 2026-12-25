// Package segment implements EverTrace Go v2 cross-host session episode
// segmentation (session_episode_segmentation_v1), replacing legacy op-level
// segmentation with chronological multi-stream buffering, 3-host record
// parsing, Codex mirror deduplication, injected wrapper stripping, bounded
// LLM boundary detection with anti-deadlock cap progress, and 2048-obs chunking.
package segment

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

const (
	// JobKind is the canonical durable job kind for cross-host session segmentation.
	JobKind = llm.JobKindSessionSegmentation
	// JobPriority is the scheduling priority for session segmentation jobs.
	JobPriority int64 = 8

	MaxBoundaryMessageBytes    = 1024
	BoundaryMaxInputTokens     = uint64(32_768)
	BoundaryMaxOutputTokens    = uint64(2_048)
	BoundaryWindowMaxJSONBytes = 96 * 1024
	MaxEpisodeObservations     = 2048
	AdmissionChunkSize         = 64
	DeterministicWallTimeMs    = uint64(5_000)
	MaxBackoffUS               = int64(300_000_000) // 5 minutes
	MaxRetryAttempts           = int64(6)

	maxPhaseLabelBytes = 256
	maxLocalGoalBytes  = 512
	fallbackGoalBytes  = 160
	maxCASReadBytes    = 512 * 1024
)

var (
	ErrInvalidInput    = errors.New("segment: invalid input")
	ErrStore           = errors.New("segment: store error")
	ErrStaleTarget     = errors.New("segment: target is stale")
	ErrBlocked         = errors.New("segment: target repository or observation is blocked")
	ErrBudgetExhausted = errors.New("segment: daily LLM budget exhausted")
)

// TriggerKind classifies why an uncut session buffer became eligible for cutting.
// Priority order: TriggerFinalFlush > TriggerBatchThreshold > TriggerQuietWindow.
type TriggerKind uint8

const (
	TriggerFinalFlush TriggerKind = iota + 1
	TriggerBatchThreshold
	TriggerQuietWindow
)

// Tag returns the stable idempotency key suffix for k.
func (k TriggerKind) Tag() string {
	switch k {
	case TriggerFinalFlush:
		return "final"
	case TriggerBatchThreshold:
		return "batch"
	case TriggerQuietWindow:
		return "quiet"
	default:
		return ""
	}
}

// SynthesisRole classifies a parsed transcript record for synthesis and boundary cutting.
type SynthesisRole uint8

const (
	RoleUser SynthesisRole = iota + 1
	RoleAssistant
	RoleToolCall
	RoleToolResult
	RoleContext
)

// String returns the canonical prompt wire role string.
func (r SynthesisRole) String() string {
	switch r {
	case RoleUser:
		return "user"
	case RoleAssistant:
		return "assistant"
	case RoleToolCall:
		return "tool_call"
	case RoleToolResult:
		return "tool_result"
	case RoleContext:
		return "context"
	default:
		return "context"
	}
}

// IsMessage reports whether r represents a conversational user or assistant turn.
func (r SynthesisRole) IsMessage() bool {
	return r == RoleUser || r == RoleAssistant
}

// BufferItemKind distinguishes conversational messages from tool/context items.
type BufferItemKind struct {
	IsMessage bool
	Role      string // "user" | "assistant" | "message" when IsMessage == true
	Text      string
}

// BufferItem is one chronological observation inside an uncut session buffer.
type BufferItem struct {
	ObsID            model.SourceObservationID
	SourceInstanceID string
	SourceRevision   string
	SourceSequence   int64
	UpdatedSeq       int64
	EventTimeUS      int64
	RecordedAtUS     int64
	RepositoryID     model.RepositoryID
	WorktreeID       model.WorktreeID
	Kind             BufferItemKind
	IsOtherRole      bool
}

// UncutBuffer holds the bounded uncut observation window for a single session.
type UncutBuffer struct {
	SessionID            string
	RepositoryID         model.RepositoryID
	WorktreeID           model.WorktreeID
	WorktreeIDs          []model.WorktreeID
	Items                []BufferItem
	BoundaryMessages     []llm.BoundaryMessageInput
	CanonicalMessageObs  []model.SourceObservationID // preferred canonical obs: ref per BoundaryMessages[i]
	MessagePositions     []int
	TotalUncutMessages   int
	WindowTruncatedByCap bool
	IsFinal              bool
	LatestRecordedAtUS   int64
	MaxSourceSequence    int64
}

// MaxUpdatedSeq returns the highest store sequence among items in b.
func (b *UncutBuffer) MaxUpdatedSeq() int64 {
	var maxSeq int64
	for i := range b.Items {
		if b.Items[i].UpdatedSeq > maxSeq {
			maxSeq = b.Items[i].UpdatedSeq
		}
	}
	return maxSeq
}

// CutSlice is one finalized episode slice ready for persistence.
type CutSlice struct {
	PhaseKind             model.PhaseKind
	PhaseLabel            string
	LocalGoal             string
	SourceObservationRefs []model.SourceObservationID
	SourceWatermark       uint64
	WorktreeID            model.WorktreeID
	StartedAtUS           int64
	EndedAtUS             int64
}

// CASReader optionally reads protected record bytes from CAS when inline/surface text is absent.
type CASReader interface {
	ReadBounded(casRef string, maxBytes int) ([]byte, error)
}

// AccessChecker optionally verifies external repository/observation access policies
// (e.g. live host trust revocation or capability checks).
type AccessChecker interface {
	RepositoryAllowed(ctx context.Context, repoID model.RepositoryID) (bool, error)
	ObservationsAllowed(ctx context.Context, obsIDs []model.SourceObservationID) (bool, error)
}

// TaskScopeMembership records a task's repository and worktree scope membership.
type TaskScopeMembership struct {
	RepositoryInstanceID *model.RepositoryID             `json:"repository_instance_id"`
	WorktreeInstanceIDs  codec.NonNilSlice[model.WorktreeID] `json:"worktree_instance_ids"`
}

// TaskPayload is the JSON payload stored in tasks.payload_json for session tasks.
type TaskPayload struct {
	TaskID                model.TaskID                         `json:"task_id"`
	RevisionID            model.RevisionID                     `json:"revision_id"`
	PredecessorRevisionID *model.RevisionID                    `json:"predecessor_revision_id"`
	RequestRootRefs       codec.NonNilSlice[string]            `json:"request_root_refs"`
	CanonicalGoal         string                               `json:"canonical_goal"`
	ScopeMemberships      codec.NonNilSlice[TaskScopeMembership] `json:"scope_memberships"`
	IdentityConfidence    string                               `json:"identity_confidence"`
	Lifecycle             string                               `json:"lifecycle"`
	CreatedAtUS           int64                                `json:"created_at_us"`
	ClosedAtUS            *int64                               `json:"closed_at_us"`
	SourceWatermark       uint64                               `json:"source_watermark"`
}

// WorkstreamPayload is the JSON payload stored in workstreams.payload_json for session workstreams.
type WorkstreamPayload struct {
	WorkstreamID               model.WorkstreamID                  `json:"workstream_id"`
	RevisionID                 model.RevisionID                    `json:"revision_id"`
	PredecessorRevisionID      *model.RevisionID                   `json:"predecessor_revision_id"`
	TaskID                     model.TaskID                        `json:"task_id"`
	RepositoryInstanceID       *model.RepositoryID                 `json:"repository_instance_id"`
	WorktreeInstanceIDs        codec.NonNilSlice[model.WorktreeID] `json:"worktree_instance_ids"`
	ActiveWorktreeInstanceID   *model.WorktreeID                   `json:"active_worktree_instance_id"`
	Status                     string                              `json:"status"`
	RootGoal                   string                              `json:"root_goal"`
	WorkstreamGoal             string                              `json:"workstream_goal"`
	TargetFamily               string                              `json:"target_family"`
	HypothesisOrFailureFamily  string                              `json:"hypothesis_or_failure_family"`
	AcceptanceBoundary         string                              `json:"acceptance_boundary"`
	PhaseContract              model.PhaseContract                 `json:"phase_contract"`
	SourceWatermark            uint64                              `json:"source_watermark"`
}

// JobTerminalAudit matches the structured terminal_json persisted on jobs rows
// and read by internal/llm/quota.go (`{"outcome":...,"reason":...,"result_ref":...}`).
type JobTerminalAudit struct {
	Outcome   string  `json:"outcome"`
	Reason    string  `json:"reason"`
	ResultRef *string `json:"result_ref,omitempty"`
}

// ExecuteOutcome reports the result of executing one segmentation job.
type ExecuteOutcome struct {
	Episodes              []model.WorkEpisode
	Job                   store.Job
	Usage                 llm.Usage
	UsedLLM               bool
	DeterministicFallback bool
	EmptySegments         bool
	TerminalReason        string
}

// DeterministicSessionTaskID computes the deterministic task:<uuidv7> container ID
// for sessionID under ETC1 tag "evertrace.session_container" v1, byte-compatible with Rust.
func DeterministicSessionTaskID(sessionID string) (model.TaskID, error) {
	if sessionID == "" {
		return "", ErrInvalidInput
	}
	u, err := sessionContainerUUIDv7("task", sessionID)
	if err != nil {
		return "", err
	}
	return model.TaskIDFromUUID(u)
}

// DeterministicSessionWorkstreamID computes the deterministic ws:<uuidv7> container ID
// for sessionID under ETC1 tag "evertrace.session_container" v1, byte-compatible with Rust.
func DeterministicSessionWorkstreamID(sessionID string) (model.WorkstreamID, error) {
	if sessionID == "" {
		return "", ErrInvalidInput
	}
	u, err := sessionContainerUUIDv7("workstream", sessionID)
	if err != nil {
		return "", err
	}
	return model.WorkstreamIDFromUUID(u)
}

// DeterministicSessionEpisodeID computes the deterministic ep:<uuidv7> container ID
// for (sessionID, firstObs, lastObs) under ETC1 tag "evertrace.session_container" v1,
// byte-compatible with Rust.
func DeterministicSessionEpisodeID(
	sessionID string,
	firstObs, lastObs model.SourceObservationID,
) (model.WorkEpisodeID, error) {
	if sessionID == "" || firstObs.Validate() != nil || lastObs.Validate() != nil {
		return "", ErrInvalidInput
	}
	u, err := sessionContainerUUIDv7("episode", sessionID, firstObs.String(), lastObs.String())
	if err != nil {
		return "", err
	}
	return model.WorkEpisodeIDFromUUID(u)
}

func sessionContainerUUIDv7(kind string, parts ...string) (uuid.UUID, error) {
	seq := make([]canonical.Value, 0, len(parts)+1)
	seq = append(seq, canonical.String(kind))
	for _, part := range parts {
		seq = append(seq, canonical.String(part))
	}
	digest, err := canonical.SHA256("evertrace.session_container", 1, canonical.Seq(seq...))
	if err != nil {
		return uuid.Nil, ErrInvalidInput
	}
	var u uuid.UUID
	copy(u[:], digest[:16])
	u[6] = (u[6] & 0x0f) | 0x70
	u[8] = (u[8] & 0x3f) | 0x80
	return u, nil
}
