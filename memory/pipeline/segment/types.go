package segment

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"evertrace/core/canonical"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/store"
)

const (
	JobKind           = llm.JobKindSessionSegmentation
	JobPriority int64 = 8

	MaxBoundaryMessageBytes    = 1024
	BoundaryMaxInputTokens     = uint64(32_768)
	BoundaryMaxOutputTokens    = uint64(2_048)
	BoundaryWindowMaxJSONBytes = 96 * 1024
	MaxEpisodeObservations     = 2048
	AdmissionChunkSize         = 64
	DeterministicWallTimeMs    = uint64(5_000)
	MaxBackoffUS               = int64(300_000_000)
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

type TriggerKind uint8

const (
	TriggerFinalFlush TriggerKind = iota + 1
	TriggerBatchThreshold
	TriggerQuietWindow
)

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

type SynthesisRole uint8

const (
	RoleUser SynthesisRole = iota + 1
	RoleAssistant
	RoleToolCall
	RoleToolResult
	RoleContext
)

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

func (r SynthesisRole) IsMessage() bool {
	return r == RoleUser || r == RoleAssistant
}

type BufferItemKind struct {
	IsMessage bool
	Role      string
	Text      string
}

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

type UncutBuffer struct {
	SessionID            string
	RepositoryID         model.RepositoryID
	WorktreeID           model.WorktreeID
	WorktreeIDs          []model.WorktreeID
	Items                []BufferItem
	BoundaryMessages     []llm.BoundaryMessageInput
	CanonicalMessageObs  []model.SourceObservationID
	MessagePositions     []int
	TotalUncutMessages   int
	WindowTruncatedByCap bool
	IsFinal              bool
	LatestRecordedAtUS   int64
	MaxSourceSequence    int64
}

func (b *UncutBuffer) MaxUpdatedSeq() int64 {
	var maxSeq int64
	for i := range b.Items {
		if b.Items[i].UpdatedSeq > maxSeq {
			maxSeq = b.Items[i].UpdatedSeq
		}
	}
	return maxSeq
}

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

type CASReader interface {
	ReadBounded(casRef string, maxBytes int) ([]byte, error)
}

type AccessChecker interface {
	RepositoryAllowed(ctx context.Context, repoID model.RepositoryID) (bool, error)
	ObservationsAllowed(ctx context.Context, obsIDs []model.SourceObservationID) (bool, error)
}

type TaskScopeMembership struct {
	RepositoryInstanceID *model.RepositoryID                 `json:"repository_instance_id"`
	WorktreeInstanceIDs  codec.NonNilSlice[model.WorktreeID] `json:"worktree_instance_ids"`
}

type TaskPayload struct {
	TaskID                model.TaskID                           `json:"task_id"`
	RevisionID            model.RevisionID                       `json:"revision_id"`
	PredecessorRevisionID *model.RevisionID                      `json:"predecessor_revision_id"`
	RequestRootRefs       codec.NonNilSlice[string]              `json:"request_root_refs"`
	CanonicalGoal         string                                 `json:"canonical_goal"`
	ScopeMemberships      codec.NonNilSlice[TaskScopeMembership] `json:"scope_memberships"`
	IdentityConfidence    string                                 `json:"identity_confidence"`
	Lifecycle             string                                 `json:"lifecycle"`
	CreatedAtUS           int64                                  `json:"created_at_us"`
	ClosedAtUS            *int64                                 `json:"closed_at_us"`
	SourceWatermark       uint64                                 `json:"source_watermark"`
}

type WorkstreamPayload struct {
	WorkstreamID              model.WorkstreamID                  `json:"workstream_id"`
	RevisionID                model.RevisionID                    `json:"revision_id"`
	PredecessorRevisionID     *model.RevisionID                   `json:"predecessor_revision_id"`
	TaskID                    model.TaskID                        `json:"task_id"`
	RepositoryInstanceID      *model.RepositoryID                 `json:"repository_instance_id"`
	WorktreeInstanceIDs       codec.NonNilSlice[model.WorktreeID] `json:"worktree_instance_ids"`
	ActiveWorktreeInstanceID  *model.WorktreeID                   `json:"active_worktree_instance_id"`
	Status                    string                              `json:"status"`
	RootGoal                  string                              `json:"root_goal"`
	WorkstreamGoal            string                              `json:"workstream_goal"`
	TargetFamily              string                              `json:"target_family"`
	HypothesisOrFailureFamily string                              `json:"hypothesis_or_failure_family"`
	AcceptanceBoundary        string                              `json:"acceptance_boundary"`
	PhaseContract             model.PhaseContract                 `json:"phase_contract"`
	SourceWatermark           uint64                              `json:"source_watermark"`
}

type ExecuteOutcome struct {
	Episodes              []model.WorkEpisode
	Job                   store.Job
	Usage                 llm.Usage
	UsedLLM               bool
	DeterministicFallback bool
	EmptySegments         bool
	TerminalReason        string
}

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
