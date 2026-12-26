package scheduler

import (
	"context"
	"errors"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/hosts/importer"
	"evertrace/memory/forgetting"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/distill"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/memory/procedure"
	"evertrace/storage/store"
)

const (
	JobKindSupportClosure        = "support_closure"
	JobKindCaptureReconciliation = "capture_reconciliation"
	JobKindCaptureArtifact       = "capture_artifact_reconciliation_v1"
	JobKindCoreAutomatic         = "core_automatic_v1"

	JobKindObjectsProjection     = "objects_projection"
	JobKindPhysicalNormalization = "physical_normalization"
	JobKindProcedurePromotion    = "procedure_cohort_promotion_v1"
	JobKindProcedureUsage        = "procedure_usage_evaluation_v1"

	JobKindSessionImport = importer.JobKindSessionImport

	JobKindSemanticSynthesis     = llm.JobKindSemanticSynthesis
	JobKindDeepDream             = llm.JobKindDeepDream
	JobKindAssetExtraction       = llm.JobKindAssetExtraction
	JobKindProcedureDistillation = llm.JobKindProcedureDistillation
	JobKindSessionSegmentation   = llm.JobKindSessionSegmentation

	JobKindCapabilityInventory = importer.JobKindInventory
	JobKindQuiescedBackup      = "quiesced_backup_create_v1"
	JobKindQuiescedBackupVer   = "quiesced_backup_verify_v1"
	JobKindRepoScopePurge      = "repository_scope_purge_v1"

	JobKindCollectGarbage = "two_pass_gc_v1"
	JobKindStoreCompact   = "store_compact_v1"

	JobKindRetiredPhaseRefinement = "phase_refinement_v1"
	JobKindRetiredProcedureReview = "procedure_review_v1"

	BackupAlgorithmRevision = "quiesced_backup_v1"
)

const (
	TotalLimit   = 32
	PerLaneLimit = 8

	RetryDelay                 = 5 * time.Second
	ObservationDebounceRecheck = 1 * time.Second
	ActiveSessionPollInterval  = 20 * time.Second
	ArtifactPollInterval       = 30 * time.Second

	MaxLLMAttempts   int64  = 6
	NonLLMMaxLeaseMs uint64 = 5_000
	ImportTickBudget        = 8 * time.Second
)

var (
	ErrStoreCorrupt    = errors.New("scheduler: store state is corrupt")
	ErrMaintenanceMode = errors.New("scheduler: daemon is in maintenance mode")
	ErrStopped         = errors.New("scheduler: scheduler stopped")
	ErrInvalidConfig   = errors.New("scheduler: invalid scheduler configuration")
)

type Lane uint8

const (
	LaneCritical Lane = iota
	LaneDeterministic
	LaneImport
	LaneSynthesis
	LaneMaintenance
)

func (l Lane) String() string {
	switch l {
	case LaneCritical:
		return "critical"
	case LaneDeterministic:
		return "deterministic"
	case LaneImport:
		return "import"
	case LaneSynthesis:
		return "synthesis"
	case LaneMaintenance:
		return "maintenance"
	default:
		return "unknown"
	}
}

type CaptureAdmissionState uint8

const (
	CaptureNormal CaptureAdmissionState = iota
	CaptureRecovering
	CaptureUnavailable
)

type CaptureAdmissionFunc func(ctx context.Context) (state CaptureAdmissionState, ordinaryPending bool)

type ScheduledJob struct {
	Lane Lane
	Job  store.Job
}

type Progress struct {
	Completed int
	Retryable bool
}

type TickOutcome struct {
	Progress      Progress
	NextWakeAt    *time.Time
	SkippedPaused bool
	CooldownRem   time.Duration
}

type TerminalAudit = store.JobTerminalAudit

type JobExecutor func(ctx context.Context, job store.Job) (Progress, error)

type LLMJobHook func(ctx context.Context, job store.Job, cfg config.Config, cfgHash [32]byte, maxWall time.Duration, nowUS int64) (Progress, error)

type CaptureArtifactDescriptor struct {
	Target          string
	TargetWatermark int64
	ManifestMissing bool
}

type CaptureArtifactHandler interface {
	ListPending(ctx context.Context, cursor uint64, limit int) ([]CaptureArtifactDescriptor, error)
	ReconcileOne(ctx context.Context, target string, watermark int64) (remaining bool, manifestMissing bool, retryReason string, err error)
}

type MaintenanceHooks struct {
	PauseRecall             func(ctx context.Context) error
	ResumeRecall            func(ctx context.Context) error
	QuiesceRecovery         func(ctx context.Context) error
	ResumeRecovery          func(ctx context.Context) error
	SanitizeRuntimeSnapshot func([]byte) ([]byte, error)
	ValidateRuntimeSnapshot func([]byte) error
}

type Options struct {
	Store         *store.Store
	Config        *config.EffectiveConfig
	ConfigManager *config.Manager
	Clock         llm.Clock

	LLMClient       llm.SemanticClient
	EmbeddingClient llm.EmbeddingClient
	CircuitBreaker  *llm.CircuitBreaker
	Semaphore       *llm.DynamicSemaphore
	QuotaLedger     llm.QuotaLedger

	Forgetting *forgetting.Engine
	Dream      *dream.Service
	Extract    *extract.Service
	Distill    *distill.Service
	Catalog    importer.CatalogSyncer
	Importer   importer.SessionImporter
	Inventory  importer.InventoryScanner
	Procedure  *procedure.Service
	CAS        segment.CASReader

	CaptureAdmission   CaptureAdmissionFunc
	AccessChecker      segment.AccessChecker
	SynthesisAdmission synthesis.AdmissionCheckFunc
	ExtractAdmission   extract.RefsAdmissionFunc
	BackfillAuthorizer BackfillAuthorizer
	BackfillReportTag  func() string
	CaptureArtifacts   CaptureArtifactHandler
	MaintenanceBarrier *MaintenanceBarrier
	MaintenanceHooks   MaintenanceHooks
	BackupOptions      func(job store.Job) store.BackupOptions

	CustomHandlers map[string]JobExecutor
	LLMJobOverride LLMJobHook

	Paused       bool
	RecallNotify chan<- struct{}
}

func resolveClock(c llm.Clock) llm.Clock {
	if c == nil {
		return llm.SystemClock{}
	}
	return c
}

func isRetiredOrLegacyTarget(job store.Job) bool {
	if IsRetiredJobKind(job.Kind) {
		return true
	}
	if job.Kind == JobKindSemanticSynthesis && job.TargetRevision != "" {
		if _, err := model.ParseRevisionID(job.TargetRevision); err != nil {
			return true
		}
	}
	return false
}
