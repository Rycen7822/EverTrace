// Package scheduler implements EverTrace Go v2's 5-lane background job
// scheduler, 4-concurrency dynamic LLM worker pool, IdleTracker, zero-snapshot
// EmbeddingBackfillCoordinator, MaintenanceBarrier, capture artifact recovery,
// and clean out-of-band shutdown.
package scheduler

import (
	"context"
	"errors"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/importer"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/procedure"
	"evertrace/internal/recall"
	"evertrace/internal/store"
)

// Active executable job kinds across the 5 scheduler lanes (retired
// phase_refinement_v1 and procedure_review_v1 are explicitly excluded).
const (
	// Lane 1: Critical
	JobKindSupportClosure        = "support_closure"
	JobKindCaptureReconciliation = "capture_reconciliation"
	JobKindCaptureArtifact       = "capture_artifact_reconciliation_v1"
	JobKindCoreAutomatic         = "core_automatic_v1"

	// Lane 2: Deterministic
	JobKindObjectsProjection      = "objects_projection"
	JobKindPhysicalNormalization  = "physical_normalization"
	JobKindProcedurePromotion     = "procedure_cohort_promotion_v1"
	JobKindProcedureUsage         = "procedure_usage_evaluation_v1"

	// Lane 3: Import
	JobKindSessionImport = importer.JobKindSessionImport // "session_import_v1"

	// Lane 4: Synthesis (LLM)
	JobKindSemanticSynthesis     = llm.JobKindSemanticSynthesis     // "semantic_synthesis_v1"
	JobKindDeepDream             = llm.JobKindDeepDream             // "deep_dream_v1"
	JobKindAssetExtraction       = llm.JobKindAssetExtraction       // "asset_extraction_v1"
	JobKindProcedureDistillation = llm.JobKindProcedureDistillation // "procedure_distillation_v1"
	JobKindSessionSegmentation   = llm.JobKindSessionSegmentation   // "session_episode_segmentation_v1"

	// Lane 5: Maintenance
	JobKindCapabilityInventory = importer.JobKindInventory // "capability_inventory_v1"
	JobKindQuiescedBackup      = "quiesced_backup_create_v1"
	JobKindQuiescedBackupVer   = "quiesced_backup_verify_v1"
	JobKindRepoScopePurge      = "repository_scope_purge_v1"

	// Pre-tick maintenance jobs (executed outside select_jobs, mirroring run_gc_round).
	JobKindCollectGarbage = "two_pass_gc_v1"
	JobKindStoreCompact   = "store_compact_v1"

	// Retired legacy job kinds — NEVER executable, always evicted as failed/unsupported.
	JobKindRetiredPhaseRefinement = "phase_refinement_v1"
	JobKindRetiredProcedureReview = "procedure_review_v1"

	BackupAlgorithmRevision = "quiesced_backup_v1"
)

// Scheduler limits, intervals, and retry caps aligned with maintenance.rs & spec §3.3.
const (
	TotalLimit                = 32
	PerLaneLimit              = 8
	CaptureProbeLimit         = TotalLimit + PerLaneLimit // 40
	CaptureUnadmittableBudget = 256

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

// Lane orders the 5 scheduler execution lanes by numeric priority (lower = higher).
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

// CaptureAdmissionState indicates spool/capture backpressure health.
type CaptureAdmissionState uint8

const (
	CaptureNormal CaptureAdmissionState = iota
	CaptureRecovering
	CaptureUnavailable
)

// CaptureAdmissionFunc probes spool/capture admission state and whether ordinary
// spool backlog is pending (both Normal && !ordinaryPending => optionalAllowed).
type CaptureAdmissionFunc func(ctx context.Context) (state CaptureAdmissionState, ordinaryPending bool)

// ScheduledJob pairs a deduplicated, prioritized queued job with its lane.
type ScheduledJob struct {
	Lane Lane
	Job  store.Job
}

// Progress summarizes work performed during one scheduler phase or tick.
type Progress struct {
	Completed int
	Retryable bool
}

// TickOutcome reports the work completed and recommended next wake timestamp of a tick.
type TickOutcome struct {
	Progress      Progress
	NextWakeAt    *time.Time
	SkippedPaused bool
	CooldownRem   time.Duration
}

// TerminalAudit mirrors the JSON stored in jobs.terminal_json across packages.
type TerminalAudit struct {
	Outcome   string  `json:"outcome"`
	Reason    string  `json:"reason"`
	ResultRef *string `json:"result_ref,omitempty"`
}

// JobExecutor is a pluggable handler for custom or daemon-supplied jobs (such
// as support_closure, capture_reconciliation, core_automatic_v1, objects_projection,
// physical_normalization, procedure_usage_evaluation_v1, capability_inventory_v1,
// repository_scope_purge_v1, or two_pass_gc_v1).
type JobExecutor func(ctx context.Context, job store.Job) (Progress, error)

// LLMJobHook allows optional custom execution or instrumentation of synthesis/LLM
// lane jobs (defaults to wiring segment, synthesis, extract, distill, dream directly).
type LLMJobHook func(ctx context.Context, job store.Job, cfg config.Config, cfgHash [32]byte, maxWall time.Duration, nowUS int64) (Progress, error)

// CaptureArtifactDescriptor describes one pending capture artifact ready for
// capture_artifact_reconciliation_v1 seeding and execution.
type CaptureArtifactDescriptor struct {
	Target          string
	TargetWatermark int64
	ManifestMissing bool
}

// CaptureArtifactHandler integrates spool/capture artifact discovery and
// reconciliation with capture_artifact_reconciliation_v1.
type CaptureArtifactHandler interface {
	ListPending(ctx context.Context, cursor uint64, limit int) ([]CaptureArtifactDescriptor, error)
	ReconcileOne(ctx context.Context, target string, watermark int64) (remaining bool, manifestMissing bool, retryReason string, err error)
}

// MaintenanceHooks coordinates daemon subsystems around MaintenanceBarrier
// quiesced backups and store compaction.
type MaintenanceHooks struct {
	// PauseRecall stops the background recall worker before quiescing SQLite.
	PauseRecall func(ctx context.Context) error
	// ResumeRecall restarts the background recall worker after reopening SQLite.
	ResumeRecall func(ctx context.Context) error
	// QuiesceRecovery drains in-flight pre-mutation recovery barrier captures.
	QuiesceRecovery func(ctx context.Context) error
	// ResumeRecovery resumes recovery barrier captures after maintenance finishes.
	ResumeRecovery func(ctx context.Context) error
	// SanitizeRuntimeSnapshot optionally scrubs transient recall cues in backed-up hook-runtime-v1.json.
	SanitizeRuntimeSnapshot func([]byte) ([]byte, error)
	// ValidateRuntimeSnapshot optionally validates staged runtime snapshot during backup verification.
	ValidateRuntimeSnapshot func([]byte) error
}

// Options configures a Scheduler instance.
type Options struct {
	Store         *store.Store
	Config        *config.EffectiveConfig
	ConfigManager *config.Manager
	Clock         llm.Clock

	// LLM / Vector / Quota / Resilience dependencies
	LLMClient       llm.SemanticClient
	EmbeddingClient llm.EmbeddingClient
	CircuitBreaker  *llm.CircuitBreaker
	Semaphore       *llm.DynamicSemaphore
	QuotaLedger     llm.QuotaLedger

	// Pipeline / Domain Services (all optional; missing services gracefully no-op their lane)
	Forgetting *forgetting.Engine
	Dream      *dream.Service
	Extract    *extract.Service
	Distill    *distill.Service
	Catalog    importer.CatalogSyncer
	Importer   importer.SessionImporter
	Inventory  importer.InventoryScanner
	Procedure  *procedure.Service
	Recall     *recall.Worker
	CAS        segment.CASReader

	// Access / Backpressure / Maintenance / Artifact hooks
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

	// Optional overrides for specific job kinds (e.g. daemon-wired capture/GC handlers or tests).
	CustomHandlers map[string]JobExecutor
	LLMJobOverride LLMJobHook

	// Paused starts the scheduler in browse-only paused mode.
	Paused bool
	// RecallNotify optionally receives non-blocking pings whenever store writes advance frontier.
	RecallNotify chan<- struct{}
}

// ResolveModelID extracts a non-empty model_id pointer or empty string.
func resolveModelID(p *string) string {
	if p == nil {
		return ""
	}
	return *p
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
	// Legacy source-level synthesis targets (`source:...` / `src:...`) are retired in Go v2.
	if job.Kind == JobKindSemanticSynthesis && job.TargetRevision != "" {
		if _, err := model.ParseRevisionID(job.TargetRevision); err != nil {
			return true
		}
	}
	return false
}
