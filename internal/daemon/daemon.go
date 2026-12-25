//go:build linux

package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/buildinfo"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	"evertrace/internal/importer"
	"evertrace/internal/ingest"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/procedure"
	"evertrace/internal/recall"
	"evertrace/internal/recovery"
	"evertrace/internal/repo"
	"evertrace/internal/scheduler"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/vector"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const (
	defaultRecoveryPreflightTimeoutMs uint32 = 15_000
	defaultSpoolHighWatermarkBytes    uint64 = 64 << 20
	defaultSpoolLowWatermarkBytes     uint64 = 48 << 20
	defaultSpoolMaxMainFiles          uint32 = 16_384
	defaultSpoolEmergencySlots        uint16 = 8
)

// Daemon owns the complete live evertraced runtime across all subsystems,
// background workers, UDS IPC listener, config hot-reloader, maintenance
// barrier, and on-demand WebLease controller.
type Daemon struct {
	opts               Options
	buildVersion       string
	configPath         string
	dataDir            string
	startupMaintenance bool
	browseOnly         bool
	clock              func() time.Time
	lookupEnv          func(string) (string, bool)
	logger             *slog.Logger
	logLevel           *slog.LevelVar
	pollInterval       time.Duration
	shutdownGrace      time.Duration

	// Storage, security, and live config.
	vecIdx    *vector.SQ8Index
	store     *store.Store
	deviceKey *security.DeviceKey
	cfgMgr    *config.Manager

	// Shared LLM / Embedding / Rerank control plane.
	circuit         *llm.CircuitBreaker
	sem             *llm.DynamicSemaphore
	quota           llm.QuotaLedger
	semanticClient  *dynamicSemanticClient
	embeddingClient *dynamicEmbeddingClient
	rerankClient    *dynamicRerankClient

	// Host adapters, trust authority, and session import.
	codexAdapter  *codex.Adapter
	piAdapter     *pi.Adapter
	agyAdapter    *agy.Adapter
	adapters      map[adapter.HostKind]adapter.HostAdapter
	bindings      *mcpsvc.McpBindingAuthority
	hostCanary    *HostCanaryService
	readAuthority *repo.ReadAuthority
	ingestSvc     *ingest.Service
	importerDeps  *importer.Dependencies
	catalogSvc    *importer.CatalogService
	importWorker  *importer.ImportWorker
	importAdmin   *importer.Admin
	inventorySvc  *importer.InventoryService

	// Memory, governance, recovery, recall, MCP, and scheduling.
	forgetting   *forgetting.Engine
	procedureSvc *procedure.Service
	extractSvc   *extract.Service
	distillSvc   *distill.Service
	dreamSvc     *dream.Service
	reviewSvc    *governance.ReviewService
	opsSvc       *governance.OpsService
	bundleStore  *sqliteBundleStore
	recoverySvc  *recovery.RecoveryBarrierService
	cueSvc       *recall.Service
	recallWorker *recall.Worker
	mcpSvc       *mcpsvc.McpActionService
	barrier      *scheduler.MaintenanceBarrier
	scheduler    *scheduler.Scheduler

	// IPC transport and on-demand WebLease seam.
	ipcServer *ipc.LocalServer
	webLeases *WebLeaseController

	// ETRUN001 v4 runtime snapshot state.
	snapMu             sync.Mutex
	snapGeneration     uint64
	snapLimits         hostwire.SpoolLimits
	recoveryGate       hostwire.RecoveryGateMode
	recoveryManifestID string
	recallCueGate      hostwire.RecallCueGateMode
	recallManifestID   string
	currentSnap        *hostwire.RuntimeSnapshot

	// Recall worker lifecycle & maintenance pause/resume coordination.
	recallNotify    chan struct{}
	recallMu        sync.Mutex
	recallParentCtx context.Context
	recallCancel    context.CancelFunc
	recallDone      <-chan struct{}
	recallStopped   bool

	// Pre-mutation recovery maintenance quiesce gate.
	recoveryGateMu sync.RWMutex
	recoveryPaused atomic.Bool

	// Config watch rejection deduplication state (cleared on config recovery).
	watchRejectMu      sync.Mutex
	lastWatchRejectKey string

	// Optional test hook invoked in commitConfigAudit before persisting to SQLite.
	commitConfigAuditHook func(config.ReloadAudit) error

	// Pre-registered OS signal channel.
	sigCh      <-chan os.Signal
	ownedSigCh chan os.Signal

	closeOnce sync.Once
}

// Run opens a Daemon, serves UDS IPC + background workers until SIGTERM/SIGINT
// or ctx cancellation, and executes the bounded 2-second graceful teardown.
func Run(ctx context.Context, opts Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	d, err := Open(ctx, opts)
	if err != nil {
		return err
	}
	return d.Serve(ctx)
}

// Open executes the 16-step evertraced boot sequence and returns a ready Daemon
// with evertraced-v1.sock bound and listening. On any error, all partially
// initialized resources, locks, and sockets are cleanly closed.
func Open(ctx context.Context, opts Options) (_ *Daemon, retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	clkFn := opts.Clock
	if clkFn == nil {
		clkFn = time.Now
	}
	clk := funcClock{fn: clkFn}
	buildVer := opts.BuildVersion
	if buildVer == "" {
		buildVer = buildinfo.Version
	}
	pollInterval := opts.ConfigPollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultConfigPollInterval
	}
	shutdownGrace := opts.ShutdownGrace
	if shutdownGrace <= 0 {
		shutdownGrace = DefaultShutdownGrace
	}

	// Step 1-2: Resolve config path and parse initial config.toml.
	cfgPath, err := ResolveConfigPath(opts.ConfigPath, lookupEnv)
	if err != nil {
		return nil, formatStartupErr("resolve config path", err)
	}
	initialCfg, err := readAndParseInitialConfig(cfgPath)
	if err != nil {
		return nil, formatStartupErr("load config", err)
	}

	// Step 3: Initialize stderr-only dynamic-level logger.
	logLevel := new(slog.LevelVar)
	logLevel.Set(mapConfigLogLevel(initialCfg.Config().Runtime.LogLevel))
	logger := opts.Logger
	if logger == nil {
		logWriter := opts.LogWriter
		if logWriter == nil {
			logWriter = os.Stderr
		}
		logger = slog.New(slog.NewTextHandler(logWriter, &slog.HandlerOptions{Level: logLevel}))
	}

	// Step 4: Enforce strict 0077 umask and resolve canonical data_dir.
	syscall.Umask(0o077)
	homeVal, _ := lookupEnv("HOME")
	rawDataDir, err := ipc.ResolveDataDir(initialCfg.Config().Runtime.DataDir, homeVal, lookupEnv)
	if err != nil {
		return nil, formatStartupErr("resolve data_dir", err)
	}
	if err := ensurePrivateDataDirs(rawDataDir); err != nil {
		return nil, formatStartupErr("prepare private data_dir", err)
	}
	dataDir, err := filepath.EvalSymlinks(rawDataDir)
	if err != nil {
		return nil, formatStartupErr("canonicalize data_dir", err)
	}

	// Step 5: Pre-register SIGTERM/SIGINT BEFORE opening store / recovery so
	// signals arriving during startup are buffered and never dropped.
	sigCh := opts.SignalCh
	var ownedSigCh chan os.Signal
	if sigCh == nil {
		ownedSigCh = make(chan os.Signal, 4)
		signal.Notify(ownedSigCh, syscall.SIGTERM, syscall.SIGINT)
		sigCh = ownedSigCh
	}

	d := &Daemon{
		opts:               opts,
		buildVersion:       buildVer,
		configPath:         cfgPath,
		dataDir:            dataDir,
		startupMaintenance: opts.Maintenance,
		browseOnly:         opts.BrowseOnly,
		clock:              clkFn,
		lookupEnv:          lookupEnv,
		logger:             logger,
		logLevel:           logLevel,
		pollInterval:       pollInterval,
		shutdownGrace:      shutdownGrace,
		recallNotify:       make(chan struct{}, 1),
		sigCh:              sigCh,
		ownedSigCh:         ownedSigCh,
	}
	defer func() {
		if retErr != nil {
			d.cleanupResources()
		}
	}()

	// Step 6: Open unified single-writer SQLite store (acquires sibling writer lock)
	// with attached lazy SQ8 vector index.
	d.vecIdx = vector.NewIndex()
	st, err := store.OpenWriter(dataDir, store.WithVectorIndex(d.vecIdx), store.WithClock(clkFn))
	if err != nil {
		return nil, formatStartupErr("open store", err)
	}
	d.store = st

	// Step 7: Optional `--verify-journal` full integrity, FK, and FTS5 parity verification.
	if opts.VerifyJournal {
		if err := verifyStoreIntegrity(ctx, d.store); err != nil {
			return nil, formatStartupErr("verify journal", err)
		}
	}

	// Step 8: Load or create persistent device key (0600 inside 0700 keys/).
	devKey, err := security.NewDeviceKeyStore(filepath.Join(dataDir, "keys")).LoadOrCreate()
	if err != nil {
		return nil, formatStartupErr("load device key", err)
	}
	d.deviceKey = devKey

	// Inspect prior store_meta config hash and prior runtime snapshot generation.
	prevHash, err := loadPreviousConfigHash(ctx, d.store)
	if err != nil {
		return nil, formatStartupErr("read store metadata", err)
	}
	d.initRuntimeSnapshotDefaults(opts)

	// Step 9: Shared LLM circuit breaker, dynamic concurrency semaphore, quota ledger,
	// and hot-swappable semantic / embedding / rerank clients.
	cfg := initialCfg.Config()
	d.circuit = llm.NewCircuitBreaker(clk)
	d.sem = llm.NewDynamicSemaphore(cfg.Llm.MaxConcurrency)
	quotaLedger, err := llm.NewQuotaLedger(dataDir)
	if err != nil {
		return nil, formatStartupErr("open llm quota ledger", err)
	}
	d.quota = quotaLedger
	d.semanticClient = newDynamicSemanticClient(cfg.Llm, d.circuit, d.sem, clk, lookupEnv)
	d.embeddingClient = newDynamicEmbeddingClient(cfg.Embedding, lookupEnv)
	d.rerankClient = newDynamicRerankClient(cfg.Rerank, lookupEnv)

	// Step 10: Construct all 3 host adapters (codex, pi, agy), MCP binding authority,
	// host canary / root registry, read authority, ingest, and session importer.
	d.codexAdapter = codex.New()
	d.piAdapter = pi.New()
	d.agyAdapter = agy.New()
	d.adapters = map[adapter.HostKind]adapter.HostAdapter{
		adapter.HostCodex: d.codexAdapter,
		adapter.HostPi:    d.piAdapter,
		adapter.HostAgy:   d.agyAdapter,
	}
	bindings, err := mcpsvc.NewBindingAuthority(d.deviceKey, mcpsvc.WithBindingClock(clkFn))
	if err != nil {
		return nil, formatStartupErr("init mcp binding authority", err)
	}
	d.bindings = bindings
	d.hostCanary = newHostCanaryService(dataDir, cfgPath, lookupEnv, d.adapters, d.bindings)
	d.readAuthority = d.hostCanary.BuildReadAuthority()
	d.ingestSvc = ingest.NewService(d.store, d.deviceKey, ingest.WithClock(clkFn))

	homeDir, _ := lookupEnv("HOME")
	d.importerDeps = &importer.Dependencies{
		Store:         d.store,
		DeviceKey:     d.deviceKey,
		Ingest:        d.ingestSvc,
		Authority:     d.readAuthority,
		Policy:        cfg.SessionImport,
		ConfigHash:    initialCfg.Hash(),
		Adapters:      d.adapters,
		RootsProvider: d.hostCanary.CatalogRoots,
		Clock:         clkFn,
		HomeDir:       homeDir,
	}
	d.importerDeps.UpdateLiveConfig(cfg.SessionImport, initialCfg.Hash())
	d.catalogSvc = importer.NewCatalogService(d.importerDeps)
	d.importWorker = importer.NewImportWorker(d.importerDeps)
	d.importAdmin = importer.NewAdmin(d.importerDeps)
	d.inventorySvc = importer.NewInventoryService(d.importerDeps)

	// Step 11: Construct forgetting, procedure, extract, distill, dream, governance, recovery.
	forg, err := forgetting.New(d.store, forgetting.WithClock(clkFn))
	if err != nil {
		return nil, formatStartupErr("init forgetting engine", err)
	}
	d.forgetting = forg

	d.procedureSvc = procedure.NewService(
		d.store,
		procedure.WithClock(func() int64 { return clkFn().UnixMicro() }),
		procedure.WithIncludeProbationary(cfg.Procedure.IncludeProbationary),
		procedure.WithStableMinOutcomeSupported(cfg.Procedure.StableMinOutcomeSupported),
	)
	d.extractSvc = extract.NewService(d.store, d.semanticClient, d.embeddingClient, d.vecIdx, clk)
	d.distillSvc = distill.NewService(d.store, d.semanticClient, d.embeddingClient, clk)
	d.dreamSvc = dream.NewService(d.store, d.semanticClient, dream.Options{
		Clock:      clk,
		Quota:      d.quota,
		Forgetting: &dreamForgettingBridge{engine: d.forgetting},
	})

	d.reviewSvc = governance.NewReviewService(
		d.store,
		governance.WithReviewClock(clkFn),
		governance.WithReviewDeviceKey(d.deviceKey),
		governance.WithReviewConfigHash(initialCfg.Hash()),
		governance.WithReviewGlobalPromotion(cfg.GlobalPromotion),
	)

	d.bundleStore = &sqliteBundleStore{store: d.store}
	recSvc, err := recovery.NewRecoveryBarrierService(d.bundleStore, d.deviceKey, captureBudgetFromConfig(cfg.Recovery))
	if err != nil {
		return nil, formatStartupErr("init recovery barrier service", err)
	}
	d.recoverySvc = recSvc

	// Step 12: Initialize config.Manager (publishes initial ETRUN001 v4 snapshot
	// and commits Startup Applied config audit to SQLite).
	opsSvc, err := governance.NewOpsService(d.store, governance.OpsServiceOptions{
		Config:          initialCfg,
		ReadAuthority:   d.readAuthority,
		SchedulerPaused: opts.BrowseOnly || opts.Maintenance,
		RegisteredHosts: d.hostCanary.RegisteredHosts(),
		RerankFunc:      governanceRerankFunc(d.rerankClient),
		Clock:           clkFn,
	})
	if err != nil {
		return nil, formatStartupErr("init governance ops service", err)
	}
	d.opsSvc = opsSvc

	cfgMgr, err := config.NewManager(cfgPath, initialCfg, config.ManagerHooks{
		ReplayAudit:     d.replayConfigAudit,
		Prepare:         d.prepareConfigReload,
		PublishRuntime:  d.publishRuntimeSnapshotForConfig,
		RollbackRuntime: d.publishRuntimeSnapshotForConfig,
		ApplyConfig:     d.applyLiveConfig,
		CommitAudit:     d.commitConfigAudit,
	})
	if err != nil {
		return nil, formatStartupErr("init config manager", err)
	}
	d.cfgMgr = cfgMgr

	// Re-bind OpsService with live ConfigManager so ConfigStatus() reflects pending restarts.
	opsSvc, err = governance.NewOpsService(d.store, governance.OpsServiceOptions{
		Config:          initialCfg,
		ConfigManager:   d.cfgMgr,
		ReadAuthority:   d.readAuthority,
		SchedulerPaused: opts.BrowseOnly || opts.Maintenance,
		RegisteredHosts: d.hostCanary.RegisteredHosts(),
		RerankFunc:      governanceRerankFunc(d.rerankClient),
		Clock:           clkFn,
	})
	if err != nil {
		return nil, formatStartupErr("bind governance ops service", err)
	}
	d.opsSvc = opsSvc

	if err := d.cfgMgr.Initialize(ctx, prevHash); err != nil {
		return nil, formatStartupErr("initialize config manager", err)
	}

	// Step 13: Wire Recall CueService + Worker, MCP ActionService, MaintenanceBarrier, and Scheduler.
	pubSnap := d.RuntimeSnapshot()
	d.cueSvc = recall.NewCueService(recall.CueServiceConfig{
		Store:             d.store,
		Gate:              pubSnap.RecallCueGate,
		AdapterManifestID: pubSnap.RecallCueAdapterManifestID,
		RuntimeGeneration: pubSnap.Generation,
		DataDir:           dataDir,
		Clock:             func() int64 { return clkFn().UnixMicro() },
	})
	recWorker, err := recall.NewWorker(recall.WorkerConfig{
		Store:       d.store,
		DataDir:     dataDir,
		Runtime:     pubSnap,
		Clock:       func() int64 { return clkFn().UnixMicro() },
		PublishHook: d.publishRuntimeSnapshotFromRecall,
	})
	if err != nil {
		return nil, formatStartupErr("init recall worker", err)
	}
	d.recallWorker = recWorker

	mcpSvc, err := mcpsvc.NewActionService(mcpsvc.ServiceConfig{
		Store:           d.store,
		Bindings:        d.bindings,
		Config:          &cfg,
		ConfigHash:      initialCfg.Hash(),
		DeviceKey:       d.deviceKey,
		ReadAuthority:   d.readAuthority,
		Procedure:       d.procedureSvc,
		CueService:      d.cueSvc,
		Vitality:        d.forgetting,
		SemanticClient:  d.semanticClient,
		EmbeddingClient: d.embeddingClient,
		RerankClient:    d.rerankClient,
		QuotaLedger:     d.quota,
		Clock:           clkFn,
	})
	if err != nil {
		return nil, formatStartupErr("init mcp action service", err)
	}
	d.mcpSvc = mcpSvc

	d.barrier = scheduler.NewMaintenanceBarrier()
	sched, err := scheduler.New(scheduler.Options{
		Store:              d.store,
		Config:             initialCfg,
		ConfigManager:      d.cfgMgr,
		Clock:              clk,
		LLMClient:          d.semanticClient,
		EmbeddingClient:    d.embeddingClient,
		CircuitBreaker:     d.circuit,
		Semaphore:          d.sem,
		QuotaLedger:        d.quota,
		Forgetting:         d.forgetting,
		Dream:              d.dreamSvc,
		Extract:            d.extractSvc,
		Distill:            d.distillSvc,
		Catalog:            d.catalogSvc,
		Importer:           d.importWorker,
		Inventory:          d.inventorySvc,
		Procedure:          d.procedureSvc,
		Recall:             d.recallWorker,
		MaintenanceBarrier: d.barrier,
		MaintenanceHooks: scheduler.MaintenanceHooks{
			PauseRecall:             d.pauseRecallForMaintenance,
			ResumeRecall:            d.resumeRecallAfterMaintenance,
			QuiesceRecovery:         d.quiesceRecoveryForMaintenance,
			ResumeRecovery:          d.resumeRecoveryAfterMaintenance,
			SanitizeRuntimeSnapshot: SanitizeRuntimeSnapshotForBackup,
			ValidateRuntimeSnapshot: ValidateRuntimeSnapshotForBackup,
		},
		BackupOptions: func(job store.Job) store.BackupOptions {
			return store.BackupOptions{
				JobID:                   job.JobID,
				SanitizeRuntimeSnapshot: SanitizeRuntimeSnapshotForBackup,
				ValidateRuntimeSnapshot: ValidateRuntimeSnapshotForBackup,
				NowUS:                   d.nowUS(),
			}
		},
		Paused:       opts.BrowseOnly || opts.Maintenance,
		RecallNotify: d.recallNotify,
	})
	if err != nil {
		return nil, formatStartupErr("init scheduler", err)
	}
	d.scheduler = sched

	// Step 14: Startup reconciliations (pending recovery bundles, support contracts, interrupted recall retrievals).
	if _, err := d.recoverySvc.ReconcilePendingOnStartup(ctx); err != nil {
		return nil, formatStartupErr("reconcile pending recovery bundles", err)
	}
	if !opts.Maintenance {
		if err := d.reconcilePendingSupportContracts(ctx); err != nil {
			d.logger.Warn("startup support contract reconciliation warning", "err", err)
		}
		if err := d.reconcileInterruptedRecallRetrievals(ctx); err != nil {
			d.logger.Warn("startup recall retrieval reconciliation warning", "err", err)
		}
	}

	// Step 15: Bind UDS IPC server (live-daemon probe + stale socket cleanup + 0600 bind).
	srvOpts := ipc.DefaultServerOptions(buildVer)
	srvOpts.ShutdownGrace = shutdownGrace
	ipcSrv, err := ipc.BindServer(dataDir, srvOpts)
	if err != nil {
		return nil, formatStartupErr("bind ipc server", err)
	}
	d.ipcServer = ipcSrv

	// Step 16: Wire on-demand WebLease controller (WebLeaseFactory takes precedence).
	starter := opts.WebLeaseStarter
	if opts.WebLeaseFactory != nil {
		starter = opts.WebLeaseFactory(d)
	}
	d.webLeases = NewWebLeaseController(starter)

	return d, nil
}

// Serve runs the IPC server, background workers, and 1s config poll loop until
// ctx cancellation or SIGTERM/SIGINT, then executes the 2-second graceful teardown.
func (d *Daemon) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Start background Recall worker and 5-lane Scheduler unless browse-only or maintenance.
	if !d.browseOnly && !d.startupMaintenance {
		d.startRecallWorker(runCtx)
		d.scheduler.Start(runCtx)
	}

	serverCtx, cancelServer := context.WithCancel(context.Background())
	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- d.ipcServer.Serve(serverCtx, d)
	}()

	var watchDone chan struct{}
	if !d.startupMaintenance {
		watchDone = make(chan struct{})
		go func() {
			defer close(watchDone)
			d.runConfigWatcher(runCtx)
		}()
	}

	var (
		serveErr     error
		serverExited bool
	)

	select {
	case sig := <-d.sigCh:
		d.logger.Info("received shutdown signal", "signal", sig.String())
	case <-ctx.Done():
	case err := <-serverErrCh:
		serverExited = true
		serveErr = err
	}

	// Graceful 2s teardown in exact Plan 04 §5 order:
	// 1. Cancel serverCtx (broadcasts ServerStopping & drains active calls up to 2s)
	// 2. Stop scheduler
	// 3. Stop recall worker & config watcher
	// 4. Close any active WebLease
	// 5. Wait for UDS server exit & close socket
	// 6. Drain in-flight recovery barriers
	// 7. Close adapters, vector index, SQLite store, and signal subscription
	cancelRun()
	cancelServer()

	stopCtx, cancelStop := context.WithTimeout(context.Background(), d.shutdownGrace)
	defer cancelStop()

	if d.scheduler != nil {
		_ = d.scheduler.Stop(stopCtx)
	}
	d.stopRecallWorkerPermanently(stopCtx)
	if watchDone != nil {
		select {
		case <-watchDone:
		case <-stopCtx.Done():
		}
	}
	if d.webLeases != nil {
		_ = d.webLeases.Close(d.shutdownGrace)
	}
	if !serverExited {
		select {
		case err := <-serverErrCh:
			if serveErr == nil {
				serveErr = err
			}
		case <-stopCtx.Done():
			_ = d.ipcServer.Close()
			<-serverErrCh
		}
	}
	d.drainRecoveryBarriers()
	d.cleanupResources()

	if errors.Is(serveErr, context.Canceled) {
		return nil
	}
	return serveErr
}

// runConfigWatcher polls config.toml on d.pollInterval when not in startup
// maintenance mode, coordinating each poll with MaintenanceBarrier.EnterDispatch
// so hot reloads never race with quiesced backups or store compaction.
func (d *Daemon) runConfigWatcher(ctx context.Context) {
	if d.startupMaintenance {
		return
	}
	ticker := time.NewTicker(d.pollInterval)
	defer ticker.Stop()

	var lastWatchErr string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			res, skipped, err := d.watchConfigOnce(ctx)
			if skipped {
				continue
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				msg := err.Error()
				if msg != lastWatchErr {
					d.logger.Warn("configuration watch failed", "err", err)
					lastWatchErr = msg
				}
				continue
			}
			lastWatchErr = ""
			if res == nil {
				continue
			}
			switch res.Outcome {
			case config.ReloadOutcomeApplied:
				d.clearWatchRejection()
				d.syncLogLevel()
				d.logger.Info("configuration watch applied")
				if d.scheduler != nil {
					d.scheduler.WakeNow()
				}
			case config.ReloadOutcomeRestartRequired:
				d.clearWatchRejection()
				d.logger.Info("configuration watch restart required")
			case config.ReloadOutcomeRejected:
				if d.logger.Enabled(ctx, slog.LevelWarn) && d.shouldLogWatchRejection(configWatchRejectedKey(d.configPath)) {
					d.logger.Warn("configuration watch rejected", "active_hash", hex.EncodeToString(res.ActiveHash[:]))
				}
			}
		}
	}
}

// watchConfigOnce executes a single guarded config poll while holding
// MaintenanceBarrier.EnterDispatch (preserving strict lock order:
// barrier -> cfgMgr.serial -> cfgMgr.admission -> store.writerMu).
func (d *Daemon) watchConfigOnce(ctx context.Context) (*config.ReloadResult, bool, error) {
	if d.startupMaintenance {
		return nil, true, nil
	}
	release, err := d.barrier.EnterDispatch()
	if err != nil {
		return nil, true, nil
	}
	defer release()
	if ctx.Err() != nil {
		return nil, true, nil
	}
	res, err := d.cfgMgr.WatchOnce(ctx)
	return res, false, err
}

// Close releases resources when a Daemon was opened via Open() without calling Serve().
func (d *Daemon) Close() {
	if d == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), d.shutdownGrace)
	defer cancel()
	if d.scheduler != nil {
		_ = d.scheduler.Stop(ctx)
	}
	d.stopRecallWorkerPermanently(ctx)
	if d.webLeases != nil {
		_ = d.webLeases.Close(d.shutdownGrace)
	}
	d.drainRecoveryBarriers()
	d.cleanupResources()
}

func (d *Daemon) cleanupResources() {
	d.closeOnce.Do(func() {
		if d.ownedSigCh != nil {
			signal.Stop(d.ownedSigCh)
		}
		if d.ipcServer != nil {
			_ = d.ipcServer.Close()
		}
		if d.catalogSvc != nil {
			_ = d.catalogSvc.Close()
		}
		if d.codexAdapter != nil {
			_ = d.codexAdapter.Close()
		}
		if d.agyAdapter != nil {
			_ = d.agyAdapter.Close()
		}
		if d.vecIdx != nil {
			_ = d.vecIdx.Close()
		}
		if d.store != nil {
			_ = d.store.Close()
		}
	})
}

// --- Runtime Snapshot & Config Manager Hooks ---

func (d *Daemon) initRuntimeSnapshotDefaults(opts Options) {
	limits := hostwire.SpoolLimits{
		HighWatermarkBytes: defaultSpoolHighWatermarkBytes,
		LowWatermarkBytes:  defaultSpoolLowWatermarkBytes,
		MaxMainFiles:       defaultSpoolMaxMainFiles,
		EmergencySlots:     defaultSpoolEmergencySlots,
	}
	var (
		gen          uint64 = 1
		recGate             = hostwire.RecoveryGateDisabled
		recManifest         = ""
		cueGate             = hostwire.RecallCueGateDisabled
		cueManifest         = ""
	)

	if prev, err := hostwire.LoadRuntimeSnapshot(hostwire.SnapshotPath(d.dataDir)); err == nil && prev != nil {
		gen = prev.Generation + 1
		if prevLimits, lErr := prev.SpoolLimits(); lErr == nil {
			limits = prevLimits
		}
		if prev.RecoveryGate == hostwire.RecoveryGateActive && prev.RecoveryAdapterManifestID != "" {
			recGate = hostwire.RecoveryGateActive
			recManifest = prev.RecoveryAdapterManifestID
		}
		if prev.RecallCueGate == hostwire.RecallCueGateActive && prev.RecallCueAdapterManifestID != "" {
			cueGate = hostwire.RecallCueGateActive
			cueManifest = prev.RecallCueAdapterManifestID
		}
	}
	if opts.RecoveryAdapterManifestID != "" {
		recGate = hostwire.RecoveryGateActive
		recManifest = opts.RecoveryAdapterManifestID
	}
	if opts.RecallCueAdapterManifestID != "" {
		cueGate = hostwire.RecallCueGateActive
		cueManifest = opts.RecallCueAdapterManifestID
	}

	d.snapMu.Lock()
	d.snapGeneration = gen
	d.snapLimits = limits
	d.recoveryGate = recGate
	d.recoveryManifestID = recManifest
	d.recallCueGate = cueGate
	d.recallManifestID = cueManifest
	d.snapMu.Unlock()
}

func (d *Daemon) publishRuntimeSnapshotForConfig(_ context.Context, cfg *config.EffectiveConfig) error {
	if cfg == nil {
		return errors.New("nil effective config")
	}
	d.snapMu.Lock()
	defer d.snapMu.Unlock()

	budget := captureBudgetFromConfig(cfg.Config().Recovery)
	timeoutMs := uint32(budget.Timeout.Milliseconds())
	if timeoutMs == 0 || timeoutMs > 120_000 {
		timeoutMs = defaultRecoveryPreflightTimeoutMs
	}
	snap, err := hostwire.ForDataDir(
		d.dataDir,
		d.snapGeneration,
		d.snapLimits,
		hostwire.RecoverySnapshotSettings{
			Gate:                       d.recoveryGate,
			PreflightTimeoutMs:         timeoutMs,
			EffectiveConfigHash:        cfg.Hash(),
			AdapterManifestID:          d.recoveryManifestID,
			ClassifierRevision:         recovery.RecoveryClassifierRevision,
			MaxBundleBytes:             uint64(budget.MaxBundleBytes),
			MaxUntrackedFileBytes:      uint64(budget.MaxUntrackedFileBytes),
			MaxUntrackedTotalBytes:     uint64(budget.MaxUntrackedTotalBytes),
			RecallCueGate:              d.recallCueGate,
			RecallCueAdapterManifestID: d.recallManifestID,
		},
	)
	if err != nil {
		return err
	}
	if d.currentSnap != nil && len(d.currentSnap.RecallCues) > 0 && d.recallCueGate == hostwire.RecallCueGateActive {
		snap.RecallCues = append([]hostwire.RecallCueSnapshot(nil), d.currentSnap.RecallCues...)
	}
	if err := snap.Publish(hostwire.SnapshotPath(d.dataDir)); err != nil {
		return err
	}
	d.currentSnap = snap
	if d.opsSvc != nil {
		d.opsSvc.SetRuntimeSnapshot(snap)
	}
	return nil
}

func (d *Daemon) publishRuntimeSnapshotFromRecall(next *hostwire.RuntimeSnapshot) error {
	if next == nil {
		return errors.New("nil recall runtime snapshot")
	}
	return d.cfgMgr.RunSerialized(func() error {
		// Capture admitted config hash BEFORE acquiring d.snapMu to preserve strict
		// lock order: cfgMgr.serial -> cfgMgr.admission -> d.snapMu -> opsSvc.mu.
		var (
			effHash    [32]byte
			hasEffHash bool
		)
		if d.cfgMgr != nil {
			if eff := d.cfgMgr.Admit(); eff != nil {
				effHash = eff.Hash()
				hasEffHash = true
			}
		}

		d.snapMu.Lock()
		defer d.snapMu.Unlock()

		var cp hostwire.RuntimeSnapshot
		if d.currentSnap != nil {
			// Preserve live hot-reloaded recovery limits, gates, and metadata from
			// d.currentSnap; recallWorker only owns RecallCues updates.
			cp = *d.currentSnap
		} else {
			cp = *next
		}
		if len(next.RecallCues) > 0 {
			cp.RecallCues = append([]hostwire.RecallCueSnapshot(nil), next.RecallCues...)
		} else {
			cp.RecallCues = nil
		}
		if hasEffHash {
			cp.EffectiveConfigHash = effHash
		}
		if err := cp.Publish(hostwire.SnapshotPath(d.dataDir)); err != nil {
			return err
		}
		d.currentSnap = &cp
		if d.opsSvc != nil {
			d.opsSvc.SetRuntimeSnapshot(&cp)
		}
		return nil
	})
}

func (d *Daemon) prepareConfigReload(_ context.Context, _, next *config.EffectiveConfig) error {
	if next == nil {
		return config.ErrReloadInvalid
	}
	return nil
}

func (d *Daemon) applyLiveConfig(eff *config.EffectiveConfig) {
	if eff == nil {
		return
	}
	cfg := eff.Config()
	hash := eff.Hash()
	if d.logLevel != nil {
		d.logLevel.Set(mapConfigLogLevel(cfg.Runtime.LogLevel))
	}
	clk := funcClock{fn: d.clock}
	if d.sem != nil && cfg.Llm.MaxConcurrency > 0 {
		d.sem.SetLimit(cfg.Llm.MaxConcurrency)
	}
	if d.circuit != nil {
		d.circuit.Reset()
	}
	if d.semanticClient != nil {
		d.semanticClient.Reconfigure(cfg.Llm, clk, d.lookupEnv)
		d.semanticClient.ResetCircuitForReload()
	}
	if d.embeddingClient != nil {
		d.embeddingClient.Reconfigure(cfg.Embedding, d.lookupEnv)
	}
	if d.rerankClient != nil {
		d.rerankClient.Reconfigure(cfg.Rerank, d.lookupEnv)
	}
	if d.importerDeps != nil {
		d.importerDeps.UpdateLiveConfig(cfg.SessionImport, hash)
	}
	if d.procedureSvc != nil {
		d.procedureSvc.UpdateLiveConfig(
			cfg.Procedure.IncludeProbationary,
			cfg.Procedure.StableMinOutcomeSupported,
		)
	}
	if d.reviewSvc != nil {
		d.reviewSvc.UpdateLiveConfig(hash, cfg.GlobalPromotion)
	}
	if d.recoverySvc != nil {
		_ = d.recoverySvc.SetBudget(captureBudgetFromConfig(cfg.Recovery))
	}
	if d.opsSvc != nil {
		d.opsSvc.SetConfig(eff)
	}
	if d.mcpSvc != nil {
		d.mcpSvc.UpdateConfig(cfg, hash)
	}
}

func (d *Daemon) syncLogLevel() {
	if d.logLevel == nil || d.cfgMgr == nil {
		return
	}
	if eff := d.cfgMgr.Admit(); eff != nil {
		d.logLevel.Set(mapConfigLogLevel(eff.Config().Runtime.LogLevel))
	}
}

func (d *Daemon) shouldLogWatchRejection(key string) bool {
	d.watchRejectMu.Lock()
	defer d.watchRejectMu.Unlock()
	if key == "" {
		key = "rejected"
	}
	if d.lastWatchRejectKey == key {
		return false
	}
	d.lastWatchRejectKey = key
	return true
}

func (d *Daemon) clearWatchRejection() {
	d.watchRejectMu.Lock()
	d.lastWatchRejectKey = ""
	d.watchRejectMu.Unlock()
}

func configWatchRejectedKey(cfgPath string) string {
	f, err := os.OpenFile(cfgPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "rejected:unreadable"
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > config.MaxConfinedConfigBytes {
		return "rejected:invalid_file"
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, config.MaxConfinedConfigBytes+1))
	if err != nil || n > config.MaxConfinedConfigBytes {
		return "rejected:unreadable"
	}
	return "rejected:" + hex.EncodeToString(h.Sum(nil))
}

type persistedConfigReloadPayload struct {
	ActiveHash         [32]byte               `json:"active_hash"`
	PendingHash        *[32]byte              `json:"pending_hash,omitempty"`
	Outcome            config.ReloadOutcome   `json:"outcome"`
	Operation          config.ReloadOperation `json:"operation,omitempty"`
	SourceSHA256       string                 `json:"source_sha256,omitempty"`
	ExpectedFileHash   string                 `json:"expected_file_hash,omitempty"`
	RequestFingerprint string                 `json:"request_fingerprint,omitempty"`
}

func configAuditPayloadMatchesRequest(
	payload persistedConfigReloadPayload,
	expectedOp config.ReloadOperation,
	sourceSHA256, expectedFileHash, expectedFingerprint string,
) bool {
	switch expectedOp {
	case config.ReloadOperationWrite:
		return payload.Operation == config.ReloadOperationWrite &&
			payload.SourceSHA256 != "" &&
			payload.SourceSHA256 == sourceSHA256 &&
			payload.ExpectedFileHash != "" &&
			payload.ExpectedFileHash == expectedFileHash &&
			payload.RequestFingerprint != "" &&
			payload.RequestFingerprint == expectedFingerprint
	case config.ReloadOperationReload:
		// Backward compatibility: legacy config_reload audit rows written before request
		// fingerprinting omitted operation/source_sha256/expected_file_hash/request_fingerprint.
		if payload.Operation == "" && payload.RequestFingerprint == "" &&
			payload.SourceSHA256 == "" && payload.ExpectedFileHash == "" {
			return true
		}
		return payload.Operation == config.ReloadOperationReload &&
			payload.SourceSHA256 == "" &&
			payload.ExpectedFileHash == "" &&
			payload.RequestFingerprint == expectedFingerprint
	default:
		return false
	}
}

func (d *Daemon) replayConfigAudit(ctx context.Context, req config.ReloadRequest) (*config.ReloadResult, error) {
	if req.RequestID == "" {
		return nil, nil
	}
	expectedOp := req.Operation
	if expectedOp == "" {
		expectedOp = config.ReloadOperationReload
	}
	expectedAction := string(expectedOp)
	expectedFingerprint := req.Fingerprint()

	var (
		found            bool
		storedAction     string
		storedTargetKind string
		storedTargetID   string
		rawPayload       string
	)
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT action, target_kind, target_id, payload_json
			FROM governance_audit_events
			WHERE request_id = ?
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, req.RequestID)
		if stmt.Step() {
			storedAction = stmt.ColumnText(0)
			storedTargetKind = stmt.ColumnText(1)
			storedTargetID = stmt.ColumnText(2)
			rawPayload = stmt.ColumnText(3)
			found = true
		}
		return stmt.Err()
	})
	if err != nil || !found {
		return nil, err
	}
	if storedAction != expectedAction || storedTargetKind != "config" || storedTargetID != "config.toml" {
		return nil, fmt.Errorf(
			"%w: request_id %q already used for %s (%s/%s)",
			config.ErrReloadConflict, req.RequestID, storedAction, storedTargetKind, storedTargetID,
		)
	}
	var payload persistedConfigReloadPayload
	if err := json.Unmarshal([]byte(rawPayload), &payload); err != nil {
		return nil, err
	}
	if !configAuditPayloadMatchesRequest(payload, expectedOp, req.SourceSHA256, req.ExpectedFileHash, expectedFingerprint) {
		return nil, fmt.Errorf(
			"%w: request_id %q payload mismatch for %s",
			config.ErrReloadConflict, req.RequestID, expectedAction,
		)
	}
	return &config.ReloadResult{
		ActiveHash:  payload.ActiveHash,
		PendingHash: payload.PendingHash,
		Outcome:     payload.Outcome,
	}, nil
}

// commitConfigAudit runs under cfgMgr.admission.Lock() on Applied reloads (lock order:
// cfgMgr.serial -> cfgMgr.admission -> store.writerMu). Callers holding store.writerMu
// must never call back into cfgMgr.Admit() or other Manager locking methods.
func (d *Daemon) commitConfigAudit(ctx context.Context, audit config.ReloadAudit) error {
	if d.commitConfigAuditHook != nil {
		if err := d.commitConfigAuditHook(audit); err != nil {
			return err
		}
	}
	auditRaw, err := json.Marshal(audit)
	if err != nil {
		return err
	}
	auditJSON := string(auditRaw)

	return d.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		meta, err := tx.GetStoreMeta()
		if err != nil {
			return err
		}
		if audit.Outcome == config.ReloadOutcomeApplied {
			if err := tx.UpdateConfigAudit(int64(audit.ConfigVersion), audit.EffectiveConfigHash, &auditJSON, &auditJSON); err != nil {
				return err
			}
		} else {
			if err := tx.UpdateConfigAudit(meta.ConfigVersion, meta.EffectiveConfigHash, meta.ConfigCurrentJSON, &auditJSON); err != nil {
				return err
			}
		}
		if audit.RequestID == "" {
			return nil
		}
		actor := "system"
		switch audit.Source {
		case config.ReloadSourceCli:
			actor = "cli_admin"
		case config.ReloadSourceWeb:
			actor = "web_user"
		}
		var pending *[32]byte
		activeHash := audit.PreviousConfigHash
		if audit.Outcome == config.ReloadOutcomeApplied {
			activeHash = audit.EffectiveConfigHash
		} else if audit.Outcome == config.ReloadOutcomeRestartRequired {
			cp := audit.EffectiveConfigHash
			pending = &cp
		}
		op := audit.Operation
		if op == "" {
			op = config.ReloadOperationReload
		}
		fingerprint := audit.RequestFingerprint
		if fingerprint == "" {
			fingerprint = (config.ReloadRequest{
				RequestID:        audit.RequestID,
				Operation:        op,
				SourceSHA256:     audit.SourceSHA256,
				ExpectedFileHash: audit.ExpectedFileHash,
			}).Fingerprint()
		}
		resPayload, err := json.Marshal(persistedConfigReloadPayload{
			ActiveHash:         activeHash,
			PendingHash:        pending,
			Outcome:            audit.Outcome,
			Operation:          op,
			SourceSHA256:       audit.SourceSHA256,
			ExpectedFileHash:   audit.ExpectedFileHash,
			RequestFingerprint: fingerprint,
		})
		if err != nil {
			return err
		}
		aid, err := uuid.NewV7()
		if err != nil {
			return err
		}
		_, err = tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      "audit:" + aid.String(),
			RequestID:    audit.RequestID,
			Actor:        actor,
			Action:       string(op),
			TargetKind:   "config",
			TargetID:     "config.toml",
			OccurredAtUS: d.nowUS(),
			PayloadJSON:  string(resPayload),
		})
		return err
	})
}

// --- Recall & Recovery Maintenance Hooks ---

func (d *Daemon) startRecallWorker(parentCtx context.Context) {
	d.recallMu.Lock()
	defer d.recallMu.Unlock()
	if d.recallStopped || d.recallWorker == nil || d.recallDone != nil {
		return
	}
	d.recallParentCtx = parentCtx
	rCtx, cancel := context.WithCancel(parentCtx)
	d.recallCancel = cancel
	d.recallDone = d.recallWorker.Start(rCtx, d.recallNotify)
}

func (d *Daemon) pauseRecallForMaintenance(ctx context.Context) error {
	d.recallMu.Lock()
	cancel := d.recallCancel
	done := d.recallDone
	d.recallCancel = nil
	d.recallDone = nil
	d.recallMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (d *Daemon) resumeRecallAfterMaintenance(_ context.Context) error {
	d.recallMu.Lock()
	defer d.recallMu.Unlock()
	if d.recallStopped || d.browseOnly || d.startupMaintenance || d.recallWorker == nil || d.recallDone != nil {
		return nil
	}
	parent := d.recallParentCtx
	if parent == nil {
		return nil
	}
	rCtx, cancel := context.WithCancel(parent)
	d.recallCancel = cancel
	d.recallDone = d.recallWorker.Start(rCtx, d.recallNotify)
	return nil
}

func (d *Daemon) stopRecallWorkerPermanently(ctx context.Context) {
	d.recallMu.Lock()
	d.recallStopped = true
	cancel := d.recallCancel
	done := d.recallDone
	d.recallCancel = nil
	d.recallDone = nil
	d.recallMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
}

func (d *Daemon) quiesceRecoveryForMaintenance(_ context.Context) error {
	d.recoveryPaused.Store(true)
	d.recoveryGateMu.Lock()
	return nil
}

func (d *Daemon) resumeRecoveryAfterMaintenance(_ context.Context) error {
	d.recoveryPaused.Store(false)
	d.recoveryGateMu.Unlock()
	return nil
}

func (d *Daemon) drainRecoveryBarriers() {
	d.recoveryPaused.Store(true)
	d.recoveryGateMu.Lock()
	d.recoveryGateMu.Unlock()
}

func (d *Daemon) notifyRecallWorker() {
	select {
	case d.recallNotify <- struct{}{}:
	default:
	}
}

func (d *Daemon) notifyFrontierAdvanced() {
	d.notifyRecallWorker()
	if d.scheduler != nil {
		d.scheduler.NotifyDurable()
		d.scheduler.Wake()
	}
}

func (d *Daemon) nowUS() int64 {
	return d.clock().UnixMicro()
}

// --- Startup Verification & Reconciliations ---

func verifyStoreIntegrity(ctx context.Context, st *store.Store) error {
	return st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		conn := rx.Conn()

		// 1. PRAGMA integrity_check must return a single row "ok".
		stmt, _, err := conn.Prepare(`PRAGMA integrity_check`)
		if err != nil {
			return err
		}
		var rows []string
		for stmt.Step() {
			rows = append(rows, stmt.ColumnText(0))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return stepErr
		}
		if len(rows) != 1 || rows[0] != "ok" {
			return fmt.Errorf("%w: integrity_check returned %v", store.ErrStoreCorrupt, rows)
		}

		// 2. PRAGMA foreign_key_check must return zero violations.
		fkStmt, _, err := conn.Prepare(`PRAGMA foreign_key_check`)
		if err != nil {
			return err
		}
		hasFKViolation := fkStmt.Step()
		fkErr := fkStmt.Err()
		fkStmt.Close()
		if fkErr != nil {
			return fkErr
		}
		if hasFKViolation {
			return fmt.Errorf("%w: foreign_key_check detected violations", store.ErrStoreCorrupt)
		}

		// 3. FTS5 rowid parity check against search_docs.
		docsCount, ftsCount, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: FTS5 parity mismatch docs=%d fts=%d", store.ErrStoreCorrupt, docsCount, ftsCount)
		}
		return nil
	})
}

func loadPreviousConfigHash(ctx context.Context, st *store.Store) (*[32]byte, error) {
	var prev *[32]byte
	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		var zero [32]byte
		if meta.EffectiveConfigHash != zero {
			cp := meta.EffectiveConfigHash
			prev = &cp
		}
		return nil
	})
	return prev, err
}

func (d *Daemon) reconcilePendingSupportContracts(ctx context.Context) error {
	var pending []model.RevisionID
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT support_contract_revision_id
			FROM support_contracts
			WHERE validation_state = 'revalidation_pending'
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for stmt.Step() {
			if rev, pErr := model.ParseRevisionID(stmt.ColumnText(0)); pErr == nil {
				pending = append(pending, rev)
			}
		}
		return stmt.Err()
	})
	if err != nil {
		return err
	}
	for _, revID := range pending {
		if _, err := d.reviewSvc.ReconcileSupportContract(ctx, revID); err != nil {
			d.logger.Warn("support contract startup reconcile failed", "contract_rev", revID, "err", err)
		}
	}
	return nil
}

func (d *Daemon) reconcileInterruptedRecallRetrievals(ctx context.Context) error {
	nowUS := d.nowUS()
	return d.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`
			SELECT recall_need_id, active_retrieval_request_id, payload_json
			FROM recall_needs
			WHERE active_retrieval_request_id IS NOT NULL
		`)
		if err != nil {
			return err
		}
		type interruptedRow struct {
			needID    string
			reqID     string
			payloadJS string
		}
		var rows []interruptedRow
		for stmt.Step() {
			rows = append(rows, interruptedRow{
				needID:    stmt.ColumnText(0),
				reqID:     stmt.ColumnText(1),
				payloadJS: stmt.ColumnText(2),
			})
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return stepErr
		}
		for _, r := range rows {
			upd, _, err := tx.Conn().Prepare(`
				UPDATE recall_needs
				SET active_retrieval_request_id = NULL,
				    agent_response = CASE WHEN agent_response = 'retrieval_claimed' THEN 'retrieval_unknown' ELSE agent_response END,
				    updated_seq = ?
				WHERE recall_need_id = ?
			`)
			if err != nil {
				return err
			}
			upd.BindInt64(1, tx.Seq())
			upd.BindText(2, r.needID)
			uErr := upd.Exec()
			upd.Close()
			if uErr != nil {
				return uErr
			}

			evJSON, _ := json.Marshal(map[string]any{
				"recall_need_id":      r.needID,
				"request_id":          r.reqID,
				"outcome":             "retrieval_unknown",
				"recovered_on_boot":   true,
			})
			ins, _, err := tx.Conn().Prepare(`
				INSERT INTO recall_ledger_events (
					recall_need_id, event_kind, retirement_reason, occurred_at_us, source_seq, payload_json
				) VALUES (?, 'retrieval_outcome', NULL, ?, ?, ?)
			`)
			if err != nil {
				return err
			}
			ins.BindText(1, r.needID)
			ins.BindInt64(2, nowUS)
			ins.BindInt64(3, tx.Seq())
			ins.BindText(4, string(evJSON))
			iErr := ins.Exec()
			ins.Close()
			if iErr != nil {
				return iErr
			}
		}
		return nil
	})
}

// --- Filesystem & Config Helpers ---

func readAndParseInitialConfig(cfgPath string) (*config.EffectiveConfig, error) {
	info, err := os.Lstat(cfgPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("config path %q is not a regular file", cfgPath)
	}
	if info.Size() > config.MaxConfinedConfigBytes {
		return nil, fmt.Errorf("config file %q exceeds %d byte limit", cfgPath, config.MaxConfinedConfigBytes)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("config file is not valid UTF-8")
	}
	return config.ParseTOML(string(raw))
}

func ensurePrivateDataDirs(dataDir string) error {
	if err := ensurePrivateDir(dataDir); err != nil {
		return err
	}
	for _, sub := range []string{"runtime", "keys", "spool", "cas"} {
		if err := ensurePrivateDir(filepath.Join(dataDir, sub)); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivateDir(dir string) error {
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	err := unix.Lstat(dir, &st)
	if err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return fmt.Errorf("path %q is not a directory", dir)
		}
		if st.Uid != euid {
			return fmt.Errorf("directory %q is not owned by current user", dir)
		}
		if st.Mode&0o077 != 0 {
			return fmt.Errorf("directory %q has group/other permissions %04o", dir, st.Mode&0o777)
		}
		return nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func captureBudgetFromConfig(rc config.RecoveryConfig) recovery.CaptureBudget {
	b := recovery.DefaultCaptureBudget()
	if rc.CaptureTimeout.Duration() > 0 {
		b.Timeout = rc.CaptureTimeout.Duration()
	}
	if rc.MaxBundleMiB > 0 {
		b.MaxBundleBytes = int64(rc.MaxBundleMiB) << 20
	}
	if rc.MaxUntrackedFileMiB > 0 {
		b.MaxUntrackedFileBytes = int64(rc.MaxUntrackedFileMiB) << 20
	}
	if rc.MaxUntrackedTotalMiB > 0 {
		b.MaxUntrackedTotalBytes = int64(rc.MaxUntrackedTotalMiB) << 20
	}
	if b.MaxUntrackedTotalBytes > b.MaxBundleBytes {
		b.MaxUntrackedTotalBytes = b.MaxBundleBytes
	}
	// config.Validate explicitly allows max_untracked_file_mib > max_untracked_total_mib,
	// and a single file can never exceed the total untracked cap. Clamp instead of
	// discarding all user [recovery] settings back to defaults.
	if b.MaxUntrackedFileBytes > b.MaxUntrackedTotalBytes {
		b.MaxUntrackedFileBytes = b.MaxUntrackedTotalBytes
	}
	if err := b.Validate(); err != nil {
		return recovery.DefaultCaptureBudget()
	}
	return b
}
