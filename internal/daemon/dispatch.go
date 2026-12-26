//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	hwagy "evertrace/internal/hostwire/agy"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/importer"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/recall"
	"evertrace/internal/recovery"
	"evertrace/internal/scheduler"
	"evertrace/internal/security"
	"evertrace/internal/store"

	"github.com/google/uuid"
)

const observeSessionDeadline = 2 * time.Second

// Compile-time check that *Daemon implements ipc.CommandHandler.
var _ ipc.CommandHandler = (*Daemon)(nil)

// --- Public Subsystem Accessors & WebUI Control-Plane Bridge ---

// Store returns the daemon's single-writer SQLite store.
func (d *Daemon) Store() *store.Store { return d.store }

// ConfigManager returns the daemon's live config manager.
func (d *Daemon) ConfigManager() *config.Manager { return d.cfgMgr }

// ReviewService returns Governance Shard G1 (ReviewService).
func (d *Daemon) ReviewService() *governance.ReviewService { return d.reviewSvc }

// OpsService returns Governance Shard G2 (OpsService).
func (d *Daemon) OpsService() *governance.OpsService { return d.opsSvc }

// ForgettingEngine returns the mechanical forgetting & vitality engine.
func (d *Daemon) ForgettingEngine() *forgetting.Engine { return d.forgetting }

// Scheduler returns the 5-lane background job scheduler.
func (d *Daemon) Scheduler() *scheduler.Scheduler { return d.scheduler }

// Barrier returns the maintenance quiesce barrier.
func (d *Daemon) Barrier() *scheduler.MaintenanceBarrier { return d.barrier }

// CircuitBreaker returns the shared LLM circuit breaker.
func (d *Daemon) CircuitBreaker() *llm.CircuitBreaker { return d.circuit }

// Semaphore returns the dynamic LLM concurrency semaphore.
func (d *Daemon) Semaphore() *llm.DynamicSemaphore { return d.sem }

// SocketPath returns the bound absolute evertraced-v1.sock path.
func (d *Daemon) SocketPath() string {
	if d.ipcServer == nil {
		return ""
	}
	return d.ipcServer.SocketPath()
}

// DataDir returns the canonical daemon data directory.
func (d *Daemon) DataDir() string { return d.dataDir }

// RuntimeSnapshot returns a safe copy of the currently published ETRUN001 v4 snapshot.
func (d *Daemon) RuntimeSnapshot() *hostwire.RuntimeSnapshot {
	d.snapMu.Lock()
	defer d.snapMu.Unlock()
	if d.currentSnap == nil {
		return nil
	}
	cp := *d.currentSnap
	if len(d.currentSnap.RecallCues) > 0 {
		cp.RecallCues = append([]hostwire.RecallCueSnapshot(nil), d.currentSnap.RecallCues...)
	}
	return &cp
}

// HealthStatus returns (mode, effectiveConfigHash, nil) for WebUI `/api/status`.
func (d *Daemon) HealthStatus(_ context.Context) (mode string, configHash string, err error) {
	h := d.buildHealthResponse()
	return string(h.Mode), h.EffectiveConfigHash, nil
}

// ConfigRead reads the editable config.toml text, raw file hash, and active/pending hashes.
func (d *Daemon) ConfigRead(ctx context.Context) (*ipc.ConfigDocumentResponse, error) {
	release, err := d.enterDispatch()
	if err != nil {
		return nil, err
	}
	defer release()
	return d.configRead(ctx)
}

func (d *Daemon) configRead(ctx context.Context) (*ipc.ConfigDocumentResponse, error) {
	src, fileHash, err := d.cfgMgr.ReadEditable(ctx)
	if err != nil {
		return nil, mapConfigErr(err)
	}
	activeHash, pendingHash, _ := d.opsSvc.ConfigStatus()
	return &ipc.ConfigDocumentResponse{
		Source:      src,
		FileHash:    fileHash,
		ActiveHash:  activeHash,
		PendingHash: pendingHash,
	}, nil
}

// ConfigWriteOptimistic validates and atomically writes config.toml with optimistic
// SHA-256 verification and immediate reload.
func (d *Daemon) ConfigWriteOptimistic(
	ctx context.Context,
	requestID, source, expectedFileHash string,
	reloadSource config.ReloadSource,
) (*ipc.ConfigReloadResponse, error) {
	release, err := d.enterDispatch()
	if err != nil {
		return nil, err
	}
	defer release()
	return d.configWriteOptimistic(ctx, requestID, source, expectedFileHash, reloadSource)
}

func (d *Daemon) configWriteOptimistic(
	ctx context.Context,
	requestID, source, expectedFileHash string,
	reloadSource config.ReloadSource,
) (*ipc.ConfigReloadResponse, error) {
	res, err := d.cfgMgr.WriteOptimisticWithSource(ctx, source, expectedFileHash, reloadSource, requestID)
	if err != nil {
		return nil, mapConfigErr(err)
	}
	return d.finishConfigReload(res), nil
}

// ConfigReload reloads config.toml from disk with request-id idempotency.
func (d *Daemon) ConfigReload(
	ctx context.Context,
	requestID string,
	reloadSource config.ReloadSource,
) (*ipc.ConfigReloadResponse, error) {
	release, err := d.enterDispatch()
	if err != nil {
		return nil, err
	}
	defer release()
	return d.configReload(ctx, requestID, reloadSource)
}

func (d *Daemon) configReload(
	ctx context.Context,
	requestID string,
	reloadSource config.ReloadSource,
) (*ipc.ConfigReloadResponse, error) {
	res, err := d.cfgMgr.ReloadWithRequestID(ctx, reloadSource, requestID)
	if err != nil {
		return nil, mapConfigErr(err)
	}
	return d.finishConfigReload(res), nil
}

func (d *Daemon) finishConfigReload(res config.ReloadResult) *ipc.ConfigReloadResponse {
	switch res.Outcome {
	case config.ReloadOutcomeApplied:
		d.clearWatchRejection()
		if d.scheduler != nil {
			d.scheduler.WakeNow()
		}
	case config.ReloadOutcomeRestartRequired:
		d.clearWatchRejection()
	}
	d.logger.Info("configuration result", "outcome", res.Outcome)
	return mapReloadResult(res)
}

// RunRegisteredHostCanary executes a canary probe against a registered host ID
// (`codex_installed`, `pi_installed`, `agy_installed`) and updates OpsService diagnostics.
func (d *Daemon) RunRegisteredHostCanary(
	ctx context.Context,
	hostID string,
	hostConfig *string,
) (*ipc.HostCanaryDiagnostic, error) {
	release, err := d.enterDispatch()
	if err != nil {
		return nil, err
	}
	defer release()
	return d.runRegisteredHostCanary(ctx, hostID, hostConfig)
}

func (d *Daemon) runRegisteredHostCanary(
	ctx context.Context,
	hostID string,
	hostConfig *string,
) (*ipc.HostCanaryDiagnostic, error) {
	diag, err := d.hostCanary.RunRegistered(ctx, hostID, hostConfig)
	if err != nil {
		return nil, mapSubsystemErr(err)
	}
	d.opsSvc.SetHostCanary(&diag)
	return &diag, nil
}

// QueueSessionImport is the WebUI / CLI bridge to idempotently queue a session for import.
func (d *Daemon) QueueSessionImport(
	ctx context.Context,
	requestID, sessionID string,
) (*ipc.SessionImportAdminResponse, error) {
	release, err := d.enterDispatch()
	if err != nil {
		return nil, err
	}
	defer release()
	return d.handleSessionImportAdmin(ctx, requestID, ipc.SessionImportAdminCommand{
		SessionID: sessionID,
		Action:    ipc.SessionImportQueueImport,
	})
}

// RevokeSessionAccess is the WebUI / CLI bridge to idempotently revoke a session's access.
func (d *Daemon) RevokeSessionAccess(
	ctx context.Context,
	requestID, sessionID string,
) (*ipc.SessionImportAdminResponse, error) {
	release, err := d.enterDispatch()
	if err != nil {
		return nil, err
	}
	defer release()
	return d.handleSessionImportAdmin(ctx, requestID, ipc.SessionImportAdminCommand{
		SessionID: sessionID,
		Action:    ipc.SessionImportRevokeAccess,
	})
}

// TriggerDeepDream idempotently triggers a manual AutoDream run (all eligible repos
// or a specific repository), returning `llm_unavailable` cleanly when LLM is disabled.
func (d *Daemon) TriggerDeepDream(
	ctx context.Context,
	reqID model.RequestID,
	repoID *model.RepositoryID,
) (*ipc.DeepDreamTriggerResponse, error) {
	release, err := d.enterDispatch()
	if err != nil {
		return nil, err
	}
	defer release()
	return d.triggerDeepDream(ctx, reqID, repoID)
}

func (d *Daemon) triggerDeepDream(
	ctx context.Context,
	reqID model.RequestID,
	repoID *model.RepositoryID,
) (*ipc.DeepDreamTriggerResponse, error) {
	if err := reqID.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	targetID := "*"
	if repoID != nil {
		if err := repoID.Validate(); err != nil {
			return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id")
		}
		targetID = repoID.String()
	}

	// Persistent cross-restart idempotency check.
	if replayed, found, err := lookupAuditReplay[ipc.DeepDreamTriggerResponse](
		ctx, d, reqID.String(), "trigger_deep_dream", "deep_dream", targetID,
	); err != nil {
		return nil, err
	} else if found {
		return replayed, nil
	}

	eff := d.cfgMgr.Admit()
	cfg := eff.Config()
	resp := ipc.DeepDreamTriggerResponse{
		Status:              ipc.DeepDreamLLMUnavailable,
		QueuedJobIDs:        codec.NonNilSlice[model.JobID]{},
		SkippedRepositories: 0,
	}

	if cfg.Llm.Enabled {
		out, err := d.dreamSvc.TriggerManual(ctx, repoID, reqID, cfg, eff.Hash())
		if err != nil {
			return nil, mapSubsystemErr(err)
		}
		resp.Status = mapDreamTriggerStatus(out.Status)
		resp.SkippedRepositories = out.SkippedRepositories
		queued := make([]model.JobID, 0, len(out.Jobs))
		for _, j := range out.Jobs {
			if jid, parseErr := model.ParseJobID(j.JobID); parseErr == nil {
				queued = append(queued, jid)
			}
		}
		resp.QueuedJobIDs = codec.NonNilSlice[model.JobID](queued)
	}

	if err := d.persistAuditReplay(ctx, reqID.String(), "cli_admin", "trigger_deep_dream", "deep_dream", targetID, resp); err != nil {
		return nil, err
	}
	if len(resp.QueuedJobIDs) > 0 && d.scheduler != nil {
		d.scheduler.WakeNow()
	}
	return &resp, nil
}

// --- ipc.CommandHandler Implementation ---

// HandleCommand dispatches all 16 retained UDS RPCs with ClientKind enforcement
// and MaintenanceBarrier dispatch gating.
func (d *Daemon) HandleCommand(
	ctx context.Context,
	cc *ipc.ConnContext,
	reqID model.RequestID,
	cmd ipc.Command,
) (ipc.Response, error) {
	if cc == nil || !cmd.Validate() {
		return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "invalid command")
	}
	if !cmd.AllowedFor(cc.ClientKind, cc.VerifiedWeb) {
		return ipc.Response{}, model.NewError(model.ErrorUntrusted, "command not permitted for client_kind")
	}

	// Health ALWAYS bypasses MaintenanceBarrier dispatch gating so clients and
	// tests can observe HealthModeMaintenance during maintenance/backup.
	if cmd.Kind == ipc.CommandHealth {
		return ipc.Response{
			Kind:   ipc.ResponseHealth,
			Health: d.buildHealthResponse(),
		}, nil
	}

	// ObserveSessionSource enforces a bounded 2s total deadline across
	// runtime maintenance waits and catalog observation.
	if cmd.Kind == ipc.CommandObserveSessionSource {
		return d.dispatchObserveSessionSource(ctx, *cmd.ObserveSessionSource)
	}

	release, err := d.enterDispatch()
	if err != nil {
		return ipc.Response{}, err
	}
	defer release()

	switch cmd.Kind {
	case ipc.CommandConfigRead:
		doc, err := d.configRead(ctx)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseConfigDocument, ConfigDocument: doc}, nil

	case ipc.CommandConfigWrite:
		res, err := d.configWriteOptimistic(
			ctx,
			reqID.String(),
			cmd.ConfigWrite.Source,
			cmd.ConfigWrite.ExpectedFileHash,
			config.ReloadSourceCli,
		)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseConfigReload, ConfigReload: res}, nil

	case ipc.CommandConfigReload:
		res, err := d.configReload(ctx, reqID.String(), config.ReloadSourceCli)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseConfigReload, ConfigReload: res}, nil

	case ipc.CommandRunHostCanary:
		diag := d.hostCanary.Run(ctx, cmd.RunHostCanary.HostExecutable, cmd.RunHostCanary.HostConfig)
		d.opsSvc.SetHostCanary(&diag)
		return ipc.Response{Kind: ipc.ResponseHostCanary, HostCanary: &diag}, nil

	case ipc.CommandRunRegisteredHostCanary:
		diag, err := d.runRegisteredHostCanary(ctx, cmd.RunRegisteredHostCanary.HostID, cmd.RunRegisteredHostCanary.HostConfig)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseHostCanary, HostCanary: diag}, nil

	case ipc.CommandRecoveryBarrier:
		term, err := d.handleRecoveryBarrier(ctx, cc, *cmd.RecoveryBarrier)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseRecoveryTerminal, RecoveryTerminal: &term}, nil

	case ipc.CommandRequestRecovery:
		act, err := d.handleRequestRecovery(ctx, reqID, *cmd.RequestRecovery)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseRecoveryAction, RecoveryAction: &act}, nil

	case ipc.CommandIssueMcpBinding:
		report := d.hostCanary.ObserveHostReportForHook(cmd.IssueMcpBinding.TranscriptPath)
		issued, err := d.mcpSvc.HandleIssueMcpBinding(*cmd.IssueMcpBinding, report)
		if err != nil {
			return ipc.Response{}, mapSubsystemErr(err)
		}
		if d.scheduler != nil {
			d.scheduler.Wake()
		}
		return ipc.Response{Kind: ipc.ResponseMcpBindingIssued, McpBindingIssued: &issued}, nil

	case ipc.CommandMcpCall:
		connKey := strconv.FormatUint(cc.ConnID, 10)
		outcome, err := d.mcpSvc.HandleMcpCall(ctx, connKey, reqID, *cmd.McpCall, cc.PeerCred)
		if err != nil {
			return ipc.Response{}, mapSubsystemErr(err)
		}
		if outcome == nil || outcome.Envelope == nil {
			return ipc.Response{}, model.NewError(model.ErrorInternal, "empty mcp response envelope")
		}
		if cmd.McpCall.Input.Action == model.McpActionAdd || cmd.McpCall.Input.Action == model.McpActionOrganize {
			d.notifyFrontierAdvanced()
		}
		return ipc.Response{Kind: ipc.ResponseMcpResult, McpResult: outcome.Envelope}, nil

	case ipc.CommandRecallCue:
		res, err := d.mcpSvc.HandleRecallCue(ctx, *cmd.RecallCue)
		if err != nil {
			return ipc.Response{}, mapSubsystemErr(err)
		}
		d.notifyRecallWorker()
		return ipc.Response{Kind: ipc.ResponseRecallCue, RecallCue: &res}, nil

	case ipc.CommandSessionImportAdmin:
		res, err := d.handleSessionImportAdmin(ctx, reqID.String(), *cmd.SessionImportAdmin)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseSessionImportAdmin, SessionImportAdmin: res}, nil

	case ipc.CommandHumanGovernance:
		res, err := d.handleHumanGovernance(ctx, reqID, *cmd.HumanGovernance)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseHumanGovernance, HumanGovernance: res}, nil

	case ipc.CommandTriggerDeepDream:
		res, err := d.triggerDeepDream(ctx, reqID, cmd.TriggerDeepDream.RepositoryID)
		if err != nil {
			return ipc.Response{}, err
		}
		return ipc.Response{Kind: ipc.ResponseDeepDreamTriggered, DeepDreamTriggered: res}, nil

	default:
		return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unsupported command")
	}
}

// OnMcpReturned processes post-stdout procedure delivery confirmation on the
// same MCP connection.
func (d *Daemon) OnMcpReturned(
	ctx context.Context,
	cc *ipc.ConnContext,
	reqID model.RequestID,
	originalReqID model.RequestID,
	revs []model.RevisionID,
) error {
	if cc == nil || cc.ClientKind != ipc.ClientMCP {
		return model.NewError(model.ErrorUntrusted, "mcp_returned requires mcp client")
	}
	release, err := d.enterDispatch()
	if err != nil {
		return err
	}
	defer release()

	if err := d.mcpSvc.HandleMcpReturned(ctx, originalReqID, reqID, revs); err != nil {
		return mapSubsystemErr(err)
	}
	return nil
}

// OnWebLease validates verified-web caller identity, normal operating mode,
// and exact active config_hash before acquiring the single active WebLease.
func (d *Daemon) OnWebLease(
	ctx context.Context,
	cc *ipc.ConnContext,
	req ipc.WebLeaseCommand,
	release <-chan struct{},
) (ipc.WebLeaseReadyResponse, error) {
	if cc == nil || cc.ClientKind != ipc.ClientWeb || !cc.VerifiedWeb {
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorUntrusted, "web_lease requires verified web client")
	}
	if !req.Validate() {
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInvalidInput, "invalid web_lease request")
	}
	doneDispatch, err := d.enterDispatch()
	if err != nil {
		return ipc.WebLeaseReadyResponse{}, err
	}
	defer doneDispatch()

	activeHash := d.cfgMgr.Admit().HashHex()
	if req.ConfigHash != activeHash {
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorConflict, "web_lease config_hash mismatch")
	}
	return d.webLeases.Acquire(ctx, req.Port, release)
}

// --- Per-RPC Handler Helpers ---

func (d *Daemon) enterDispatch() (func(), error) {
	if d.startupMaintenance {
		return nil, model.NewError(model.ErrorMaintenanceMode, "daemon is in maintenance mode")
	}
	release, err := d.barrier.EnterDispatch()
	if err != nil {
		return nil, model.NewError(model.ErrorMaintenanceMode, "daemon is in maintenance mode")
	}
	return release, nil
}

func (d *Daemon) isMaintenanceMode() bool {
	return d.startupMaintenance || d.barrier.IsMaintenanceActive()
}

func (d *Daemon) buildHealthResponse() *ipc.HealthResponse {
	eff := d.cfgMgr.Admit()
	mode := ipc.HealthModeNormal
	if d.isMaintenanceMode() {
		mode = ipc.HealthModeMaintenance
	}
	return &ipc.HealthResponse{
		ProtocolVersion:     ipc.ProtocolVersion,
		Mode:                mode,
		ConfigVersion:       eff.Config().ConfigVersion,
		EffectiveConfigHash: eff.HashHex(),
		AlgorithmRevision:   AlgorithmRevision,
		HostCanary:          d.hostCanary.Current(),
	}
}

func (d *Daemon) dispatchObserveSessionSource(
	ctx context.Context,
	cmd ipc.ObserveSessionSourceCommand,
) (ipc.Response, error) {
	if d.startupMaintenance {
		return ipc.Response{}, model.NewError(model.ErrorMaintenanceMode, "daemon is in maintenance mode")
	}

	opCtx, cancel := context.WithTimeout(ctx, observeSessionDeadline)
	defer cancel()

	var release func()
	for {
		r, err := d.barrier.EnterDispatch()
		if err == nil {
			release = r
			break
		}
		select {
		case <-opCtx.Done():
			return ipc.Response{}, model.NewError(model.ErrorUntrusted, "session observation timed out during maintenance")
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer release()

	changed, err := d.handleObserveSessionSource(opCtx, cmd)
	if err != nil {
		return ipc.Response{}, err
	}
	return ipc.Response{
		Kind:                  ipc.ResponseSessionSourceObserved,
		SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: changed},
	}, nil
}

func (d *Daemon) handleObserveSessionSource(ctx context.Context, cmd ipc.ObserveSessionSourceCommand) (bool, error) {
	var (
		matchedKind adapter.HostKind
		matched     bool
	)
	for _, kind := range []adapter.HostKind{adapter.HostCodex, adapter.HostPi, adapter.HostAgy} {
		adp := d.adapters[kind]
		if adp == nil {
			continue
		}
		loc, err := adp.CanonicalizeTranscript(cmd.TranscriptPath)
		if err == nil {
			matchedKind = kind
			matched = true
			d.hostCanary.RegisterSessionRoot(kind, loc.RootDir)
			break
		}
	}
	if !matched {
		return false, model.NewError(model.ErrorUntrusted, "unrecognized session transcript path")
	}

	var cwd string
	allowPending := false
	if cmd.FreshSessionCwd != nil {
		cwd = *cmd.FreshSessionCwd
		allowPending = true
	}
	hasParent := false
	if cmd.HasParentSession != nil {
		hasParent = *cmd.HasParentSession
	}

	sessionID := cmd.SessionID
	if matchedKind == adapter.HostCodex && cmd.AgentID != nil && *cmd.AgentID != "" {
		sessionID = *cmd.AgentID
	}

	res, err := d.catalogSvc.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:         matchedKind,
		SessionID:        sessionID,
		TranscriptPath:   cmd.TranscriptPath,
		Cwd:              cwd,
		HasParentSession: hasParent,
		AllowPending:     allowPending,
	})
	if err != nil {
		return false, mapSubsystemErr(err)
	}

	changed := res.Queued || res.Status == importer.ObserveTracked || res.Status == importer.ObservePendingFresh
	if changed && d.scheduler != nil {
		d.scheduler.Wake()
	}
	return changed, nil
}

func (d *Daemon) handleSessionImportAdmin(
	ctx context.Context,
	requestID string,
	cmd ipc.SessionImportAdminCommand,
) (*ipc.SessionImportAdminResponse, error) {
	if strings.TrimSpace(cmd.SessionID) == "" || !cmd.Action.Valid() {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid session_import_admin command")
	}
	keys, err := d.resolveSessionSourceKeys(ctx, cmd.SessionID)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		keys = []string{cmd.SessionID}
	}

	var res importer.AdminBatchResult
	switch cmd.Action {
	case ipc.SessionImportQueueImport:
		res, err = d.importAdmin.QueueImport(ctx, requestID, keys)
	case ipc.SessionImportRevokeAccess:
		res, err = d.importAdmin.RevokeAccess(ctx, requestID, keys)
	default:
		return nil, model.NewError(model.ErrorInvalidInput, "invalid session_import_admin action")
	}
	if err != nil {
		return nil, mapSubsystemErr(err)
	}

	if len(res.Changed) > 0 && d.scheduler != nil {
		d.scheduler.WakeNow()
	}

	switch res.Status {
	case importer.AdminStatusQueued:
		return &ipc.SessionImportAdminResponse{Status: ipc.SessionImportQueued}, nil
	case importer.AdminStatusRevoked:
		return &ipc.SessionImportAdminResponse{Status: ipc.SessionImportRevoked}, nil
	case importer.AdminStatusNoDelta:
		return &ipc.SessionImportAdminResponse{Status: ipc.SessionImportNoDelta}, nil
	case importer.AdminStatusPartial:
		return &ipc.SessionImportAdminResponse{
			Status: ipc.SessionImportPartial,
			Partial: &ipc.SessionImportAdminPartial{
				Changed:     uint32(len(res.Changed)),
				Unavailable: uint32(len(res.Unavailable)),
				Remaining:   uint32(len(res.Remaining)),
			},
		}, nil
	default:
		return nil, model.NewError(model.ErrorInternal, "unexpected session import admin status")
	}
}

func (d *Daemon) resolveSessionSourceKeys(ctx context.Context, idOrKey string) ([]string, error) {
	var keys []string
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		keys, rErr = rx.ResolveSessionSourceKeys(idOrKey)
		return rErr
	})
	if err != nil {
		return nil, mapSubsystemErr(err)
	}
	return keys, nil
}

func (d *Daemon) handleHumanGovernance(
	ctx context.Context,
	reqID model.RequestID,
	req ipc.HumanGovernanceRequest,
) (*ipc.HumanGovernanceResponse, error) {
	switch req.Operation {
	case ipc.HumanGovernanceRead:
		if req.Read == nil {
			return nil, model.NewError(model.ErrorInvalidInput, "missing human_governance read request")
		}
		switch req.Read.Kind {
		case ipc.HumanReadState:
			st, err := d.opsSvc.ReadState(ctx)
			if err != nil {
				return nil, mapSubsystemErr(err)
			}
			return &ipc.HumanGovernanceResponse{
				Kind:  ipc.HumanGovRespState,
				State: st,
			}, nil
		case ipc.HumanReadDiagnostics:
			d.opsSvc.SetRegisteredHosts(d.hostCanary.RegisteredHosts())
			rep, err := d.opsSvc.Diagnostics(ctx)
			if err != nil {
				return nil, mapSubsystemErr(err)
			}
			return &ipc.HumanGovernanceResponse{
				Kind:            ipc.HumanGovRespDiagnostics,
				Frontier:        rep.Frontier,
				Diagnostics:     &rep.Diagnostics,
				RegisteredHosts: codec.NonNilSlice[ipc.RegisteredHostInfo](rep.RegisteredHosts),
			}, nil
		default:
			return nil, model.NewError(model.ErrorInvalidInput, "unsupported human_governance read kind")
		}

	case ipc.HumanGovernanceExport:
		res := d.opsSvc.Export(ctx, req.Selections, false)
		return &ipc.HumanGovernanceResponse{
			Kind:   ipc.HumanGovRespExport,
			Export: res,
		}, nil

	case ipc.HumanGovernanceAct:
		if req.Action == nil {
			return nil, model.NewError(model.ErrorInvalidInput, "missing human_governance action request")
		}
		var (
			res *ipc.HumanActionResult
			err error
		)
		switch req.Action.Kind {
		case ipc.HumanActionCreateBackup:
			res, err = d.opsSvc.EnqueueMaintenanceJob(ctx, governance.MaintenanceJobRequest{
				RequestID:        reqID,
				ExpectedFrontier: req.ExpectedFrontier,
				JobKind:          governance.MaintenanceJobCreateBackup,
				Actor:            "cli_admin",
			})
			if err == nil && res != nil && res.Status == ipc.HumanActionApplied && d.scheduler != nil {
				d.scheduler.WakeNow()
			}
		case ipc.HumanActionVerifyBackup:
			jid := req.Action.BackupJobID
			res, err = d.opsSvc.EnqueueMaintenanceJob(ctx, governance.MaintenanceJobRequest{
				RequestID:        reqID,
				ExpectedFrontier: req.ExpectedFrontier,
				JobKind:          governance.MaintenanceJobVerifyBackup,
				BackupJobID:      &jid,
				Actor:            "cli_admin",
			})
			if err == nil && res != nil && res.Status == ipc.HumanActionApplied && d.scheduler != nil {
				d.scheduler.WakeNow()
			}
		case ipc.HumanActionRepositoryAccess:
			res, err = d.opsSvc.SetRepositoryAccess(ctx, governance.RepoAccessRequest{
				RequestID:                  reqID,
				ExpectedFrontier:           req.ExpectedFrontier,
				RepositoryID:               req.Action.RepositoryID,
				ExpectedRepositoryRevision: req.Action.ExpectedRepositoryRevision,
				Action:                     req.Action.AccessAction,
				WorktreeID:                 req.Action.WorktreeID,
				InventoryRef:               req.Action.InventoryRef,
				Actor:                      "cli_admin",
			})
			if err == nil && res != nil && res.Status == ipc.HumanActionApplied && d.scheduler != nil {
				d.scheduler.Wake()
			}
		default:
			return nil, model.NewError(model.ErrorInvalidInput, "unsupported human_governance action kind")
		}
		if err != nil {
			return nil, mapSubsystemErr(err)
		}
		return &ipc.HumanGovernanceResponse{
			Kind:   ipc.HumanGovRespAction,
			Action: res,
		}, nil

	default:
		return nil, model.NewError(model.ErrorInvalidInput, "unsupported human_governance operation")
	}
}

func (d *Daemon) handleRecoveryBarrier(
	ctx context.Context,
	cc *ipc.ConnContext,
	loc ipc.RecoveryBarrierLocator,
) (ipc.RecoveryTerminalResponse, error) {
	if cc == nil || cc.PeerCred == nil || cc.PeerCred.PID <= 0 || cc.PeerCred.UID != uint32(os.Geteuid()) {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "unauthorized recovery barrier peer")
	}
	if d.recoveryPaused.Load() {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorMaintenanceMode, "recovery paused for maintenance")
	}
	d.recoveryGateMu.RLock()
	defer d.recoveryGateMu.RUnlock()
	if d.recoveryPaused.Load() {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorMaintenanceMode, "recovery paused for maintenance")
	}

	// Check if a bundle record already exists for this request_id.
	existing, found, err := d.bundleStore.GetByRequestID(ctx, loc.RecoveryCaptureRequestID)
	if err != nil {
		return ipc.RecoveryTerminalResponse{}, mapSubsystemErr(err)
	}
	if found && existing.Status != recovery.StatusPending {
		return buildRecoveryTerminalResp(loc, existing.Status, &existing.BundleID), nil
	}

	snap := d.RuntimeSnapshot()
	if !found && (snap == nil || snap.RecoveryGate != hostwire.RecoveryGateActive) {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "recovery gate is disabled")
	}

	var (
		repoID       model.RepositoryID
		worktreeID   model.WorktreeID
		worktreeRoot string
		manifestID   string
		destrClass   = hwcodex.ClassUnclassifiedToolMutation
		cmdDigest    = loc.SpoolRecordID
	)
	if snap != nil {
		manifestID = snap.RecoveryAdapterManifestID
	}

	if found {
		repoID = existing.RepositoryID
		worktreeID = existing.WorktreeID
		var meta recovery.BundleMetadata
		if json.Unmarshal([]byte(existing.MetadataJSON), &meta) == nil {
			if meta.AdapterManifestID != "" {
				manifestID = meta.AdapterManifestID
			}
			if meta.DestructiveClass != "" {
				destrClass = hwcodex.DestructiveClass(meta.DestructiveClass)
			}
			if meta.CommandDigest != "" {
				cmdDigest = meta.CommandDigest
			}
		}
		wtPath, ok, err := d.loadActiveWorktreePath(ctx, worktreeID)
		if err != nil {
			return ipc.RecoveryTerminalResponse{}, err
		}
		if !ok {
			return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "recovery target worktree unavailable")
		}
		worktreeRoot = filepath.Clean(wtPath)
		if resolved, err := filepath.EvalSymlinks(worktreeRoot); err == nil && resolved != "" {
			worktreeRoot = filepath.Clean(resolved)
		}
	} else {
		rID, wtID, wtPath, ok, err := d.resolveAdmittedWorktreeForPeer(ctx, cc, loc)
		if err != nil {
			return ipc.RecoveryTerminalResponse{}, err
		}
		if !ok {
			return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "target path and peer cwd are not in an admitted worktree")
		}
		repoID = rID
		worktreeID = wtID
		worktreeRoot = wtPath
	}

	protectedTargets, allowAbsent, err := resolveProtectedBarrierTargets(loc, worktreeRoot)
	if err != nil {
		return ipc.RecoveryTerminalResponse{}, err
	}

	resp, err := d.recoverySvc.EvaluateAndCapture(ctx, recovery.RecoveryBarrierReq{
		RequestID:          loc.RecoveryCaptureRequestID,
		RepositoryID:       repoID,
		WorktreeID:         worktreeID,
		WorktreeRoot:       worktreeRoot,
		AdapterManifestID:  manifestID,
		DestructiveClass:   destrClass,
		CommandDigest:      cmdDigest,
		ProtectedTargets:   protectedTargets,
		AllowAbsentTargets: allowAbsent,
		NowUs:              d.nowUS(),
	})
	if err != nil {
		if errors.Is(err, recovery.ErrNotAdmitted) {
			// Target worktree was already resolved as admitted in DB; failing
			// capture/confinement here must fail closed rather than returning
			// ErrorUntrusted (which hooks treat as unadmitted allow).
			return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorInternal, err.Error())
		}
		return ipc.RecoveryTerminalResponse{}, mapRecoveryErr(err)
	}
	bid := resp.BundleID
	return buildRecoveryTerminalResp(loc, resp.Status, &bid), nil
}

func (d *Daemon) handleRequestRecovery(
	ctx context.Context,
	reqID model.RequestID,
	cmd ipc.RequestRecoveryCommand,
) (ipc.RecoveryActionResponse, error) {
	if err := reqID.Validate(); err != nil {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if !cmd.Validate() {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorInvalidInput, "invalid request_recovery command")
	}

	targetKey := cmd.RecoveryBundleID.String() + "|" + cmd.TargetWorktreeInstanceID.String() + "|" + string(cmd.ApplicationKind)
	if replayed, found, err := lookupAuditReplay[ipc.RecoveryActionResponse](
		ctx, d, reqID.String(), "request_recovery", "recovery_bundle", targetKey,
	); err != nil {
		return ipc.RecoveryActionResponse{}, err
	} else if found {
		replayed.Replayed = true
		return *replayed, nil
	}

	if cmd.ApplicationKind != ipc.RecoveryApplicationPatch {
		reason := ipc.RecoveryUnsupportedApplicationKind
		return ipc.RecoveryActionResponse{UnsupportedReason: &reason}, nil
	}

	wtRoot, ok, err := d.loadActiveWorktreePath(ctx, cmd.TargetWorktreeInstanceID)
	if err != nil {
		return ipc.RecoveryActionResponse{}, err
	}
	if !ok {
		reason := ipc.RecoveryUnsupportedTargetUnavailable
		return ipc.RecoveryActionResponse{UnsupportedReason: &reason}, nil
	}

	res, err := d.recoverySvc.ApplySupervisedPatch(ctx, recovery.ApplyPatchReq{
		BundleID:     cmd.RecoveryBundleID,
		WorktreeID:   cmd.TargetWorktreeInstanceID,
		WorktreeRoot: wtRoot,
	})
	if errors.Is(err, recovery.ErrBundleNotFound) {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorNotFound, "recovery bundle not found")
	}
	if errors.Is(err, recovery.ErrFenceBusy) {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorConflict, "worktree recovery fence is busy")
	}
	if res.Status == recovery.PatchRejected {
		reason := mapPatchRejectReason(res.Reason)
		return ipc.RecoveryActionResponse{UnsupportedReason: &reason}, nil
	}

	appID := model.NewRecoveryApplicationID()
	var appStatus ipc.RecoveryApplicationStatus
	switch res.Status {
	case recovery.PatchApplied:
		appStatus = ipc.RecoveryApplicationApplied
	case recovery.PatchFailed:
		appStatus = ipc.RecoveryApplicationFailed
	default:
		appStatus = ipc.RecoveryApplicationUnknown
	}
	out := ipc.RecoveryActionResponse{
		RecoveryApplicationID: &appID,
		ApplicationStatus:     &appStatus,
		Replayed:              false,
	}
	if err := d.persistAuditReplay(ctx, reqID.String(), "cli_admin", "request_recovery", "recovery_bundle", targetKey, out); err != nil {
		return ipc.RecoveryActionResponse{}, err
	}
	return out, nil
}

func (d *Daemon) loadActiveWorktreePath(ctx context.Context, wtID model.WorktreeID) (string, bool, error) {
	var (
		path  string
		found bool
	)
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wts, rErr := rx.ListActiveAdmittedWorktrees(wtID.String())
		if rErr != nil {
			return rErr
		}
		if len(wts) > 0 && wts[0].CurrentPath != "" {
			path = wts[0].CurrentPath
			found = true
		}
		return nil
	})
	if err != nil {
		return "", false, mapSubsystemErr(err)
	}
	return path, found, nil
}

type admittedWorktreeEntry struct {
	repoID model.RepositoryID
	wtID   model.WorktreeID
	root   string
}

func (d *Daemon) resolveAdmittedWorktreeForPeer(
	ctx context.Context,
	cc *ipc.ConnContext,
	loc ipc.RecoveryBarrierLocator,
) (model.RepositoryID, model.WorktreeID, string, bool, error) {
	if cc == nil || cc.PeerCred == nil || cc.PeerCred.PID <= 0 || cc.PeerCred.UID != uint32(os.Geteuid()) {
		return "", "", "", false, nil
	}

	worktrees, err := d.loadActiveAdmittedWorktrees(ctx)
	if err != nil {
		return "", "", "", false, err
	}
	if len(worktrees) == 0 {
		return "", "", "", false, nil
	}

	// 1. Prefer validated hook target path(s), canonicalized via EvalSymlinks and
	// matched strictly against active admitted worktrees in the daemon's DB.
	candidates := collectBarrierTargetCandidates(loc)
	if len(candidates) > 0 {
		var matched *admittedWorktreeEntry
		for _, rawTarget := range candidates {
			canon, err := canonicalizeExistingBarrierPath(rawTarget)
			if err != nil {
				return "", "", "", false, model.NewError(
					model.ErrorScopeUnresolved,
					"recovery target path could not be safely canonicalized",
				)
			}
			wt, found, ambiguous := matchDeepestAdmittedWorktree(canon, worktrees)
			if ambiguous {
				return "", "", "", false, model.NewError(model.ErrorScopeUnresolved, "ambiguous admitted worktree match for recovery target")
			}
			if !found {
				if isStrictAncestorOfAdmittedWorktree(canon, worktrees) {
					return "", "", "", false, model.NewError(
						model.ErrorScopeUnresolved,
						"recovery target is a strict ancestor of an admitted worktree",
					)
				}
				continue
			}
			if matched == nil {
				cp := wt
				matched = &cp
			} else if matched.wtID != wt.wtID {
				return "", "", "", false, model.NewError(model.ErrorScopeUnresolved, "recovery barrier targets span multiple admitted worktrees")
			}
		}
		if matched != nil {
			return matched.repoID, matched.wtID, matched.root, true, nil
		}
	}

	// 2. Fallback to pinned /proc/<pid>/cwd when target path is omitted or did
	// not match an admitted worktree, verifying UID/namespaces and revalidating
	// against PID reuse and deleted working directories (fail closed on error).
	peerCwd, err := readVerifiedPeerCwd(cc.PeerCred)
	if err != nil {
		return "", "", "", false, model.NewError(
			model.ErrorScopeUnresolved,
			"recovery peer cwd could not be verified",
		)
	}
	resolvedPeerCwd, err := filepath.EvalSymlinks(filepath.Clean(peerCwd))
	if err != nil || resolvedPeerCwd == "" {
		return "", "", "", false, model.NewError(
			model.ErrorScopeUnresolved,
			"recovery peer cwd could not be canonicalized",
		)
	}
	wt, found, ambiguous := matchDeepestAdmittedWorktree(filepath.Clean(resolvedPeerCwd), worktrees)
	if ambiguous {
		return "", "", "", false, model.NewError(model.ErrorScopeUnresolved, "ambiguous admitted worktree match for peer cwd")
	}
	if !found {
		return "", "", "", false, nil
	}
	return wt.repoID, wt.wtID, wt.root, true, nil
}

func readVerifiedPeerCwd(cred *ipc.PeerCredentials) (string, error) {
	euid := uint32(os.Geteuid())
	if cred == nil || cred.PID <= 0 || cred.UID != euid {
		return "", security.ErrPeerUnauthorized
	}
	selfProc, err := security.InspectProcess(int32(os.Getpid()))
	if err != nil {
		return "", err
	}
	defer selfProc.Close()

	peerProc, err := security.InspectProcess(cred.PID)
	if err != nil {
		return "", err
	}
	defer peerProc.Close()

	if peerProc.UID() != cred.UID || peerProc.UID() != euid ||
		peerProc.Namespaces() != selfProc.Namespaces() {
		return "", security.ErrPeerUnauthorized
	}
	cwd, err := peerProc.ReadCwd()
	if err != nil {
		return "", err
	}
	if err := peerProc.Revalidate(); err != nil {
		return "", err
	}
	return cwd, nil
}

func (d *Daemon) loadActiveAdmittedWorktrees(ctx context.Context) ([]admittedWorktreeEntry, error) {
	var out []admittedWorktreeEntry
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wts, rErr := rx.ListActiveAdmittedWorktrees("")
		if rErr != nil {
			return rErr
		}
		for _, wt := range wts {
			rID, rErr := model.ParseRepositoryID(wt.RepositoryID)
			wID, wErr := model.ParseWorktreeID(wt.WorktreeID)
			if rErr != nil || wErr != nil || wt.CurrentPath == "" {
				continue
			}
			root := filepath.Clean(wt.CurrentPath)
			if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != "" {
				root = filepath.Clean(resolved)
			}
			out = append(out, admittedWorktreeEntry{
				repoID: rID,
				wtID:   wID,
				root:   root,
			})
		}
		return nil
	})
	if err != nil {
		return nil, mapSubsystemErr(err)
	}
	return out, nil
}

const (
	maxBarrierSymlinkHops    = 40
	maxBarrierPathComponents = 4096
)

var errBarrierSymlinkLoop = errors.New("recovery barrier symlink hop limit exceeded")

func canonicalizeExistingBarrierPath(rawPath string) (string, error) {
	if !hwcodex.ValidLexicalAbsolutePath(rawPath) {
		return "", errors.New("invalid barrier target path")
	}
	parts := splitBarrierPathParts(rawPath)
	resolved := "/"
	hops := 0

	for len(parts) > 0 {
		comp := parts[0]
		parts = parts[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, comp)
		info, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				resolved = next
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxBarrierSymlinkHops {
				return "", errBarrierSymlinkLoop
			}
			linkTarget, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			if linkTarget == "" || strings.IndexByte(linkTarget, 0) >= 0 {
				return "", errors.New("invalid symlink target in barrier path")
			}
			targetParts := splitBarrierPathParts(linkTarget)
			if len(targetParts)+len(parts) > maxBarrierPathComponents {
				return "", errBarrierSymlinkLoop
			}
			if filepath.IsAbs(linkTarget) {
				resolved = "/"
			}
			parts = append(targetParts, parts...)
			continue
		}
		resolved = next
	}
	return filepath.Clean(resolved), nil
}

func splitBarrierPathParts(p string) []string {
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" && seg != "." {
			out = append(out, seg)
		}
	}
	return out
}

func matchDeepestAdmittedWorktree(
	canonPath string,
	worktrees []admittedWorktreeEntry,
) (admittedWorktreeEntry, bool, bool) {
	var (
		best  admittedWorktreeEntry
		found bool
		tied  bool
	)
	for _, wt := range worktrees {
		if !hwcodex.PathHasPrefix(canonPath, wt.root) {
			continue
		}
		switch {
		case !found || len(wt.root) > len(best.root):
			best = wt
			found = true
			tied = false
		case len(wt.root) == len(best.root) && wt.wtID != best.wtID:
			tied = true
		}
	}
	if !found || tied {
		return admittedWorktreeEntry{}, false, tied
	}
	return best, true, false
}

func isStrictAncestorOfAdmittedWorktree(
	canonPath string,
	worktrees []admittedWorktreeEntry,
) bool {
	for _, wt := range worktrees {
		if wt.root != canonPath && hwcodex.PathHasPrefix(wt.root, canonPath) {
			return true
		}
	}
	return false
}

func collectBarrierTargetCandidates(loc ipc.RecoveryBarrierLocator) []string {
	total := len(loc.ProtectedTargets) + len(loc.TargetPaths) + 1
	candidates := make([]string, 0, total)
	seen := make(map[string]struct{}, total)
	add := func(p string) {
		if p == "" {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		candidates = append(candidates, p)
	}
	for _, p := range loc.ProtectedTargets {
		add(p)
	}
	for _, p := range loc.TargetPaths {
		add(p)
	}
	add(loc.TargetPath)
	return candidates
}

func allowAbsentRecoveryTargets(toolName string) bool {
	return hwagy.AllowAbsentTargets(toolName) || toolName == "write"
}

func isStrictFileTargetTool(toolName string) bool {
	switch toolName {
	case "edit_file", "write_file", "edit", "write":
		return true
	default:
		return false
	}
}

func resolveProtectedBarrierTargets(
	loc ipc.RecoveryBarrierLocator,
	worktreeRoot string,
) ([]string, bool, error) {
	allowAbsent := allowAbsentRecoveryTargets(loc.ToolName)
	canonRoot := filepath.Clean(worktreeRoot)
	if resolved, err := filepath.EvalSymlinks(canonRoot); err == nil && resolved != "" {
		canonRoot = filepath.Clean(resolved)
	}

	var strictRaw []string
	if len(loc.ProtectedTargets) > 0 {
		strictRaw = loc.ProtectedTargets
	} else if isStrictFileTargetTool(loc.ToolName) {
		strictRaw = collectBarrierTargetCandidates(loc)
	}
	if len(strictRaw) > 0 {
		out := make([]string, 0, len(strictRaw))
		seen := make(map[string]struct{}, len(strictRaw))
		for _, raw := range strictRaw {
			canon, err := canonicalizeExistingBarrierPath(raw)
			if err != nil {
				return nil, false, model.NewError(
					model.ErrorScopeUnresolved,
					"recovery protected target could not be safely canonicalized",
				)
			}
			if _, dup := seen[canon]; dup {
				continue
			}
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
		return out, allowAbsent, nil
	}

	// Shell/command or legacy routing targets: protect existing regular files
	// strictly inside the admitted worktree while skipping directories, absent
	// paths (e.g. rm -f nonexistent, cp/tee/redirection creating new files),
	// and outside-worktree paths so shell commands never suffer false denials.
	candidates := collectBarrierTargetCandidates(loc)
	if len(candidates) == 0 {
		return nil, false, nil
	}
	var (
		out  []string
		seen = make(map[string]struct{}, len(candidates))
	)
	for _, raw := range candidates {
		canon, err := canonicalizeExistingBarrierPath(raw)
		if err != nil {
			return nil, false, model.NewError(
				model.ErrorScopeUnresolved,
				"recovery target path could not be safely canonicalized",
			)
		}
		if canon == canonRoot || !hwcodex.PathHasPrefix(canon, canonRoot) {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		info, err := os.Lstat(canon)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out, false, nil
}

// --- Audit Idempotency Helpers ---

func lookupAuditReplay[T any](
	ctx context.Context,
	d *Daemon,
	requestID, expectedAction, expectedKind, expectedTarget string,
) (*T, bool, error) {
	var ev *store.GovernanceAuditEvent
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		ev, rErr = rx.GetGovernanceAuditByRequestID(requestID)
		if errors.Is(rErr, store.ErrNotFound) {
			ev = nil
			return nil
		}
		return rErr
	})
	if err != nil {
		return nil, false, mapSubsystemErr(err)
	}
	if ev == nil {
		return nil, false, nil
	}
	if ev.Action != expectedAction || ev.TargetKind != expectedKind || ev.TargetID != expectedTarget {
		return nil, false, model.NewError(model.ErrorConflict, expectedAction+" request_id conflict")
	}
	var stored T
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &stored); err != nil {
		return nil, false, mapSubsystemErr(err)
	}
	return &stored, true, nil
}

func (d *Daemon) persistAuditReplay(
	ctx context.Context,
	requestID, actor, action, targetKind, targetID string,
	payload any,
) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return model.NewError(model.ErrorInternal, err.Error())
	}
	aid, err := uuid.NewV7()
	if err != nil {
		return model.NewError(model.ErrorInternal, err.Error())
	}
	if err := d.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      "audit:" + aid.String(),
			RequestID:    requestID,
			Actor:        actor,
			Action:       action,
			TargetKind:   targetKind,
			TargetID:     targetID,
			OccurredAtUS: d.nowUS(),
			PayloadJSON:  string(raw),
		})
		return err
	}); err != nil {
		return mapSubsystemErr(err)
	}
	return nil
}

// --- Error & Enum Mappers ---

func mapConfigErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, config.ErrReloadConflict):
		return model.NewError(model.ErrorConflict, err.Error())
	case errors.Is(err, config.ErrReloadInvalid):
		return model.NewError(model.ErrorInvalidInput, err.Error())
	case errors.Is(err, config.ErrReloadBusy):
		return model.NewError(model.ErrorResourceExhausted, err.Error())
	default:
		return mapSubsystemErr(err)
	}
}

func mapReloadResult(res config.ReloadResult) *ipc.ConfigReloadResponse {
	var outcome ipc.ConfigReloadOutcome
	switch res.Outcome {
	case config.ReloadOutcomeApplied:
		outcome = ipc.ConfigReloadApplied
	case config.ReloadOutcomeRestartRequired:
		outcome = ipc.ConfigReloadRestartRequired
	case config.ReloadOutcomePrepared:
		outcome = ipc.ConfigReloadPrepared
	default:
		outcome = ipc.ConfigReloadRejected
	}
	return &ipc.ConfigReloadResponse{
		ActiveHash:  res.ActiveHash,
		PendingHash: res.PendingHash,
		Outcome:     outcome,
	}
}

func mapDreamTriggerStatus(s dream.TriggerStatus) ipc.DeepDreamTriggerStatus {
	switch s {
	case dream.TriggerQueued:
		return ipc.DeepDreamQueued
	case dream.TriggerAlreadyActive:
		return ipc.DeepDreamAlreadyActive
	case dream.TriggerNoEligibleRepositories:
		return ipc.DeepDreamNoEligibleRepositories
	default:
		return ipc.DeepDreamLLMUnavailable
	}
}

func buildRecoveryTerminalResp(
	loc ipc.RecoveryBarrierLocator,
	status recovery.BundleStatus,
	bundleID *model.RecoveryBundleID,
) ipc.RecoveryTerminalResponse {
	termRev := model.NewRevisionID()
	for termRev == loc.PendingRevisionID {
		termRev = model.NewRevisionID()
	}
	var ipcStatus ipc.RecoveryRequestStatus
	switch status {
	case recovery.StatusComplete:
		ipcStatus = ipc.RecoveryRequestComplete
	case recovery.StatusPartial:
		ipcStatus = ipc.RecoveryRequestPartial
	case recovery.StatusSkipped:
		ipcStatus = ipc.RecoveryRequestSkipped
	case recovery.StatusTimedOut:
		ipcStatus = ipc.RecoveryRequestTimedOut
	default:
		ipcStatus = ipc.RecoveryRequestFailed
	}
	var bidCopy *model.RecoveryBundleID
	if bundleID != nil && bundleID.Validate() == nil {
		cp := *bundleID
		bidCopy = &cp
	}
	return ipc.RecoveryTerminalResponse{
		RecoveryCaptureRequestID: loc.RecoveryCaptureRequestID,
		PendingRevisionID:        loc.PendingRevisionID,
		TerminalRevisionID:       termRev,
		Status:                   ipcStatus,
		RecoveryBundleID:         bidCopy,
		DurableTerminalProven:    true,
	}
}

func mapRecoveryErr(err error) error {
	switch {
	case errors.Is(err, recovery.ErrNotAdmitted):
		return model.NewError(model.ErrorUntrusted, err.Error())
	case errors.Is(err, recovery.ErrFenceBusy):
		return model.NewError(model.ErrorConflict, err.Error())
	case errors.Is(err, recovery.ErrInvalidInput):
		return model.NewError(model.ErrorInvalidInput, err.Error())
	case errors.Is(err, recovery.ErrBudgetExceeded), errors.Is(err, recovery.ErrDeadlineExpired):
		return model.NewError(model.ErrorResourceExhausted, err.Error())
	case errors.Is(err, recovery.ErrBundleNotFound):
		return model.NewError(model.ErrorNotFound, err.Error())
	default:
		return mapSubsystemErr(err)
	}
}

func mapPatchRejectReason(reason string) ipc.RecoveryUnsupportedReason {
	switch reason {
	case "ambiguous_patch_content":
		return ipc.RecoveryUnsupportedAmbiguousPatchContent
	case "unsupported_patch_shape":
		return ipc.RecoveryUnsupportedPatchShape
	case "redacted_content":
		return ipc.RecoveryUnsupportedRedactedContent
	case "incomplete_or_raced_bundle", "corrupt_metadata", "corrupt_payload", "length_mismatch":
		return ipc.RecoveryUnsupportedIncompleteBundle
	case "unsafe_worktree_root", "pin_failed", "target_unreadable", "invalid_input":
		return ipc.RecoveryUnsupportedTargetUnavailable
	case "git_proof_unavailable":
		return ipc.RecoveryUnsupportedPhysicalPreflightUnavl
	case "preflight_raced", "preflight_git_raced", "root_raced":
		return ipc.RecoveryUnsupportedPhysicalPreflightRaced
	default:
		return ipc.RecoveryUnsupportedPatchPreflightFailed
	}
}

func mapSubsystemErr(err error) error {
	if err == nil {
		return nil
	}
	var domErr *model.DomainError
	if errors.As(err, &domErr) && domErr.Code.Valid() {
		return domErr
	}
	if code, ok := ipc.ErrorCodeOf(err); ok {
		return model.NewError(code, err.Error())
	}
	switch {
	case errors.Is(err, scheduler.ErrMaintenanceMode):
		return model.NewError(model.ErrorMaintenanceMode, err.Error())
	case errors.Is(err, importer.ErrConflict), errors.Is(err, store.ErrConflict),
		errors.Is(err, recall.ErrConflict), errors.Is(err, dream.ErrBaseConflict):
		return model.NewError(model.ErrorConflict, err.Error())
	case errors.Is(err, importer.ErrInvalidCommand), errors.Is(err, store.ErrInvalidInput),
		errors.Is(err, mcpsvc.ErrInvalidInput), errors.Is(err, recall.ErrInvalidInput),
		errors.Is(err, dream.ErrInvalidInput):
		return model.NewError(model.ErrorInvalidInput, err.Error())
	case errors.Is(err, importer.ErrUnavailable), errors.Is(err, mcpsvc.ErrUntrusted),
		errors.Is(err, mcpsvc.ErrScopeUnresolved), errors.Is(err, recall.ErrCueNotPublished),
		errors.Is(err, recall.ErrCueExpired):
		return model.NewError(model.ErrorUntrusted, err.Error())
	case errors.Is(err, importer.ErrBusy), errors.Is(err, importer.ErrBudget),
		errors.Is(err, dream.ErrBudgetExhausted), errors.Is(err, dream.ErrTimeout),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return model.NewError(model.ErrorResourceExhausted, err.Error())
	case errors.Is(err, store.ErrNotFound):
		return model.NewError(model.ErrorNotFound, err.Error())
	case errors.Is(err, store.ErrStoreCorrupt), errors.Is(err, importer.ErrCorrupt),
		errors.Is(err, recall.ErrStoreCorrupt), errors.Is(err, scheduler.ErrStoreCorrupt):
		return model.NewError(model.ErrorStoreCorrupt, err.Error())
	default:
		return model.NewError(model.ErrorInternal, err.Error())
	}
}
