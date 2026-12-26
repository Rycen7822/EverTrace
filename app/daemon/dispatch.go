//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"evertrace/app/governance"
	"evertrace/app/mcp"
	"evertrace/app/ops"
	"evertrace/app/scheduler"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
	"evertrace/hosts/importer"
	"evertrace/hosts/recovery"
	"evertrace/memory/forgetting"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/recall"
	"evertrace/storage/store"
	"github.com/google/uuid"
)

const observeSessionDeadline = 2 * time.Second

var _ ipc.CommandHandler = (*Daemon)(nil)

func (d *Daemon) Store() *store.Store { return d.store }

func (d *Daemon) ConfigManager() *config.Manager { return d.cfgMgr }

func (d *Daemon) ReviewService() *governance.ReviewService { return d.reviewSvc }

func (d *Daemon) OpsService() *ops.Service { return d.opsSvc }

func (d *Daemon) ForgettingEngine() *forgetting.Engine { return d.forgetting }

func (d *Daemon) Scheduler() *scheduler.Scheduler { return d.scheduler }

func (d *Daemon) Barrier() *scheduler.MaintenanceBarrier { return d.barrier }

func (d *Daemon) CircuitBreaker() *llm.CircuitBreaker { return d.circuit }

func (d *Daemon) Semaphore() *llm.DynamicSemaphore { return d.sem }

func (d *Daemon) SocketPath() string {
	if d.ipcServer == nil {
		return ""
	}
	return d.ipcServer.SocketPath()
}

func (d *Daemon) DataDir() string { return d.dataDir }

func (d *Daemon) RuntimeSnapshot() *wire.RuntimeSnapshot {
	d.snapMu.Lock()
	defer d.snapMu.Unlock()
	if d.currentSnap == nil {
		return nil
	}
	cp := *d.currentSnap
	if len(d.currentSnap.RecallCues) > 0 {
		cp.RecallCues = append([]wire.RecallCueSnapshot(nil), d.currentSnap.RecallCues...)
	}
	return &cp
}

func (d *Daemon) HealthStatus(_ context.Context) (mode string, configHash string, err error) {
	h := d.buildHealthResponse()
	return string(h.Mode), h.EffectiveConfigHash, nil
}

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

	if cmd.Kind == ipc.CommandHealth {
		return ipc.Response{
			Kind:   ipc.ResponseHealth,
			Health: d.buildHealthResponse(),
		}, nil
	}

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
			res, err = d.opsSvc.EnqueueMaintenanceJob(ctx, ops.MaintenanceJobRequest{
				RequestID:        reqID,
				ExpectedFrontier: req.ExpectedFrontier,
				JobKind:          ops.MaintenanceJobCreateBackup,
				Actor:            "cli_admin",
			})
			if err == nil && res != nil && res.Status == ipc.HumanActionApplied && d.scheduler != nil {
				d.scheduler.WakeNow()
			}
		case ipc.HumanActionVerifyBackup:
			jid := req.Action.BackupJobID
			res, err = d.opsSvc.EnqueueMaintenanceJob(ctx, ops.MaintenanceJobRequest{
				RequestID:        reqID,
				ExpectedFrontier: req.ExpectedFrontier,
				JobKind:          ops.MaintenanceJobVerifyBackup,
				BackupJobID:      &jid,
				Actor:            "cli_admin",
			})
			if err == nil && res != nil && res.Status == ipc.HumanActionApplied && d.scheduler != nil {
				d.scheduler.WakeNow()
			}
		case ipc.HumanActionRepositoryAccess:
			res, err = d.opsSvc.SetRepositoryAccess(ctx, ops.RepoAccessRequest{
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
		errors.Is(err, mcp.ErrInvalidInput), errors.Is(err, recall.ErrInvalidInput),
		errors.Is(err, dream.ErrInvalidInput):
		return model.NewError(model.ErrorInvalidInput, err.Error())
	case errors.Is(err, importer.ErrUnavailable), errors.Is(err, mcp.ErrUntrusted),
		errors.Is(err, mcp.ErrScopeUnresolved), errors.Is(err, recall.ErrCueNotPublished),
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
