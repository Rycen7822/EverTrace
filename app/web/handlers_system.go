package web

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"evertrace/app/ops"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"github.com/pelletier/go-toml/v2"
)

const unlimitedCountThreshold uint64 = 4_294_967_295

func isUnlimitedLimit(name string, limit *uint64) bool {
	if limit == nil {
		return false
	}
	thresh := unlimitedCountThreshold
	if strings.HasSuffix(name, "_us") {
		thresh = unlimitedCountThreshold * 1_000_000
	}
	return *limit >= thresh
}

type systemConfigDoc struct {
	ActiveHash  string `json:"active_hash"`
	PendingHash string `json:"pending_hash,omitempty"`
	FileHash    string `json:"file_hash"`
	Source      string `json:"source"`
}

func (s *Server) readConfigDocument(ctx context.Context) *systemConfigDoc {
	if s.configRead != nil {
		doc, err := s.configRead(ctx)
		if err != nil || doc == nil {
			return nil
		}
		return &systemConfigDoc{
			ActiveHash: doc.ActiveHash, PendingHash: derefStr(doc.PendingHash),
			FileHash: doc.FileHash, Source: doc.Source,
		}
	}
	if s.cfgMgr == nil {
		return nil
	}
	src, fileHash, err := s.cfgMgr.ReadEditable(ctx)
	if err != nil {
		return nil
	}
	active, pendingPtr := s.cfgMgr.Status()
	pending := ""
	if pendingPtr != nil {
		pending = hex.EncodeToString(pendingPtr[:])
	}
	return &systemConfigDoc{
		ActiveHash: hex.EncodeToString(active[:]), PendingHash: pending,
		FileHash: fileHash, Source: src,
	}
}

func (s *Server) handleReadSystemDiagnostics(ctx context.Context, raw []byte) (any, error) {
	if _, err := decodeStrictStruct[struct {
		Kind string `json:"kind"`
	}](raw); err != nil {
		return nil, err
	}
	report, err := s.ops.Diagnostics(ctx)
	if err != nil {
		return nil, err
	}
	repoOverview, err := s.ops.RepositoryAccessOverview(ctx, nil, 64)
	if err != nil {
		repoOverview = &ops.RepoAccessOverview{Frontier: report.Frontier}
	}
	configDoc := s.readConfigDocument(ctx)

	type checkItem struct {
		Name      string  `json:"name"`
		State     string  `json:"state"`
		Count     *uint64 `json:"count,omitempty"`
		Limit     *uint64 `json:"limit,omitempty"`
		Unlimited bool    `json:"unlimited,omitempty"`
	}
	byName := make(map[string]ipc.HumanDiagnosticCheck, len(report.Diagnostics.Checks))
	checks := make([]checkItem, 0, len(report.Diagnostics.Checks))
	for _, chk := range report.Diagnostics.Checks {
		byName[chk.Name] = chk
		checks = append(checks, checkItem{
			Name: chk.Name, State: string(chk.State), Count: chk.Count, Limit: chk.Limit,
			Unlimited: isUnlimitedLimit(chk.Name, chk.Limit),
		})
	}

	type hostItem struct {
		HostID         string `json:"host_id"`
		Label          string `json:"label"`
		WiringVerified bool   `json:"wiring_verified"`
	}
	hosts := make([]hostItem, 0, len(report.RegisteredHosts))
	for _, h := range report.RegisteredHosts {
		lbl := strings.ReplaceAll(firstNonEmpty(h.Label, h.HostID), "受管接入", "自动集成")
		hosts = append(hosts, hostItem{HostID: h.HostID, Label: lbl, WiringVerified: h.WiringVerified})
	}

	type wtItem struct {
		WorktreeID   string `json:"worktree_id"`
		DisplayLabel string `json:"display_label"`
		HasPath      bool   `json:"has_path"`
	}
	type repoItem struct {
		RepositoryID       string   `json:"repository_id"`
		RepositoryRevision uint64   `json:"repository_revision"`
		DisplayName        string   `json:"display_name"`
		Purged             bool     `json:"purged"`
		ReadAllowed        bool     `json:"read_allowed"`
		Worktrees          []wtItem `json:"worktrees,omitempty"`
	}
	repos := make([]repoItem, 0, len(repoOverview.Items))
	for _, r := range repoOverview.Items {
		labelCounts := make(map[string]int, len(r.Worktrees))
		for _, wt := range r.Worktrees {
			labelCounts[firstNonEmpty(derefStr(wt.Label), wt.WorktreeID.String())]++
		}
		wts := make([]wtItem, 0, len(r.Worktrees))
		for _, wt := range r.Worktrees {
			wtStr := wt.WorktreeID.String()
			tail := wtStr
			if idx := strings.LastIndexByte(wtStr, '-'); idx >= 0 {
				tail = wtStr[idx+1:]
			}
			if len(tail) > 8 {
				tail = tail[len(tail)-8:]
			}
			disp := "wt:" + tail
			if wt.Label != nil && *wt.Label != "" {
				if labelCounts[*wt.Label] > 1 {
					disp = *wt.Label + " (" + tail + ")"
				} else {
					disp = *wt.Label
				}
			}
			wts = append(wts, wtItem{WorktreeID: wtStr, DisplayLabel: disp, HasPath: wt.HasPath})
		}
		repos = append(repos, repoItem{
			RepositoryID: r.RepositoryID.String(), RepositoryRevision: uint64(r.RepositoryRevision),
			DisplayName: derefStr(r.DisplayName), Purged: r.Purged, ReadAllowed: r.ReadAllowed, Worktrees: wts,
		})
	}

	schedChk, hasSched := byName["background_scheduler"]
	schedulerPaused := report.SchedulerPaused || (hasSched && schedChk.State == ipc.HumanDiagDisabled)
	countOf := func(k string) uint64 {
		if c, ok := byName[k]; ok && c.Count != nil {
			return *c.Count
		}
		return 0
	}
	var callsPct *int
	if c, ok := byName["llm_daily_calls"]; ok && !isUnlimitedLimit(c.Name, c.Limit) && c.Count != nil && c.Limit != nil && *c.Limit > 0 {
		pct := min(int(math.Round(float64(*c.Count)*100.0/float64(*c.Limit))), 100)
		callsPct = &pct
	}

	frontier := max(report.Frontier, repoOverview.Frontier)
	return map[string]any{
		"frontier":         strconv.FormatUint(frontier, 10),
		"config_hash":      report.Diagnostics.ConfigHash,
		"config_version":   report.Diagnostics.ConfigVersion,
		"algorithm_rev":    report.Diagnostics.AlgorithmRevision,
		"scheduler_paused": schedulerPaused,
		"llm_calls_pct":    callsPct,
		"objects_count":    countOf("objects_rows"),
		"tables":           report.Diagnostics.Tables,
		"checks":           checks,
		"registered_hosts": hosts,
		"repositories":     repos,
		"config_doc":       configDoc,
	}, nil
}

func parseJobTerminal(raw *string) (reason, resultRef string, result any) {
	if raw == nil || *raw == "" {
		return "", "", nil
	}
	var m struct {
		Reason    string `json:"reason"`
		ResultRef string `json:"result_ref"`
		Result    any    `json:"result"`
	}
	if json.Unmarshal([]byte(*raw), &m) == nil {
		return m.Reason, m.ResultRef, m.Result
	}
	return "", "", nil
}

func jobStatusState(state string, leaseUntilUS *int64, nowUS int64) string {
	if state == "leased" && nowUS > 0 && leaseUntilUS != nil && *leaseUntilUS <= nowUS {
		return "lease_expired"
	}
	return state
}

type readJobsReq struct {
	Kind  string  `json:"kind"`
	After *string `json:"after,omitempty"`
	Limit int     `json:"limit,omitempty"`
}

type jobListItem struct {
	JobID          string `json:"job_id"`
	Kind           string `json:"kind"`
	State          string `json:"state"`
	DisplayState   string `json:"display_state"`
	TargetRevision string `json:"target_revision,omitempty"`
	Attempt        int    `json:"attempt"`
	TerminalReason string `json:"terminal_reason,omitempty"`
	BackoffUntilUS *int64 `json:"backoff_until_us,omitempty"`
	CreatedLabel   string `json:"created_label,omitempty"`
}

func (s *Server) handleReadJobs(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readJobsReq](raw)
	if err != nil {
		return nil, err
	}
	limit, err := clampLimit(req.Limit, 64, 64)
	if err != nil {
		return nil, err
	}
	afterJobID := derefStr(req.After)
	if req.After != nil && !validUUID7(afterJobID) {
		return nil, errInvalidInput()
	}
	page, err := s.ops.ReadJobsPage(ctx, afterJobID, limit)
	if err != nil {
		return nil, err
	}
	nowUS := s.now().UnixMicro()
	toItem := func(jv ops.JobView) jobListItem {
		reason, _, _ := parseJobTerminal(jv.Job.TerminalJSON)
		return jobListItem{
			JobID: jv.Job.JobID, Kind: jv.Job.Kind, State: jv.Job.State,
			DisplayState:   jobStatusState(jv.Job.State, jv.Job.LeaseUntilUS, nowUS),
			TargetRevision: jv.Job.TargetRevision, Attempt: int(jv.Job.Attempt),
			TerminalReason: reason, BackoffUntilUS: jv.Job.BackoffUntilUS,
			CreatedLabel: FormatUUID7Time(jv.Job.JobID, false),
		}
	}
	mainJobs := make([]jobListItem, 0, len(page.PrimaryJobs))
	for _, jv := range page.PrimaryJobs {
		mainJobs = append(mainJobs, toItem(jv))
	}
	normJobs := make([]jobListItem, 0, len(page.NormalizationJobs))
	for _, jv := range page.NormalizationJobs {
		normJobs = append(normJobs, toItem(jv))
	}
	total := len(mainJobs) + len(normJobs)
	return map[string]any{
		"main_jobs":   mainJobs,
		"norm_jobs":   normJobs,
		"frontier":    strconv.FormatUint(page.Frontier, 10),
		"next_cursor": page.NextCursor,
		"count":       total,
		"total_count": total,
	}, nil
}

type readJobReq struct {
	Kind  string `json:"kind"`
	JobID string `json:"job_id"`
}

func (s *Server) handleReadJob(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readJobReq](raw)
	if err != nil {
		return nil, err
	}
	if !validUUID7(req.JobID) {
		return nil, errInvalidInput()
	}
	jv, err := s.ops.ReadJobDetail(ctx, req.JobID)
	if err != nil {
		var domErr *model.DomainError
		if errors.As(err, &domErr) && domErr.Code == model.ErrorNotFound {
			return map[string]any{"found": false, "selection": nil}, nil
		}
		return nil, err
	}
	reason, resultRef, result := parseJobTerminal(jv.Job.TerminalJSON)
	nowUS := s.now().UnixMicro()
	key := "runtime:job:" + req.JobID
	return map[string]any{
		"found":         true,
		"detail_kind":   "job",
		"display_state": jobStatusState(jv.Job.State, jv.Job.LeaseUntilUS, nowUS),
		"created_label": FormatUUID7Time(jv.Job.JobID, true),
		"job": map[string]any{
			"job_id": jv.Job.JobID, "kind": jv.Job.Kind, "state": jv.Job.State,
			"attempt": jv.Job.Attempt, "model_id": derefStr(jv.Job.ModelID),
			"terminal_reason": reason, "terminal_result_ref": resultRef, "result": result,
			"target_revision": jv.Job.TargetRevision, "target_watermark": jv.Job.TargetWatermark,
			"target_generation": jv.Job.TargetGeneration, "backoff_until_us": jv.Job.BackoffUntilUS,
			"lease_until_us": jv.Job.LeaseUntilUS, "algorithm_revision": jv.Job.AlgorithmRevision,
		},
		"selection": map[string]any{"key": key, "revision": nil, "object": key, "kind": "job", "surface": "system"},
	}, nil
}

type forgetTargetInput struct {
	Kind             string `json:"kind"`
	AtomID           string `json:"atom_id,omitempty"`
	ProcedureID      string `json:"procedure_id,omitempty"`
	CoreMembershipID string `json:"core_membership_id,omitempty"`
}

func (t forgetTargetInput) toModel() (model.ObjectDeletionTarget, error) {
	switch t.Kind {
	case "atom":
		if !validPrefixedID(t.AtomID, "atom:") || t.ProcedureID != "" || t.CoreMembershipID != "" {
			return model.ObjectDeletionTarget{}, errInvalidInput()
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(t.AtomID)}, nil
	case "procedure":
		if !validPrefixedID(t.ProcedureID, "proc:") || t.AtomID != "" || t.CoreMembershipID != "" {
			return model.ObjectDeletionTarget{}, errInvalidInput()
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(t.ProcedureID)}, nil
	case "core_membership":
		if !validPrefixedID(t.CoreMembershipID, "coremem:") || t.AtomID != "" || t.ProcedureID != "" {
			return model.ObjectDeletionTarget{}, errInvalidInput()
		}
		return model.ObjectDeletionTarget{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: model.CoreMembershipID(t.CoreMembershipID)}, nil
	default:
		return model.ObjectDeletionTarget{}, errInvalidInput()
	}
}

func (s *Server) handleReadForgetPreview(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[struct {
		Kind   string            `json:"kind"`
		Target forgetTargetInput `json:"target"`
	}](raw)
	if err != nil {
		return nil, err
	}
	target, err := req.Target.toModel()
	if err != nil {
		return nil, err
	}
	res, err := s.ops.ForgetPreview(ctx, target)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"frontier":                      strconv.FormatUint(res.Frontier, 10),
		"status":                        res.Status,
		"preview":                       res.Preview,
		"current_revision_ref":          res.CurrentRevisionRef,
		"core_membership_atom_retained": target.Kind == model.ProposalTargetCoreMembership,
	}, nil
}

func (s *Server) handleReadPurgePreview(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[struct {
		Kind               string `json:"kind"`
		RepositoryID       string `json:"repository_id"`
		RepositoryRevision int64  `json:"repository_revision"`
	}](raw)
	if err != nil {
		return nil, err
	}
	if !validPrefixedID(req.RepositoryID, "repo:") || req.RepositoryRevision <= 0 {
		return nil, errInvalidInput()
	}
	res, err := s.ops.PurgePreview(ctx, model.RepositoryID(req.RepositoryID), uint32(req.RepositoryRevision))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"frontier":             strconv.FormatUint(res.Frontier, 10),
		"status":               res.Status,
		"preview":              res.Preview,
		"permits_pending":      res.PermitsPending,
		"current_revision_ref": res.CurrentRevisionRef,
	}, nil
}

func runUncertainWrite(reqID any, fn func() (any, error)) (int, any) {
	out, err := fn()
	if err != nil {
		return mapUncertainWriteError(err, reqID)
	}
	return 200, out
}

func mergeActionResult(reqID string, res *ipc.HumanActionResult) map[string]any {
	if res == nil {
		return map[string]any{"status": "unknown", "request_id": reqID}
	}
	return map[string]any{
		"request_id": reqID, "status": string(res.Status),
		"current_revision_ref": res.CurrentRevisionRef,
		"audit_event_ref":      res.AuditEventRef,
		"reason":               res.Reason,
	}
}

func (s *Server) handleSessionImportAdmin(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID string `json:"request_id"`
		SessionID string `json:"session_id"`
		Action    string `json:"action"`
	}](raw)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	return runUncertainWrite(req.RequestID, func() (any, error) {
		if !validUUID7(req.RequestID) || !validBoundedText(req.SessionID, 512) ||
			(req.Action != "queue_import" && req.Action != "revoke_access") {
			return nil, errInvalidInput()
		}
		var (
			resp *ipc.SessionImportAdminResponse
			err  error
		)
		if req.Action == "queue_import" {
			if s.queueSessionImport == nil {
				return nil, model.NewError(model.ErrorInternal, "session import handler not wired")
			}
			resp, err = s.queueSessionImport(ctx, req.RequestID, req.SessionID)
		} else {
			if s.revokeSessionAccess == nil {
				return nil, model.NewError(model.ErrorInternal, "session revoke handler not wired")
			}
			resp, err = s.revokeSessionAccess(ctx, req.RequestID, req.SessionID)
		}
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return map[string]any{"status": "unknown", "request_id": req.RequestID}, nil
		}
		out := map[string]any{
			"status": string(resp.Status), "request_id": req.RequestID,
			"session_id": req.SessionID, "action": req.Action,
		}
		if resp.Status == ipc.SessionImportPartial && resp.Partial != nil {
			out["changed"] = resp.Partial.Changed
			out["unavailable"] = resp.Partial.Unavailable
			out["remaining"] = resp.Partial.Remaining
		}
		return out, nil
	})
}

func (s *Server) handleRepositoryAccess(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID          string     `json:"request_id"`
		Frontier           flexUint64 `json:"frontier"`
		RepositoryID       string     `json:"repository_id"`
		RepositoryRevision int64      `json:"repository_revision"`
		Action             string     `json:"action"`
		WorktreeID         *string    `json:"worktree_id,omitempty"`
	}](raw)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	return runUncertainWrite(req.RequestID, func() (any, error) {
		if !validUUID7(req.RequestID) || req.Frontier == 0 || req.RepositoryRevision <= 0 ||
			!validPrefixedID(req.RepositoryID, "repo:") || (req.Action != "disable" && req.Action != "enable") {
			return nil, errInvalidInput()
		}
		var wtPtr *model.WorktreeID
		if req.WorktreeID != nil {
			if !validPrefixedID(*req.WorktreeID, "wt:") || req.Action == "disable" {
				return nil, errInvalidInput()
			}
			w := model.WorktreeID(*req.WorktreeID)
			wtPtr = &w
		}
		res, err := s.ops.SetRepositoryAccess(ctx, ops.RepoAccessRequest{
			RequestID: model.RequestID(req.RequestID), ExpectedFrontier: uint64(req.Frontier),
			RepositoryID: model.RepositoryID(req.RepositoryID), ExpectedRepositoryRevision: uint32(req.RepositoryRevision),
			Action: ipc.RepositoryAccessAction(req.Action), WorktreeID: wtPtr, Actor: "web_user",
		})
		if err != nil {
			return nil, err
		}
		return mergeActionResult(req.RequestID, res), nil
	})
}

func (s *Server) handleForgetObject(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID                  string            `json:"request_id"`
		Frontier                   flexUint64        `json:"frontier"`
		Target                     forgetTargetInput `json:"target"`
		ExpectedRevisionIDs        []string          `json:"expected_revision_ids"`
		ExpectedDeletionGeneration int64             `json:"expected_deletion_generation"`
	}](raw)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	return runUncertainWrite(req.RequestID, func() (any, error) {
		target, err := req.Target.toModel()
		if err != nil {
			return nil, err
		}
		if !validUUID7(req.RequestID) || req.Frontier == 0 || req.ExpectedDeletionGeneration <= 0 ||
			len(req.ExpectedRevisionIDs) == 0 || len(req.ExpectedRevisionIDs) > 256 {
			return nil, errInvalidInput()
		}
		revs := make([]model.RevisionID, len(req.ExpectedRevisionIDs))
		for i, rv := range req.ExpectedRevisionIDs {
			if !validUUID7(rv) {
				return nil, errInvalidInput()
			}
			revs[i] = model.RevisionID(rv)
		}
		res, err := s.ops.ForgetObject(ctx, ops.ForgetObjectRequest{
			RequestID: model.RequestID(req.RequestID), ExpectedFrontier: uint64(req.Frontier),
			Target: target, ExpectedRevisionIDs: revs,
			ExpectedDeletionGeneration: uint64(req.ExpectedDeletionGeneration), Actor: "web_user",
		})
		if err != nil {
			return nil, err
		}
		return mergeActionResult(req.RequestID, res), nil
	})
}

func (s *Server) handleWakeMemory(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID string            `json:"request_id"`
		Frontier  flexUint64        `json:"frontier"`
		Target    forgetTargetInput `json:"target"`
	}](raw)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	return runUncertainWrite(req.RequestID, func() (any, error) {
		target, err := req.Target.toModel()
		if err != nil {
			return nil, err
		}
		if !validUUID7(req.RequestID) || (target.Kind != model.ProposalTargetAtom && target.Kind != model.ProposalTargetProcedure) {
			return nil, errInvalidInput()
		}
		res, err := s.ops.WakeMemory(ctx, ops.WakeMemoryRequest{
			RequestID: model.RequestID(req.RequestID), ExpectedFrontier: uint64(req.Frontier),
			Target: target, Actor: "web_user",
		})
		if err != nil {
			return nil, err
		}
		return mergeActionResult(req.RequestID, res), nil
	})
}

func (s *Server) handlePurgeRepository(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID                  string     `json:"request_id"`
		Frontier                   flexUint64 `json:"frontier"`
		RepositoryID               string     `json:"repository_id"`
		RepositoryConfirmation     string     `json:"repository_confirmation"`
		RepositoryRevision         int64      `json:"repository_revision"`
		ExpectedDeletionGeneration int64      `json:"expected_deletion_generation"`
	}](raw)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	return runUncertainWrite(req.RequestID, func() (any, error) {
		if !validUUID7(req.RequestID) || req.Frontier == 0 || req.RepositoryRevision <= 0 ||
			req.ExpectedDeletionGeneration <= 0 || !validPrefixedID(req.RepositoryID, "repo:") ||
			req.RepositoryConfirmation != req.RepositoryID {
			return nil, errInvalidInput()
		}
		res, err := s.ops.PurgeRepository(ctx, ops.PurgeRepositoryRequest{
			RequestID: model.RequestID(req.RequestID), ExpectedFrontier: uint64(req.Frontier),
			RepositoryID: model.RepositoryID(req.RepositoryID), RepositoryConfirmation: req.RepositoryConfirmation,
			ExpectedRepositoryRevision: uint32(req.RepositoryRevision),
			ExpectedDeletionGeneration: uint64(req.ExpectedDeletionGeneration), Actor: "web_user",
		})
		if err != nil {
			return nil, err
		}
		return mergeActionResult(req.RequestID, res), nil
	})
}

func (s *Server) handleMaintenanceJob(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID   string     `json:"request_id"`
		Frontier    flexUint64 `json:"frontier"`
		JobKind     string     `json:"job_kind"`
		BackupJobID *string    `json:"backup_job_id,omitempty"`
	}](raw)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	return runUncertainWrite(req.RequestID, func() (any, error) {
		if !validUUID7(req.RequestID) || req.Frontier == 0 ||
			(req.JobKind != "create_backup" && req.JobKind != "verify_backup" && req.JobKind != "collect_garbage") {
			return nil, errInvalidInput()
		}
		var backupJobPtr *model.JobID
		if req.BackupJobID != nil {
			if !validUUID7(*req.BackupJobID) {
				return nil, errInvalidInput()
			}
			j := model.JobID(*req.BackupJobID)
			backupJobPtr = &j
		}
		if (req.JobKind == "verify_backup") != (backupJobPtr != nil) {
			return nil, errInvalidInput()
		}
		res, err := s.ops.EnqueueMaintenanceJob(ctx, ops.MaintenanceJobRequest{
			RequestID: model.RequestID(req.RequestID), ExpectedFrontier: uint64(req.Frontier),
			JobKind: ops.MaintenanceJobKind(req.JobKind), BackupJobID: backupJobPtr, Actor: "web_user",
		})
		if err != nil {
			return nil, err
		}
		out := mergeActionResult(req.RequestID, res)
		out["job_kind"] = req.JobKind
		return out, nil
	})
}

func (s *Server) handleConfigPrecheck(raw []byte) (any, error) {
	req, err := decodeStrictStruct[struct {
		Source *string `json:"source"`
	}](raw)
	if err != nil || req.Source == nil {
		return nil, errInvalidInput()
	}
	src := *req.Source
	if len(src) > config.MaxEditableConfigBytes {
		return map[string]any{"valid": false, "error": "配置草稿超过 128 KiB 限制", "authoritative": false}, nil
	}
	var parsed map[string]any
	if err := toml.Unmarshal([]byte(src), &parsed); err != nil {
		return map[string]any{"valid": false, "error": fmt.Sprintf("TOML 语法错误（非权威预检）: %v", err), "authoritative": false}, nil
	}
	if v, ok := parsed["config_version"].(int64); !ok || v != 1 {
		return map[string]any{"valid": false, "error": "config_version 必须为 1（仍须由 Native 最终裁决）", "authoritative": false}, nil
	}
	if _, err := config.ParseTOML(src); err != nil {
		return map[string]any{"valid": false, "error": fmt.Sprintf("配置校验错误（非权威预检）: %v", err), "authoritative": false}, nil
	}
	return map[string]any{"valid": true, "error": nil, "authoritative": false}, nil
}

func (s *Server) finishConfigReload(
	ctx context.Context,
	reqID string,
	run func() (string, [32]byte, *[32]byte, error),
) (int, any) {
	return runUncertainWrite(reqID, func() (any, error) {
		outcome, activeHash, pendingHash, err := run()
		if err != nil {
			return nil, err
		}
		var pendingOut any
		if pendingHash != nil {
			pendingOut = hex.EncodeToString(pendingHash[:])
		}
		doc := s.readConfigDocument(ctx)
		fileHash, docSrc := "", ""
		if doc != nil {
			fileHash, docSrc = doc.FileHash, doc.Source
		}
		return map[string]any{
			"request_id": reqID, "outcome": outcome,
			"active_hash": hex.EncodeToString(activeHash[:]), "pending_hash": pendingOut,
			"file_hash": fileHash, "source": docSrc,
		}, nil
	})
}

func (s *Server) handleConfigWrite(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID        string  `json:"request_id"`
		Source           *string `json:"source"`
		ExpectedFileHash string  `json:"expected_file_hash"`
	}](raw)
	if err != nil || req.Source == nil || !validUUID7(req.RequestID) ||
		len(*req.Source) > config.MaxEditableConfigBytes || !validHex64(req.ExpectedFileHash) {
		return mapUncertainWriteError(errInvalidInput(), req.RequestID)
	}
	src := *req.Source
	return s.finishConfigReload(ctx, req.RequestID, func() (string, [32]byte, *[32]byte, error) {
		if s.configWriteOptimistic != nil {
			res, err := s.configWriteOptimistic(ctx, req.RequestID, src, req.ExpectedFileHash)
			if err != nil {
				return "", [32]byte{}, nil, err
			}
			return string(res.Outcome), res.ActiveHash, res.PendingHash, nil
		}
		if s.cfgMgr != nil {
			res, err := s.cfgMgr.WriteOptimisticWithSource(ctx, src, req.ExpectedFileHash, config.ReloadSourceWeb, req.RequestID)
			if err != nil {
				return "", [32]byte{}, nil, err
			}
			return string(res.Outcome), res.ActiveHash, res.PendingHash, nil
		}
		return "", [32]byte{}, nil, model.NewError(model.ErrorInternal, "config manager not wired")
	})
}

func (s *Server) handleConfigReload(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RequestID string `json:"request_id"`
	}](raw)
	if err != nil || !validUUID7(req.RequestID) {
		return mapUncertainWriteError(errInvalidInput(), req.RequestID)
	}
	return s.finishConfigReload(ctx, req.RequestID, func() (string, [32]byte, *[32]byte, error) {
		if s.configReload != nil {
			res, err := s.configReload(ctx, req.RequestID)
			if err != nil {
				return "", [32]byte{}, nil, err
			}
			return string(res.Outcome), res.ActiveHash, res.PendingHash, nil
		}
		if s.cfgMgr != nil {
			res, err := s.cfgMgr.ReloadWithRequestID(ctx, config.ReloadSourceWeb, req.RequestID)
			if err != nil {
				return "", [32]byte{}, nil, err
			}
			return string(res.Outcome), res.ActiveHash, res.PendingHash, nil
		}
		return "", [32]byte{}, nil, model.NewError(model.ErrorInternal, "config manager not wired")
	})
}

func (s *Server) handleExport(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[struct {
		Selections []struct {
			ObjectRef           string  `json:"object_ref"`
			ExpectedRevisionRef *string `json:"expected_revision_ref,omitempty"`
		} `json:"selections"`
	}](raw)
	if err != nil || len(req.Selections) == 0 || len(req.Selections) > ops.MaxExportSelections {
		return nil, errInvalidInput()
	}
	sels := make([]ipc.HumanExportSelection, 0, len(req.Selections))
	for _, item := range req.Selections {
		if !validBoundedText(item.ObjectRef, 512) {
			return nil, errInvalidInput()
		}
		if item.ExpectedRevisionRef != nil && !validBoundedText(*item.ExpectedRevisionRef, 512) {
			return nil, errInvalidInput()
		}
		sels = append(sels, ipc.HumanExportSelection{
			ObjectRef: item.ObjectRef, ExpectedRevisionRef: item.ExpectedRevisionRef,
		})
	}
	res, err := s.ops.ExportForWeb(ctx, sels)
	if err != nil {
		return nil, err
	}
	res.Result.Path = nil
	return map[string]any{
		"status": string(res.Result.Status), "export_id": res.Result.ExportID,
		"frontier":     strconv.FormatUint(res.Result.Frontier, 10),
		"object_count": res.Result.ObjectCount, "total_bytes": res.Result.TotalBytes,
		"reason": res.Result.Reason, "files": res.Files,
	}, nil
}

func (s *Server) handleTriggerDeepDream(ctx context.Context, raw []byte) (int, any) {
	req, err := decodeStrictStruct[struct {
		RepositoryID *string `json:"repository_id,omitempty"`
	}](raw)
	if err != nil {
		return mapUncertainWriteError(err, nil)
	}
	return runUncertainWrite(nil, func() (any, error) {
		var repoPtr *model.RepositoryID
		if req.RepositoryID != nil {
			if !validPrefixedID(*req.RepositoryID, "repo:") {
				return nil, errInvalidInput()
			}
			rid := model.RepositoryID(*req.RepositoryID)
			repoPtr = &rid
		}
		if s.triggerDeepDream == nil {
			return nil, model.NewError(model.ErrorInternal, "deep dream handler not wired")
		}
		res, err := s.triggerDeepDream(ctx, repoPtr)
		if err != nil {
			return nil, err
		}
		if res == nil {
			return map[string]any{"status": "unknown", "request_id": nil}, nil
		}
		jobIDs := make([]string, len(res.QueuedJobIDs))
		for i, j := range res.QueuedJobIDs {
			jobIDs[i] = j.String()
		}
		return map[string]any{
			"status": string(res.Status), "queued_job_ids": jobIDs,
			"skipped_repositories": res.SkippedRepositories,
		}, nil
	})
}
