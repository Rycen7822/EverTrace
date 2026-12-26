package governance

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type revWorkAnnotationChoice string

const (
	revWorkChoiceRoot     revWorkAnnotationChoice = "root"
	revWorkChoiceContinue revWorkAnnotationChoice = "continue"
	revWorkChoiceSwitch   revWorkAnnotationChoice = "switch"
	revWorkChoiceFork     revWorkAnnotationChoice = "fork"
)

type revWorkstreamDecl struct {
	WorkstreamID              model.WorkstreamID   `json:"workstream_id"`
	ExpectedRevision          *model.RevisionID    `json:"expected_revision"`
	ParentWorkstreamID        *model.WorkstreamID  `json:"parent_workstream_id"`
	Goal                      *string              `json:"goal"`
	TargetFamily              *string              `json:"target_family"`
	HypothesisOrFailureFamily *string              `json:"hypothesis_or_failure_family"`
	AcceptanceBoundary        *string              `json:"acceptance_boundary"`
	PhaseContract             *model.PhaseContract `json:"phase_contract"`
}

type revWorkAnnotationDecl struct {
	Kind                 string                  `json:"kind"`
	Choice               revWorkAnnotationChoice `json:"choice"`
	TaskID               model.TaskID            `json:"task_id"`
	ExpectedTaskRevision *model.RevisionID       `json:"expected_task_revision"`
	FromTaskID           *model.TaskID           `json:"from_task_id"`
	Goal                 string                  `json:"goal"`
	Workstream           *revWorkstreamDecl      `json:"workstream"`
}

func (d *revWorkAnnotationDecl) protectFields(key *security.DeviceKey) {
	protectStr := func(s *string) {
		if s == nil {
			return
		}
		res := security.Protect([]byte(*s), key)
		*s = string(res.Protected)
	}
	protectStr(&d.Goal)
	if d.Workstream != nil {
		protectStr(d.Workstream.Goal)
		protectStr(d.Workstream.TargetFamily)
		protectStr(d.Workstream.HypothesisOrFailureFamily)
		protectStr(d.Workstream.AcceptanceBoundary)
		if d.Workstream.PhaseContract != nil {
			pc := d.Workstream.PhaseContract
			protectStr(&pc.LocalGoal)
			protectStr(&pc.PhaseLabel)
			protectStr(&pc.AcceptanceBoundary)
			protectStr(&pc.ExpectedStateTransition)
			for i := range pc.PrimaryTargets {
				protectStr(&pc.PrimaryTargets[i])
			}
			for i := range pc.EntryConditions {
				protectStr(&pc.EntryConditions[i])
			}
		}
	}
}

type revWorkAnnotationAuditPayload struct {
	TaskID               string   `json:"task_id,omitempty"`
	TaskRevisionID       string   `json:"task_revision_id"`
	TaskGoal             string   `json:"task_goal,omitempty"`
	WorkstreamID         string   `json:"workstream_id,omitempty"`
	WorkstreamRevisionID string   `json:"workstream_revision_id,omitempty"`
	WorkstreamPayload    string   `json:"workstream_payload,omitempty"`
	ObservationID        string   `json:"observation_id"`
	Outcome              string   `json:"outcome"`
	MissingStream        []string `json:"missing_stream,omitempty"`
	RequestDigest        string   `json:"request_digest,omitempty"`
}

func revBuildWorkAnnotationOutcome(saved revWorkAnnotationAuditPayload, auditID string) *MCPActionOutcome {
	task := &store.Task{
		TaskID:        saved.TaskID,
		RevisionID:    saved.TaskRevisionID,
		CanonicalGoal: saved.TaskGoal,
	}
	var ws *store.Workstream
	if saved.WorkstreamID != "" {
		ws = &store.Workstream{
			WorkstreamID: saved.WorkstreamID,
			RevisionID:   saved.WorkstreamRevisionID,
			TaskID:       saved.TaskID,
			PayloadJSON:  saved.WorkstreamPayload,
		}
	}
	out := revWorkResultOutcome(task, ws, saved.MissingStream, saved.Outcome)
	out.ObservationRef = saved.ObservationID
	out.AuditRef = auditID
	return out
}

func (s *ReviewService) revHandleWorkAnnotation(ctx context.Context, req MCPAddRequest) (*MCPActionOutcome, error) {
	const workScope = "explicit_work_evidence"
	invalidWA := func(reason string) *MCPActionOutcome {
		return revMCPErrorOutcome("invalid_input", workScope, reason)
	}
	if !req.ExactClaim || req.SessionID == "" {
		return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
	}

	var decl revWorkAnnotationDecl
	if err := codec.UnmarshalStrict([]byte(req.Input), &decl); err != nil {
		return invalidWA("invalid_work_annotation"), nil
	}
	if decl.Kind != "work_annotation" || strings.TrimSpace(decl.Goal) == "" {
		return invalidWA("invalid_work_annotation"), nil
	}
	switch decl.Choice {
	case revWorkChoiceRoot, revWorkChoiceContinue, revWorkChoiceSwitch, revWorkChoiceFork:
	default:
		return invalidWA("invalid_work_annotation"), nil
	}
	if err := decl.TaskID.Validate(); err != nil {
		return invalidWA("invalid_new_task_target"), nil
	}
	decl.protectFields(s.deviceKey)

	if decl.Choice == revWorkChoiceFork && (decl.Workstream == nil || decl.Workstream.ParentWorkstreamID == nil) {
		return invalidWA("fork_requires_parent_workstream"), nil
	}

	missingStream := revMissingStreamFields(decl.Workstream)
	if len(req.Refs) == 0 {
		return invalidWA("source_refs_unavailable"), nil
	}

	protected := security.Protect([]byte(req.Input), s.deviceKey)
	reqDigest, err := revAuthoringRequestDigest(struct {
		Action       string                    `json:"action"`
		SessionID    string                    `json:"session_id"`
		RepositoryID *string                   `json:"repository_id"`
		WorktreeID   *string                   `json:"worktree_id"`
		Refs         codec.NonNilSlice[string] `json:"refs"`
		Decl         revWorkAnnotationDecl     `json:"decl"`
	}{
		Action:       "work_annotation",
		SessionID:    req.SessionID,
		RepositoryID: revOptIDStr(req.RepositoryID),
		WorktreeID:   revOptIDStr(req.WorktreeID),
		Refs:         revNormalizeStrings(revProtectStrings(req.Refs, s.deviceKey)),
		Decl:         decl,
	})
	if err != nil {
		return nil, err
	}

	return s.revWithMCPActionTx(ctx, func(tx *store.Tx) (*MCPActionOutcome, error) {
		if ok, err := s.revCanAccessRepoWorktreeTx(
			ctx, tx, revOptIDStr(req.RepositoryID), revOptIDStr(req.WorktreeID),
		); err != nil {
			return nil, err
		} else if !ok {
			return revMCPErrorOutcome("untrusted", workScope, "repository_read_restricted"), nil
		}

		roots, rootStatus, err := s.revValidateWorkRootRefsTx(ctx, tx, req.SessionID, req.Refs)
		if err != nil {
			return nil, err
		}
		switch rootStatus {
		case revWorkRootDenied:
			return revMCPErrorOutcome("untrusted", workScope, "repository_read_restricted"), nil
		case revWorkRootInvalid:
			return invalidWA("source_refs_unavailable"), nil
		}

		curTask, taskErr := tx.GetCurrentTask(decl.TaskID.String())
		if taskErr != nil && !errors.Is(taskErr, store.ErrNotFound) {
			return nil, taskErr
		}
		if curTask != nil {
			if ok, err := s.revCanAccessWorkTaskTx(ctx, tx, curTask); err != nil {
				return nil, err
			} else if !ok {
				return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
			}
		}

		var curStream *store.Workstream
		if decl.Workstream != nil {
			if err := decl.Workstream.WorkstreamID.Validate(); err != nil {
				return invalidWA("invalid_workstream_target"), nil
			}
			curStream, err = revGetCurrentWorkstream(tx, decl.Workstream.WorkstreamID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			if curStream != nil {
				if ok, err := s.revCanAccessRepoWorktreeTx(ctx, tx, curStream.RepositoryID, curStream.WorktreeID); err != nil {
					return nil, err
				} else if !ok {
					return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
				}
			}
		}
		if decl.FromTaskID != nil {
			if fromTask, fErr := tx.GetCurrentTask(decl.FromTaskID.String()); fErr == nil {
				if ok, err := s.revCanAccessWorkTaskTx(ctx, tx, fromTask); err != nil {
					return nil, err
				} else if !ok {
					return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
				}
			} else if !errors.Is(fErr, store.ErrNotFound) {
				return nil, fErr
			}
		}

		if ev, err := revFindAuditByRequestID(tx, req.RequestID.String()); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		} else if ev != nil {
			var saved revWorkAnnotationAuditPayload
			if ev.Action == "work_annotation" &&
				codec.UnmarshalStrict([]byte(ev.PayloadJSON), &saved) == nil &&
				saved.RequestDigest != "" && saved.RequestDigest == reqDigest {
				replayed := revBuildWorkAnnotationOutcome(saved, ev.AuditID)
				return nil, &revMCPNoopRollback{out: replayed}
			}
			return revMCPErrorOutcome("conflict", workScope, "idempotency_conflict"), nil
		}

		if decl.FromTaskID != nil && decl.Choice != revWorkChoiceContinue {
			return invalidWA("unexpected_continuation_source"), nil
		}
		if curTask != nil {
			if curTask.Lifecycle == "completed" || curTask.Lifecycle == "abandoned" || curTask.Lifecycle == "merged" {
				return revWorkConflictOutcome(curTask, curStream), nil
			}
			goalSame := curTask.CanonicalGoal == decl.Goal
			streamUnchanged := decl.Workstream == nil ||
				(len(missingStream) == 0 && curStream != nil &&
					curStream.TaskID == curTask.TaskID &&
					revWorkstreamMatches(curStream, decl.Workstream))
			if goalSame && streamUnchanged {
				return nil, &revMCPNoopRollback{
					out: revWorkResultOutcome(curTask, curStream, missingStream, "no_delta"),
				}
			}
			if decl.Choice == revWorkChoiceSwitch ||
				(decl.Choice == revWorkChoiceFork && !goalSame) ||
				((!goalSame || len(missingStream) == 0) &&
					(decl.ExpectedTaskRevision == nil || curTask.RevisionID != decl.ExpectedTaskRevision.String())) {
				return revWorkConflictOutcome(curTask, curStream), nil
			}
		} else {
			if decl.ExpectedTaskRevision != nil || decl.Choice == revWorkChoiceSwitch || decl.Choice == revWorkChoiceFork {
				return invalidWA("invalid_new_task_target"), nil
			}
			if decl.Choice == revWorkChoiceContinue {
				if decl.FromTaskID == nil {
					return invalidWA("continuation_source_missing"), nil
				}
				srcTask, sErr := tx.GetCurrentTask(decl.FromTaskID.String())
				if sErr != nil {
					return invalidWA("continuation_source_missing"), nil
				}
				if (srcTask.Lifecycle != "completed" && srcTask.Lifecycle != "abandoned") || srcTask.CanonicalGoal != decl.Goal {
					return invalidWA("continuation_not_established"), nil
				}
			}
		}

		targetTaskID := decl.TaskID.String()
		if len(missingStream) == 0 && decl.Workstream != nil {
			wsDecl := decl.Workstream
			if curStream != nil && curStream.TaskID != targetTaskID {
				return invalidWA("invalid_workstream_target"), nil
			}
			if wsDecl.ParentWorkstreamID != nil {
				parentWS, pErr := revGetCurrentWorkstream(tx, *wsDecl.ParentWorkstreamID)
				if pErr != nil || parentWS.TaskID != targetTaskID {
					return invalidWA("invalid_workstream_target"), nil
				}
				if ok, err := s.revCanAccessRepoWorktreeTx(ctx, tx, parentWS.RepositoryID, parentWS.WorktreeID); err != nil {
					return nil, err
				} else if !ok {
					return revMCPErrorOutcome("scope_unresolved", workScope, "scope_unresolved"), nil
				}
			}
			var prevRevStr string
			if curStream != nil {
				prevRevStr = curStream.RevisionID
			}
			var expRevStr string
			if wsDecl.ExpectedRevision != nil {
				expRevStr = wsDecl.ExpectedRevision.String()
			}
			if prevRevStr != expRevStr {
				if curTask != nil {
					return revWorkConflictOutcome(curTask, curStream), nil
				}
				return invalidWA("invalid_workstream_target"), nil
			}
			if err := wsDecl.PhaseContract.Validate(); err != nil {
				return invalidWA("invalid_workstream"), nil
			}
		}

		nowUS := s.revNowUS()
		obsID, _, _, err := revCaptureMCPObservationTx(tx, req, nil, protected, nowUS)
		if err != nil {
			return nil, err
		}

		var savedTask store.Task
		mutated := false
		if curTask == nil {
			taskRev := model.NewRevisionID()
			var contStr *string
			if decl.FromTaskID != nil {
				s := decl.FromTaskID.String()
				contStr = &s
			}
			payloadBytes, _ := codec.MarshalCanonical(map[string]any{
				"task_id":                 decl.TaskID.String(),
				"revision_id":             taskRev.String(),
				"canonical_goal":          decl.Goal,
				"request_root_refs":       roots,
				"continuation_of_task_id": contStr,
				"identity_confidence":     "provisional",
				"lifecycle":               "active",
				"annotation_ref":          obsID.String(),
			})
			savedTask = store.Task{
				RevisionID:    taskRev.String(),
				TaskID:        decl.TaskID.String(),
				IsCurrent:     true,
				Lifecycle:     "active",
				CanonicalGoal: decl.Goal,
				CreatedAtUS:   nowUS,
				OccurredAtUS:  nowUS,
				IngestedAtUS:  nowUS,
				PayloadJSON:   string(payloadBytes),
			}
			if err := tx.UpsertTask(savedTask); err != nil {
				return nil, err
			}
			mutated = true
		} else if curTask.CanonicalGoal != decl.Goal {
			taskRev := model.NewRevisionID()
			payloadBytes, _ := codec.MarshalCanonical(map[string]any{
				"task_id":                 curTask.TaskID,
				"revision_id":             taskRev.String(),
				"predecessor_revision_id": curTask.RevisionID,
				"canonical_goal":          decl.Goal,
				"request_root_refs":       roots,
				"identity_confidence":     "provisional",
				"lifecycle":               curTask.Lifecycle,
				"annotation_ref":          obsID.String(),
			})
			savedTask = *curTask
			savedTask.RevisionID = taskRev.String()
			savedTask.CanonicalGoal = decl.Goal
			savedTask.OccurredAtUS = nowUS
			savedTask.PayloadJSON = string(payloadBytes)
			if err := tx.UpsertTask(savedTask); err != nil {
				return nil, err
			}
			mutated = true
		} else {
			savedTask = *curTask
		}

		var savedStream *store.Workstream
		if len(missingStream) == 0 && decl.Workstream != nil {
			wsDecl := decl.Workstream
			wsRev := model.NewRevisionID()
			wsPayloadBytes, _ := codec.MarshalCanonical(map[string]any{
				"workstream_id":                wsDecl.WorkstreamID.String(),
				"revision_id":                  wsRev.String(),
				"task_id":                      savedTask.TaskID,
				"parent_workstream_id":         wsDecl.ParentWorkstreamID,
				"goal":                         *wsDecl.Goal,
				"target_family":                *wsDecl.TargetFamily,
				"hypothesis_or_failure_family": *wsDecl.HypothesisOrFailureFamily,
				"acceptance_boundary":          *wsDecl.AcceptanceBoundary,
				"phase_contract":               wsDecl.PhaseContract,
				"annotation_ref":               obsID.String(),
			})
			wsRow := store.Workstream{
				RevisionID:   wsRev.String(),
				WorkstreamID: wsDecl.WorkstreamID.String(),
				IsCurrent:    true,
				TaskID:       savedTask.TaskID,
				RepositoryID: revOptIDStr(req.RepositoryID),
				WorktreeID:   revOptIDStr(req.WorktreeID),
				Status:       "active",
				PayloadJSON:  string(wsPayloadBytes),
			}
			if err := tx.UpsertWorkstream(wsRow); err != nil {
				return nil, err
			}
			savedStream = &wsRow
			mutated = true
		}

		outcomeLabel := "annotation_only"
		if mutated {
			outcomeLabel = "recorded_agent_claim"
		}
		auditPayload := revWorkAnnotationAuditPayload{
			TaskID:         savedTask.TaskID,
			TaskRevisionID: savedTask.RevisionID,
			TaskGoal:       savedTask.CanonicalGoal,
			ObservationID:  obsID.String(),
			Outcome:        outcomeLabel,
			MissingStream:  slices.Clone(missingStream),
			RequestDigest:  reqDigest,
		}
		if savedStream != nil {
			auditPayload.WorkstreamID = savedStream.WorkstreamID
			auditPayload.WorkstreamRevisionID = savedStream.RevisionID
			auditPayload.WorkstreamPayload = savedStream.PayloadJSON
		}
		auditID, _, err := revRecordAudit(
			tx, req.RequestID.String(), "mcp_client", "work_annotation",
			"task", savedTask.TaskID, nil, nowUS, auditPayload,
		)
		if err != nil {
			return nil, err
		}
		return revBuildWorkAnnotationOutcome(auditPayload, auditID), nil
	})
}

func revMissingStreamFields(ws *revWorkstreamDecl) []string {
	if ws == nil {
		return []string{"missing_workstream_declaration"}
	}
	var out []string
	if ws.Goal == nil {
		out = append(out, "missing_workstream_goal")
	}
	if ws.TargetFamily == nil {
		out = append(out, "missing_target_family")
	}
	if ws.HypothesisOrFailureFamily == nil {
		out = append(out, "missing_hypothesis_or_failure_family")
	}
	if ws.AcceptanceBoundary == nil {
		out = append(out, "missing_acceptance_boundary")
	}
	if ws.PhaseContract == nil {
		out = append(out, "missing_phase_contract")
	}
	return out
}

func revGetCurrentWorkstream(r store.Reader, wsID model.WorkstreamID) (*store.Workstream, error) {
	ws, err := govQueryRow(r.Conn(), `
		SELECT revision_id, workstream_id, is_current, task_id, repository_id, worktree_id, lifecycle_status, updated_seq, payload_json
		FROM work_episodes WHERE episode_id = ? AND is_current = 1 AND boundary_status = 'workstream'
	`, func(stmt *sqlite3.Stmt) (store.Workstream, error) {
		return store.Workstream{
			RevisionID:   stmt.ColumnText(0),
			WorkstreamID: stmt.ColumnText(1),
			IsCurrent:    stmt.ColumnInt64(2) != 0,
			TaskID:       stmt.ColumnText(3),
			RepositoryID: govNullText(stmt, 4),
			WorktreeID:   govNullText(stmt, 5),
			Status:       stmt.ColumnText(6),
			UpdatedSeq:   stmt.ColumnInt64(7),
			PayloadJSON:  stmt.ColumnText(8),
		}, nil
	}, wsID.String())
	if err != nil {
		return nil, err
	}
	return &ws, nil
}

func revWorkstreamMatches(ws *store.Workstream, decl *revWorkstreamDecl) bool {
	if ws.Status == "completed" || ws.Status == "abandoned" {
		return false
	}
	var saved struct {
		Goal                      string               `json:"goal"`
		TargetFamily              string               `json:"target_family"`
		HypothesisOrFailureFamily string               `json:"hypothesis_or_failure_family"`
		AcceptanceBoundary        string               `json:"acceptance_boundary"`
		PhaseContract             *model.PhaseContract `json:"phase_contract"`
	}
	if err := json.Unmarshal([]byte(ws.PayloadJSON), &saved); err != nil {
		return false
	}
	return decl.Goal != nil && saved.Goal == *decl.Goal &&
		decl.TargetFamily != nil && saved.TargetFamily == *decl.TargetFamily &&
		decl.HypothesisOrFailureFamily != nil && saved.HypothesisOrFailureFamily == *decl.HypothesisOrFailureFamily &&
		decl.AcceptanceBoundary != nil && saved.AcceptanceBoundary == *decl.AcceptanceBoundary &&
		decl.PhaseContract != nil && saved.PhaseContract != nil && saved.PhaseContract.Equal(*decl.PhaseContract)
}

type revWorkRootStatus uint8

const (
	revWorkRootOK revWorkRootStatus = iota
	revWorkRootInvalid
	revWorkRootDenied
)

func (s *ReviewService) revCanAccessRepoWorktreeTx(
	ctx context.Context,
	r store.Reader,
	repoIDStr, wtIDStr *string,
) (bool, error) {
	var resolvedRepo *model.RepositoryID
	if repoIDStr != nil && *repoIDStr != "" {
		rid, err := model.ParseRepositoryID(*repoIDStr)
		if err != nil {
			return false, nil
		}
		ok, err := s.revCanAccessScope(ctx, r, model.RepositoryScope(rid))
		if err != nil || !ok {
			return ok, err
		}
		resolvedRepo = &rid
	}
	if wtIDStr != nil && *wtIDStr != "" {
		wid, err := model.ParseWorktreeID(*wtIDStr)
		if err != nil {
			return false, nil
		}
		if resolvedRepo != nil {
			ok, err := s.revCanAccessScope(ctx, r, model.WorktreeScope(*resolvedRepo, wid))
			if err != nil || !ok {
				return ok, err
			}
		}
		wtReposByID, err := store.ResolveWorktreeReposBatch(ctx, r, []string{wid.String()})
		if err != nil {
			return false, err
		}
		wtRepos := wtReposByID[wid.String()]
		if resolvedRepo == nil && len(wtRepos) == 0 {
			return false, nil
		}
		for _, rs := range wtRepos {
			rid, err := model.ParseRepositoryID(rs)
			if err != nil {
				return false, nil
			}
			if ok, err := s.revCanAccessScope(ctx, r, model.RepositoryScope(rid)); err != nil || !ok {
				return ok, err
			}
			if ok, err := s.revCanAccessScope(ctx, r, model.WorktreeScope(rid, wid)); err != nil || !ok {
				return ok, err
			}
		}
	}
	return true, nil
}

func (s *ReviewService) revCanAccessWorkTaskTx(
	ctx context.Context,
	r store.Reader,
	task *store.Task,
) (bool, error) {
	if task == nil {
		return true, nil
	}
	tid, err := model.ParseTaskID(task.TaskID)
	if err != nil {
		return false, nil
	}
	if ok, err := s.revCanAccessScope(ctx, r, model.TaskScope(tid)); err != nil || !ok {
		return ok, err
	}

	closures, err := store.ResolveTaskScopeClosures(ctx, r, []string{task.TaskID})
	if err != nil {
		return false, err
	}
	cl := closures[task.TaskID]
	if len(cl.StrictUnresolvedWorktrees) > 0 {
		return false, nil
	}
	for _, rs := range cl.Repos {
		rid, parseErr := model.ParseRepositoryID(rs)
		if parseErr != nil {
			return false, nil
		}
		if ok, err := s.revCanAccessScope(ctx, r, model.RepositoryScope(rid)); err != nil || !ok {
			return ok, err
		}
	}
	if len(cl.Worktrees) > 0 {
		wtReposByID, err := store.ResolveWorktreeReposBatch(ctx, r, cl.Worktrees)
		if err != nil {
			return false, err
		}
		for _, ws := range cl.Worktrees {
			wid, parseErr := model.ParseWorktreeID(ws)
			if parseErr != nil {
				return false, nil
			}
			wtRepos := wtReposByID[ws]
			if len(wtRepos) == 0 {
				wtScope := model.Scope{Kind: model.ScopeWorktree, WorktreeID: wid}
				if ok, err := s.revCanAccessScope(ctx, r, wtScope); err != nil || !ok {
					return ok, err
				}
				continue
			}
			for _, rs := range wtRepos {
				rid, parseErr := model.ParseRepositoryID(rs)
				if parseErr != nil {
					return false, nil
				}
				if ok, err := s.revCanAccessScope(ctx, r, model.RepositoryScope(rid)); err != nil || !ok {
					return ok, err
				}
				if ok, err := s.revCanAccessScope(ctx, r, model.WorktreeScope(rid, wid)); err != nil || !ok {
					return ok, err
				}
			}
		}
	}

	type repoWtPair struct {
		repoID *string
		wtID   *string
	}
	taskPayloads, err := opsQueryStrings(r.Conn(), `SELECT payload_json FROM tasks WHERE task_id = ?`, task.TaskID)
	if err != nil {
		return false, err
	}
	for _, raw := range taskPayloads {
		var tp struct {
			RequestRootRefs []string `json:"request_root_refs"`
		}
		if json.Unmarshal([]byte(raw), &tp) != nil {
			continue
		}
		for _, ref := range tp.RequestRootRefs {
			row, rErr := govQueryRow(r.Conn(), `
				SELECT repository_id, worktree_id
				FROM source_records
				WHERE (source_observation_id = ? OR source_receipt_id = ?)
				  AND (suppression_ref_hash IS NULL OR NOT EXISTS (
				      SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = suppression_ref_hash
				  ))
				LIMIT 1
			`, func(stmt *sqlite3.Stmt) (repoWtPair, error) {
				return repoWtPair{
					repoID: govNullText(stmt, 0),
					wtID:   govNullText(stmt, 1),
				}, nil
			}, ref, ref)
			if errors.Is(rErr, store.ErrNotFound) {
				return false, nil
			}
			if rErr != nil {
				return false, rErr
			}
			if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, row.repoID, row.wtID); err != nil || !ok {
				return ok, err
			}
		}
	}
	return true, nil
}

func (s *ReviewService) revValidateWorkRootRefsTx(
	ctx context.Context,
	r store.Reader,
	sessionID string,
	refs []string,
) ([]string, revWorkRootStatus, error) {
	type refRow struct {
		obsID, sess string
		srcKind     model.EvidenceSourceKind
		obsRole     model.ObservationRole
		repoID      *string
		wtID        *string
	}
	roots := make([]string, 0, len(refs))
	for _, ref := range refs {
		row, err := govQueryRow(r.Conn(), `
			SELECT source_observation_id, source_session_ref, source_kind,
			       observation_role, repository_id, worktree_id
			FROM source_records
			WHERE (source_observation_id = ? OR source_receipt_id = ?)
			  AND (suppression_ref_hash IS NULL OR NOT EXISTS (
			      SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = suppression_ref_hash
			  ))
			LIMIT 1
		`, func(stmt *sqlite3.Stmt) (refRow, error) {
			return refRow{
				obsID:   stmt.ColumnText(0),
				sess:    stmt.ColumnText(1),
				srcKind: model.EvidenceSourceKind(stmt.ColumnText(2)),
				obsRole: model.ObservationRole(stmt.ColumnText(3)),
				repoID:  govNullText(stmt, 4),
				wtID:    govNullText(stmt, 5),
			}, nil
		}, ref, ref)
		if errors.Is(err, store.ErrNotFound) {
			return nil, revWorkRootInvalid, nil
		}
		if err != nil {
			return nil, revWorkRootInvalid, err
		}
		if row.sess != sessionID || !row.srcKind.IsHostHook() || row.obsRole != model.ObservationRoleMessage {
			return nil, revWorkRootInvalid, nil
		}
		if ok, err := s.revCanAccessRepoWorktreeTx(ctx, r, row.repoID, row.wtID); err != nil {
			return nil, revWorkRootInvalid, err
		} else if !ok {
			return nil, revWorkRootDenied, nil
		}
		roots = append(roots, row.obsID)
	}
	return revNormalizeStrings(roots), revWorkRootOK, nil
}

func revWorkResultOutcome(task *store.Task, ws *store.Workstream, warnings []string, outcome string) *MCPActionOutcome {
	w := append(slices.Clone(warnings), "agent_claim_plan_not_execution_or_authorization")
	tText, _ := codec.MarshalCanonical(map[string]any{
		"outcome":             outcome,
		"goal":                task.CanonicalGoal,
		"identity_confidence": "provisional",
	})
	items := []MCPActionOutcomeItem{
		{
			Kind:              "task",
			ObjectRef:         task.TaskID,
			ObjectRevisionRef: task.RevisionID,
			Scope:             task.TaskID,
			Authority:         "none",
			ContentTrust:      model.ContentTrustAgentClaim,
			Completeness:      "partial",
			Text:              string(tText),
		},
	}
	if ws != nil {
		items = append(items, MCPActionOutcomeItem{
			Kind:              "workstream",
			ObjectRef:         ws.WorkstreamID,
			ObjectRevisionRef: ws.RevisionID,
			Scope:             task.TaskID,
			Authority:         "none",
			ContentTrust:      model.ContentTrustAgentClaim,
			Completeness:      "partial",
			Text:              ws.PayloadJSON,
		})
	}
	return &MCPActionOutcome{
		Status:       "partial",
		Scope:        "explicit_work_evidence",
		Freshness:    "current",
		Completeness: "partial",
		Items:        items,
		Warnings:     w,
	}
}

func revWorkConflictOutcome(task *store.Task, ws *store.Workstream) *MCPActionOutcome {
	res := revWorkResultOutcome(task, ws, []string{"current_revision_conflict_retry_with_current_refs"}, "conflict")
	res.Status = "conflict"
	return res
}
