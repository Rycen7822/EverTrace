package procedure

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func (s *Service) FindPromotionCohorts(
	ctx context.Context,
	threshold uint32,
	occurredAtUS int64,
	target *model.RevisionID,
	limit int,
) ([]PromotionCohort, error) {
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	if err := ValidatePromotionThreshold(threshold); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	var selected []PromotionCohort
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		tasks, err := loadCurrentTasks(rx)
		if err != nil {
			return err
		}
		usages, err := loadCurrentOutcomeSupportedUsages(rx, target, MaxPromotionUsageScan)
		if err != nil {
			return err
		}
		groups := make(map[model.RevisionID][]model.ProcedureUsageRevision)
		for _, u := range usages {
			if u.CreatedAtUS > occurredAtUS {
				continue
			}
			if !IndependentTasks(tasks, []model.ProcedureUsageRevision{u}) {
				continue
			}
			groups[u.ProcedureRevisionID] = append(groups[u.ProcedureRevisionID], u)
		}

		revIDs := make([]model.RevisionID, 0, len(groups))
		for revID := range groups {
			revIDs = append(revIDs, revID)
		}
		slices.Sort(revIDs)

		for _, revID := range revIDs {
			allowed, err := promotionAllowed(rx, revID, occurredAtUS)
			if err != nil {
				return err
			}
			if !allowed {
				continue
			}
			cands := groups[revID]
			slices.SortFunc(cands, func(a, b model.ProcedureUsageRevision) int {
				if c := cmp.Compare(len(tasks[a.TaskID].RequestRootRefs), len(tasks[b.TaskID].RequestRootRefs)); c != 0 {
					return c
				}
				if c := cmp.Compare(a.TaskID, b.TaskID); c != 0 {
					return c
				}
				return cmp.Compare(a.UsageRevisionID, b.UsageRevisionID)
			})

			cohort := make([]model.ProcedureUsageRevision, 0, threshold)
			for _, u := range cands {
				cohort = append(cohort, u)
				if !IndependentTasks(tasks, cohort) {
					cohort = cohort[:len(cohort)-1]
				}
				if uint32(len(cohort)) == threshold {
					break
				}
			}
			if uint32(len(cohort)) == threshold {
				refs := make([]model.RevisionID, len(cohort))
				for i, u := range cohort {
					refs[i] = u.UsageRevisionID
				}
				selected = append(selected, PromotionCohort{
					ProcedureRevisionID: revID,
					UsageRevisionRefs:   refs,
				})
				if len(selected) == limit {
					break
				}
			}
		}
		return nil
	})
	return selected, err
}

func (s *Service) PromoteProcedureFromCohort(
	ctx context.Context,
	procRevID model.RevisionID,
	threshold uint32,
	usageRevRefs []model.RevisionID,
	nowUS int64,
) (*model.ProcedureStateEvent, error) {
	if s.store == nil || len(usageRevRefs) > int(MaxPromotionThreshold) {
		return nil, ErrInvalidInput
	}
	if err := ValidatePromotionThreshold(threshold); err != nil {
		return nil, err
	}
	now := s.nowUS(nowUS)

	var promoted *model.ProcedureStateEvent
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		procRow, err := loadProcedureByRevision(tx.ReadTx, procRevID.String())
		if err != nil {
			return err
		}
		if !procRow.IsCurrent {
			return ErrInvalidInput
		}
		tasks, err := loadCurrentTasks(tx.ReadTx)
		if err != nil {
			return err
		}
		cohort := make([]model.ProcedureUsageRevision, 0, len(usageRevRefs))
		for _, ref := range usageRevRefs {
			u, err := loadCurrentUsageByRevID(tx.ReadTx, ref.String())
			if err != nil {
				return ErrInvalidInput
			}
			if u.ProcedureRevisionID != procRevID ||
				u.Stage != model.UsageStageOutcome ||
				u.OutcomeSupported != model.ProcTruthTrue ||
				u.CreatedAtUS > now {
				return ErrInvalidInput
			}
			cohort = append(cohort, *u)
		}
		if !IndependentTasks(tasks, cohort) {
			return ErrInvalidInput
		}
		if uint32(len(cohort)) < threshold {
			return nil
		}
		allowed, err := promotionAllowed(tx.ReadTx, procRevID, now)
		if err != nil {
			return err
		}
		if !allowed {
			return nil
		}
		ev, err := commitPromotionTx(tx, procRow, cohort, now)
		if err != nil {
			return err
		}
		promoted = ev
		return nil
	})
	return promoted, err
}

func (s *Service) tryPromoteProcedureTx(
	tx *store.Tx,
	procRow *store.Procedure,
	procRev model.ProcedureRevision,
	threshold uint32,
	nowUS int64,
) (*model.ProcedureStateEvent, error) {
	allowed, err := promotionAllowed(tx.ReadTx, procRev.RevisionID, nowUS)
	if err != nil || !allowed {
		return nil, err
	}
	tasks, err := loadCurrentTasks(tx.ReadTx)
	if err != nil {
		return nil, err
	}
	target := procRev.RevisionID
	usages, err := loadCurrentOutcomeSupportedUsages(tx.ReadTx, &target, MaxPromotionUsageScan)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(usages, func(a, b model.ProcedureUsageRevision) int {
		if c := cmp.Compare(len(tasks[a.TaskID].RequestRootRefs), len(tasks[b.TaskID].RequestRootRefs)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TaskID, b.TaskID); c != 0 {
			return c
		}
		return cmp.Compare(a.UsageRevisionID, b.UsageRevisionID)
	})
	cohort := make([]model.ProcedureUsageRevision, 0, threshold)
	for _, u := range usages {
		if u.CreatedAtUS > nowUS {
			continue
		}
		cohort = append(cohort, u)
		if !IndependentTasks(tasks, cohort) {
			cohort = cohort[:len(cohort)-1]
		}
		if uint32(len(cohort)) == threshold {
			return commitPromotionTx(tx, procRow, cohort, nowUS)
		}
	}
	return nil, nil
}

func commitPromotionTx(
	tx *store.Tx,
	procRow *store.Procedure,
	cohort []model.ProcedureUsageRevision,
	nowUS int64,
) (*model.ProcedureStateEvent, error) {
	refs := make([]string, len(cohort))
	for i, u := range cohort {
		refs[i] = u.UsageRevisionID.String()
	}
	slices.Sort(refs)
	from := model.ProcedureActiveProbationary
	ev := model.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID(),
		ProcedureRevisionID: model.RevisionID(procRow.RevisionID),
		FromState:           &from,
		ToState:             model.ProcedureActiveStable,
		Reason:              model.ProcReasonObjectiveSuccesses,
		ResumeState:         nil,
		EvidenceRefs:        codec.NonNilSlice[string](refs),
		CreatedAtUS:         nowUS,
	}
	if err := ev.Validate(); err != nil {
		return nil, err
	}
	if err := persistProcedureStateEventTx(tx, procRow, ev); err != nil {
		return nil, err
	}
	return &ev, nil
}

func promotionAllowed(r *store.ReadTx, revID model.RevisionID, occurredAtUS int64) (bool, error) {
	procRow, err := loadProcedureByRevision(r, revID.String())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if !procRow.IsCurrent || procRow.PublicationState != string(model.ProcedureActiveProbationary) {
		return false, nil
	}
	if procRow.ScopeKind == string(model.ScopeGlobal) &&
		(procRow.SupportState == nil || *procRow.SupportState != string(GlobalSupportValid)) {
		return false, nil
	}
	if ev, ok, err := loadCurrentProcedureStateEvent(r, revID.String()); err != nil {
		return false, err
	} else if ok && ev.CreatedAtUS > occurredAtUS {
		return false, nil
	}
	hasQ, err := hasActiveLocalQuarantine(r, revID.String())
	if err != nil || hasQ {
		return false, err
	}
	hasH, err := hasActiveHarm(r, revID.String())
	if err != nil || hasH {
		return false, err
	}
	return true, nil
}

func (s *Service) UsageFeedbackForRevision(ctx context.Context, revID model.RevisionID) (*UsageFeedbackSummary, error) {
	if s.store == nil {
		return nil, ErrInvalidInput
	}
	var out *UsageFeedbackSummary
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		summary := UsageFeedbackSummary{}
		if procRow, err := loadProcedureByRevision(rx, revID.String()); err == nil {
			pub := model.ProcedurePublicationState(procRow.PublicationState)
			summary.PublicationState = &pub
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}

		usages, err := loadCurrentUsagesByProcRev(rx, revID.String())
		if err != nil {
			return err
		}
		for _, u := range usages {
			summary.RoutedCount++
			if u.Stage.Rank() >= model.UsageStageAction.Rank() {
				summary.ExecutedCount++
			}
			if u.OutcomeSupported == model.ProcTruthTrue {
				summary.PositiveCount++
			}
		}

		negs, err := loadNegativesByProcRev(rx, revID.String())
		if err != nil {
			return err
		}
		for _, negRow := range negs {
			status := model.ProcedureNegativeReviewStatus(negRow.ReviewStatus)
			switch status {
			case "", model.ProcNegReviewPending:
				summary.NegativePendingCount++
			case model.ProcNegReviewUpheld:
				summary.NegativeUpheldCount++
			case model.ProcNegReviewDismissed, model.ProcNegReviewSuperseded:
				continue
			}
			if model.ProcedureNegativeLevel(negRow.Level) == model.ProcNegativeIneffective {
				summary.IneffectiveCount++
			} else {
				summary.HarmfulCount++
			}
			var neg model.ProcedureNegativeEvidence
			if err := json.Unmarshal([]byte(negRow.PayloadJSON), &neg); err == nil &&
				neg.Level == model.ProcNegativeSuspectedHarm && neg.LocalContext != nil {
				summary.QuarantinedContexts++
			}
			if negRow.UpdatedSeq > summary.LatestNegativeSeq {
				summary.LatestNegativeSeq = negRow.UpdatedSeq
			}
		}

		if summary.PublicationState != nil || summary.RoutedCount > 0 || summary.HasActiveNegativeSignal() {
			cp := summary
			out = &cp
		}
		return nil
	})
	return out, err
}

func compileRelativeContext(
	r *store.ReadTx,
	rev model.ProcedureRevision,
	ep model.WorkEpisode,
	attempt *AttemptRecord,
	constraints model.ConstraintState,
) CompiledRelativeContext {
	completion := rev.Draft.CompletionExpr.Evaluate(constraints, nil)
	aligned := false
	if attempt != nil {
		usages, err := loadCurrentUsagesByProcRev(r, rev.RevisionID.String())
		if err == nil {
			for _, u := range usages {
				if u.TaskID == ep.TaskID && u.WorkstreamID == ep.WorkstreamID &&
					u.ActionAligned == model.ProcTruthTrue && len(u.ActionOperationRefs) > 0 &&
					slices.Contains(u.AttemptIDs, attempt.AttemptID) {
					aligned = true
					break
				}
			}
		}
	}
	var phase *ProcedurePhase
	if completion == model.TruthTrue {
		p := PhaseAlreadyCompleted
		phase = &p
	} else if completion == model.TruthFalse && aligned &&
		len(rev.Draft.Actions.Stages) == 1 && len(rev.Draft.Actions.Branches) == 0 {
		if attempt != nil && attempt.Verification == model.VerifierFailed {
			p := PhaseRecoverableDeviation
			phase = &p
		} else {
			p := PhaseInProgress
			phase = &p
		}
	}
	rel := CompiledRelativeContext{Phase: phase}
	if attempt != nil {
		rel.FailureSignatureKnown = true
		rel.FailureSignature = attempt.FailureSignature
	}
	return rel
}

func saveProcedureUsageTx(tx *store.Tx, u model.ProcedureUsageRevision) error {
	payload, err := json.Marshal(u)
	if err != nil {
		return err
	}
	var repoID, wtID *string
	if u.LocalContext.RepositoryID != nil {
		v := u.LocalContext.RepositoryID.String()
		repoID = &v
	}
	if u.LocalContext.WorktreeID != nil {
		v := u.LocalContext.WorktreeID.String()
		wtID = &v
	}
	return tx.UpsertProcedureUsage(store.ProcedureUsage{
		UsageRevisionID:     u.UsageRevisionID.String(),
		ProcedureUsageID:    u.ProcedureUsageID.String(),
		ProcedureRevisionID: u.ProcedureRevisionID.String(),
		IsCurrent:           true,
		TaskID:              u.TaskID.String(),
		WorkstreamID:        u.WorkstreamID.String(),
		RepositoryID:        repoID,
		WorktreeID:          wtID,
		OutcomeSupported:    string(u.OutcomeSupported),
		PayloadJSON:         string(payload),
	})
}

func persistProcedureStateEventTx(tx *store.Tx, procRow *store.Procedure, ev model.ProcedureStateEvent) error {
	payload, err := codec.MarshalCanonical(ev)
	if err != nil {
		return err
	}
	var fromStr, resumeStr *string
	if ev.FromState != nil {
		v := string(*ev.FromState)
		fromStr = &v
	}
	if ev.ResumeState != nil {
		v := string(*ev.ResumeState)
		resumeStr = &v
	}
	if err := tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
		StateEventID:        ev.StateEventID.String(),
		ProcedureRevisionID: ev.ProcedureRevisionID.String(),
		FromState:           fromStr,
		ToState:             string(ev.ToState),
		Reason:              string(ev.Reason),
		ResumeState:         resumeStr,
		IsCurrent:           true,
		CreatedAtUS:         ev.CreatedAtUS,
		PayloadJSON:         string(payload),
	}); err != nil {
		return err
	}
	updated := *procRow
	updated.PublicationState = string(ev.ToState)
	updated.UpdatedSeq = 0
	if err := tx.UpsertProcedure(updated); err != nil {
		return err
	}
	return syncProcedureSearchDocTx(tx, updated)
}

func procedureSearchCurrentness(isCurrent bool) string {
	if isCurrent {
		return "current"
	}
	return "historical"
}

func procedureSearchLifecycle(pubState model.ProcedurePublicationState) string {
	switch pubState {
	case model.ProcedureSuperseded, model.ProcedureRolledBack, model.ProcedureSuspended:
		return "terminal"
	default:
		return "active"
	}
}

func findProcedureSearchDocIDs(r *store.ReadTx, revID string) ([]string, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT doc_id
		FROM search_docs
		WHERE doc_id = ?
		   OR (object_kind = 'procedure_revision' AND candidate_id = ?)
		ORDER BY doc_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID)
	stmt.BindText(2, revID)
	var ids []string
	for stmt.Step() {
		ids = append(ids, stmt.ColumnText(0))
	}
	return ids, stmt.Err()
}

func BuildProcedureSearchDoc(
	rev model.ProcedureRevision,
	pubState model.ProcedurePublicationState,
	isCurrent bool,
	occurredAtUS int64,
	seq int64,
) store.SearchDoc {
	revID := rev.RevisionID.String()
	procID := rev.ProcedureID.String()
	objKind := "procedure_revision"
	cur := procedureSearchCurrentness(isCurrent)
	lifecycle := procedureSearchLifecycle(pubState)
	var repoID, wtID *string
	if rev.Draft.Scope.RepositoryID != "" {
		v := rev.Draft.Scope.RepositoryID.String()
		repoID = &v
	}
	if rev.Draft.Scope.WorktreeID != "" {
		v := rev.Draft.Scope.WorktreeID.String()
		wtID = &v
	}
	ts := rev.CreatedAtUS
	if occurredAtUS > 0 {
		ts = occurredAtUS
	}
	parts := []string{rev.Draft.Title, rev.Draft.Summary}
	parts = append(parts, rev.Draft.Actions.Stages...)
	parts = append(parts, rev.Draft.When.Goals...)
	return store.SearchDoc{
		DocID:                 revID,
		RowVariant:            "object",
		CandidateID:           &revID,
		SourceRef:             &procID,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          repoID,
		WorktreeID:            wtID,
		EventTimeUS:           ts,
		RecordedAtUS:          ts,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  strings.Join(parts, "\n"),
		UpdatedSeq:            seq,
	}
}

// SyncProcedureSearchDocTx upserts rev into search_docs, marking parent docs historical when isCurrent
// and updating migrated search:object: rows in place while preserving their text and metadata.
func SyncProcedureSearchDocTx(
	tx *store.Tx,
	rev model.ProcedureRevision,
	pubState model.ProcedurePublicationState,
	isCurrent bool,
	occurredAtUS int64,
) error {
	if tx == nil {
		return ErrInvalidInput
	}
	if isCurrent && rev.ParentRevisionID != nil {
		parentIDs, err := findProcedureSearchDocIDs(tx.ReadTx, rev.ParentRevisionID.String())
		if err != nil {
			return err
		}
		for _, docID := range parentIDs {
			prevDoc, err := tx.GetSearchDoc(docID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				return err
			}
			hist := "historical"
			prevDoc.Currentness = &hist
			prevDoc.UpdatedSeq = tx.Seq()
			if _, err := tx.UpsertSearchDoc(*prevDoc); err != nil {
				return err
			}
		}
	}
	doc := BuildProcedureSearchDoc(rev, pubState, isCurrent, occurredAtUS, tx.Seq())
	return upsertProcedureSearchDocTx(tx, doc)
}

func upsertProcedureSearchDocTx(tx *store.Tx, doc store.SearchDoc) error {
	docIDs, err := findProcedureSearchDocIDs(tx.ReadTx, doc.DocID)
	if err != nil {
		return err
	}
	if len(docIDs) == 0 {
		_, err := tx.UpsertSearchDoc(doc)
		return err
	}
	for _, existingID := range docIDs {
		existing, err := tx.GetSearchDoc(existingID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return err
		}
		updated := doc
		updated.DocID = existing.DocID
		if updated.SourceKind == nil {
			updated.SourceKind = existing.SourceKind
		}
		if updated.SuppressionRefHash == nil {
			updated.SuppressionRefHash = existing.SuppressionRefHash
		}
		if updated.SourceRole == nil {
			updated.SourceRole = existing.SourceRole
		}
		if updated.ContentTrust == nil {
			updated.ContentTrust = existing.ContentTrust
		}
		if updated.CaptureCompleteness == nil {
			updated.CaptureCompleteness = existing.CaptureCompleteness
		}
		if updated.SourceSequence == 0 {
			updated.SourceSequence = existing.SourceSequence
		}
		if existing.Text != "" && strings.HasPrefix(existing.DocID, "search:object:") {
			updated.Text = existing.Text
		}
		updated.UpdatedSeq = tx.Seq()
		if _, err := tx.UpsertSearchDoc(updated); err != nil {
			return err
		}
	}
	return nil
}

func syncProcedureSearchDocTx(tx *store.Tx, proc store.Procedure) error {
	var pr model.ProcedureRevision
	if err := json.Unmarshal([]byte(proc.PayloadJSON), &pr); err == nil && pr.RevisionID.String() == proc.RevisionID {
		return SyncProcedureSearchDocTx(
			tx, pr, model.ProcedurePublicationState(proc.PublicationState), proc.IsCurrent, proc.CreatedAtUS,
		)
	}
	cur := procedureSearchCurrentness(proc.IsCurrent)
	lifecycle := procedureSearchLifecycle(model.ProcedurePublicationState(proc.PublicationState))
	revID := proc.RevisionID
	procID := proc.ProcedureID
	objKind := "procedure_revision"
	doc := store.SearchDoc{
		DocID:                 revID,
		RowVariant:            "object",
		CandidateID:           &revID,
		SourceRef:             &procID,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &lifecycle,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          proc.RepositoryID,
		WorktreeID:            proc.WorktreeID,
		EventTimeUS:           proc.CreatedAtUS,
		RecordedAtUS:          proc.CreatedAtUS,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  strings.Join([]string{proc.Title, proc.Summary}, "\n"),
		UpdatedSeq:            tx.Seq(),
	}
	return upsertProcedureSearchDocTx(tx, doc)
}

func loadEpisodeByRevision(r *store.ReadTx, revID string) (model.WorkEpisode, bool, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT payload_json FROM work_episodes WHERE revision_id = ? AND is_current = 1`)
	if err != nil {
		return model.WorkEpisode{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID)
	if !stmt.Step() {
		return model.WorkEpisode{}, false, stmt.Err()
	}
	var ep model.WorkEpisode
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ep); err != nil {
		return model.WorkEpisode{}, false, ErrStoreCorrupt
	}
	return ep, true, nil
}

func loadCurrentProceduresByRevIDs(r *store.ReadTx, revIDs []string) (map[string]store.Procedure, error) {
	out := make(map[string]store.Procedure, len(revIDs))
	if len(revIDs) == 0 {
		return out, nil
	}
	unique := make([]string, 0, len(revIDs))
	seen := make(map[string]struct{}, len(revIDs))
	for _, id := range revIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	for start := 0; start < len(unique); start += procQueryBatchSize {
		chunk := unique[start:min(start+procQueryBatchSize, len(unique))]
		q := `SELECT revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
		             publication_state, support_state, title, summary,
		             created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		      FROM procedures
		      WHERE is_current = 1 AND revision_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		if err := sqlite.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			row := scanProcRow(stmt)
			out[row.RevisionID] = row
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func loadProcedureByRevision(r *store.ReadTx, revID string) (*store.Procedure, error) {
	row, err := r.GetProcedureByRef(revID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return row, nil
}
