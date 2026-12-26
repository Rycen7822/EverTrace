package procedure

import (
	"strings"

	"evertrace/core/model"
	"evertrace/storage/store"
)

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
		if err := tx.MarkParentSearchDocsHistorical(rev.ParentRevisionID.String()); err != nil {
			return err
		}
	}
	doc := BuildProcedureSearchDoc(rev, pubState, isCurrent, occurredAtUS, tx.Seq())
	return tx.UpsertRevisionSearchDoc(doc)
}
