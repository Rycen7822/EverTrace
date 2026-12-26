package procedure

import (
	"errors"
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
		updated.UpdatedSeq = tx.Seq()
		if _, err := tx.UpsertSearchDoc(updated); err != nil {
			return err
		}
	}
	return nil
}
