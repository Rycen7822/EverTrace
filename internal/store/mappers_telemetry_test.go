package store

import (
	"context"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

func TestJobAuditLeaseFencingAndSourceRecordLists(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	ref := "eprev:1"
	encoded := EncodeTerminalAudit("succeeded", "completed", &ref)
	decoded, ok := DecodeTerminalAudit(&encoded)
	if !ok || decoded.Outcome != "succeeded" || decoded.Reason != "completed" ||
		decoded.ResultRef == nil || *decoded.ResultRef != ref {
		t.Fatalf("DecodeTerminalAudit(%q) = (%+v, %v)", encoded, decoded, ok)
	}
	if _, ok := DecodeTerminalAudit(nil); ok {
		t.Fatalf("expected DecodeTerminalAudit(nil)=false")
	}

	leaseUntil := int64(5000)
	baseJob := Job{
		JobID: "job:lease-1", IdempotencyKey: "ik:1", Kind: "asset_extraction_v1",
		TargetRevision: "r1", AlgorithmRevision: "v1", Priority: 10,
		State: "leased", Attempt: 2, LeaseUntilUS: &leaseUntil, BudgetJSON: `{}`,
	}
	term := MakeTerminalJob(baseJob, "failed", "failed", "timeout", &ref, int64Ptr(9000))
	if term.State != "failed" || term.LeaseUntilUS != nil || term.BackoffUntilUS == nil ||
		*term.BackoffUntilUS != 9000 || term.TerminalJSON == nil {
		t.Fatalf("unexpected MakeTerminalJob: %+v", term)
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		// Missing job obeys allowMissing flag.
		if match, err := tx.JobLeaseMatches(baseJob, true); err != nil || !match {
			t.Fatalf("JobLeaseMatches(missing, allowMissing=true) = (%v, %v)", match, err)
		}
		if match, err := tx.JobLeaseMatches(baseJob, false); err != nil || match {
			t.Fatalf("JobLeaseMatches(missing, allowMissing=false) = (%v, %v)", match, err)
		}

		if err := tx.UpsertJob(baseJob); err != nil {
			return err
		}
		if err := tx.UpsertJob(Job{
			JobID: "job:q-1", IdempotencyKey: "ik:2", Kind: "asset_extraction_v1",
			TargetRevision: "r2", AlgorithmRevision: "v1", Priority: 5,
			State: "queued", Attempt: 1, BudgetJSON: `{}`,
		}); err != nil {
			return err
		}
		if match, err := tx.JobLeaseMatches(baseJob, false); err != nil || !match {
			t.Fatalf("JobLeaseMatches(exact) = (%v, %v)", match, err)
		}
		wrongLease := baseJob
		wrongLease.LeaseUntilUS = int64Ptr(6000)
		if match, err := tx.JobLeaseMatches(wrongLease, false); err != nil || match {
			t.Fatalf("JobLeaseMatches(wrong lease_until) = (%v, %v)", match, err)
		}
		wrongAttempt := baseJob
		wrongAttempt.Attempt = 3
		if match, err := tx.JobLeaseMatches(wrongAttempt, false); err != nil || match {
			t.Fatalf("JobLeaseMatches(wrong attempt) = (%v, %v)", match, err)
		}

		// Seed source records for ListSourceRecordsBySession / ListSourceRecordsByObsIDs.
		for i, pair := range [][2]string{{"obs:a", "src:a"}, {"obs:b", "src:b"}} {
			if err := tx.UpsertSourceRecord(SourceRecord{
				SourceObservationID: pair[0], SourceReceiptID: pair[1],
				SourceInstanceID: "inst:1", SourceRevision: "rev:1",
				SourceRecordIdentity: pair[0], SourceSessionRef: "sess:1",
				SourceKind: "codex", ObservationRole: "message", ArchiveMode: "exact",
				SourceSequence: int64(i + 1), CasRef: "cas", UpdatedSeq: int64(10 + i),
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("write tx: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		jobs, err := rx.ListJobsByStates("queued", "leased")
		if err != nil || len(jobs) != 2 || jobs[0].JobID != "job:q-1" || jobs[1].JobID != "job:lease-1" {
			t.Fatalf("ListJobsByStates = (%+v, %v)", jobs, err)
		}
		bySess, err := rx.ListSourceRecordsBySession("sess:1")
		if err != nil || len(bySess) != 2 || bySess[0].SourceObservationID != "obs:a" {
			t.Fatalf("ListSourceRecordsBySession = (%+v, %v)", bySess, err)
		}
		byObs, err := rx.ListSourceRecordsByObsIDs([]string{"obs:b", "obs:a", "obs:b"})
		if err != nil || len(byObs) != 2 {
			t.Fatalf("ListSourceRecordsByObsIDs = (%+v, %v)", byObs, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}

func TestModelRowMappersDisplayNameProcedureSummariesAndFTSTieBreak(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	repoID := model.RepositoryID("repo:01993000-0000-7000-8000-000000000001")
	repoBlk := model.RepositoryID("repo:01993000-0000-7000-8000-000000000002")
	sc := model.RepositoryScope(repoID)
	obj := "sqlite"

	atom := model.Atom{
		AtomID:          "atom:01993000-0000-7000-8000-000000000010",
		RevisionID:      "01993000-0000-7000-8000-000000000011",
		Kind:            model.AtomKindFact,
		Scope:           sc,
		LifecycleStatus:   model.AtomLifecycleActive,
		EpistemicStatus:   model.EpistemicSupported,
		Authority:         model.AuthorityUserExplicit,
		ApplicabilityExpr: model.ApplicabilityAlways(),
		Value: model.AtomValue{
			Subject:   "EverTrace",
			Predicate: "uses",
			Object:    &obj,
			Text:      "WAL mode",
		},
		CreatedAtUS:           1234,
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:          codec.NonNilSlice[string]{},
	}
	atomRow, err := AtomRowFromModel(atom, true, 5000)
	if err != nil || atomRow.RevisionID != atom.RevisionID.String() ||
		atomRow.RepositoryID == nil || *atomRow.RepositoryID != repoID.String() {
		t.Fatalf("AtomRowFromModel = (%+v, %v)", atomRow, err)
	}
	atomDoc := AtomSearchDocFromModel(atom, 5000)
	if atomDoc.DocID != atom.RevisionID.String() ||
		atomDoc.Text != "EverTrace uses sqlite WAL mode" || atomDoc.EventTimeUS != 1234 {
		t.Fatalf("AtomSearchDocFromModel = %+v", atomDoc)
	}

	// Proposal without embedded Draft uses fallbackScope.
	prop := model.RevisionProposal{
		ProposalID:         "proposal:01993000-0000-7000-8000-000000000020",
		ProposalRevisionID: "01993000-0000-7000-8000-000000000021",
		TargetKind:         model.ProposalTargetAtom,
		Operation:          model.ProposalOpDeprecate,
		Status:             model.ProposalStatusPending,
		CreatedBy:          model.ProposalCreatedByAgent,
		CreatedAtUS:        2000,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{},
		},
	}
	propRow, err := ProposalRowFromModel(prop, &sc, true, 5000)
	if err != nil || propRow.RepositoryID == nil || *propRow.RepositoryID != repoID.String() ||
		propRow.ScopeKind == nil || *propRow.ScopeKind != string(model.ScopeRepository) {
		t.Fatalf("ProposalRowFromModel(fallbackScope) = (%+v, %v)", propRow, err)
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertRepository(Repository{
			RepositoryID: repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CurrentPath: `C:\work\my_repo\`, RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRepository(Repository{
			RepositoryID: repoBlk.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CurrentPath: "/work/secret_repo", UserDisabled: true, RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Procedure 1 has publication_state in procedures; Procedure 2 falls back to procedure_state_events.
		if err := tx.UpsertProcedure(Procedure{
			RevisionID: "prev:1", ProcedureID: "proc:1", IsCurrent: true, ScopeKind: "repository",
			RepositoryID: strPtr(repoID.String()), PublicationState: "active_full",
			Title: "t1", Summary: "s1", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(ProcedureStateEvent{
			StateEventID: "pse:2", ProcedureRevisionID: "prev:2", ToState: "active_probationary",
			Reason: "init", IsCurrent: true, CreatedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Usages: one JSON outcome_supported=true with action stage; one column-only fallback.
		if err := tx.UpsertProcedureUsage(ProcedureUsage{
			UsageRevisionID: "ur:1", ProcedureUsageID: "pu:1", ProcedureRevisionID: "prev:1",
			IsCurrent: true, TaskID: "t1", WorkstreamID: "w1", OutcomeSupported: "unknown",
			PayloadJSON: `{"stage":"action","outcome_supported":"true"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureUsage(ProcedureUsage{
			UsageRevisionID: "ur:2", ProcedureUsageID: "pu:2", ProcedureRevisionID: "prev:1",
			IsCurrent: true, TaskID: "t1", WorkstreamID: "w1", OutcomeSupported: "true",
			PayloadJSON: `{"stage":"routed"}`,
		}); err != nil {
			return err
		}

		// Negative evidence: 2 duplicate localized suspected_harm (dedup to 1 QuarantinedContexts, 2 SuspectedHarmLocalCount),
		// 1 dismissed (ignored), 1 ineffective upheld.
		locPayload := `{"attribution_basis":"resolved_localized","local_context":{"kind":"workspace","value":"x"}}`
		for _, neg := range []ProcedureNegativeEvidence{
			{NegativeEvidenceID: "n1", ProcedureRevisionID: "prev:1", TaskID: "t1", Level: "suspected_harm",
				ReviewStatus: "pending", UpdatedSeq: 10, PayloadJSON: locPayload},
			{NegativeEvidenceID: "n2", ProcedureRevisionID: "prev:1", TaskID: "t1", Level: "suspected_harm",
				ReviewStatus: "upheld", UpdatedSeq: 25, PayloadJSON: locPayload},
			{NegativeEvidenceID: "n3", ProcedureRevisionID: "prev:1", TaskID: "t1", Level: "suspected_harm",
				ReviewStatus: "dismissed", UpdatedSeq: 99, PayloadJSON: locPayload},
			{NegativeEvidenceID: "n4", ProcedureRevisionID: "prev:1", TaskID: "t1", Level: "ineffective",
				ReviewStatus: "upheld", UpdatedSeq: 15, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertProcedureNegativeEvidence(neg); err != nil {
				return err
			}
		}

		// Equal-score FTS docs to verify QueryFTSWithTieBreak determinism.
		for _, id := range []string{"doc:c", "doc:a", "doc:b"} {
			if _, err := tx.UpsertSearchDoc(SearchDoc{
				DocID: id, RowVariant: "object", InstructionAuthority: "none",
				Text: "alpha beta gamma",
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed telemetry: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		if dn := RepositoryDisplayName(rx, repoID.String()); dn == nil || *dn != "my_repo" {
			t.Fatalf("RepositoryDisplayName(active) = %v, want my_repo", dn)
		}
		if dn := RepositoryDisplayName(rx, repoBlk.String()); dn != nil {
			t.Fatalf("RepositoryDisplayName(blocked) = %q, want nil", *dn)
		}

		sums, err := LoadProcedureUsageSummaries(rx, []string{"prev:1", "prev:2"})
		if err != nil {
			return err
		}
		s1 := sums["prev:1"]
		if s1 == nil || s1.PublicationState == nil || *s1.PublicationState != "active_full" ||
			s1.RoutedCount != 2 || s1.ExecutedCount != 1 || s1.PositiveCount != 2 ||
			s1.NegativePendingCount != 1 || s1.NegativeUpheldCount != 2 ||
			s1.IneffectiveCount != 1 || s1.HarmfulCount != 2 ||
			s1.QuarantinedContexts != 1 || s1.SuspectedHarmLocalCount != 2 ||
			s1.LatestNegativeSeq != 25 {
			t.Fatalf("unexpected prev:1 summary: %+v", s1)
		}
		s2 := sums["prev:2"]
		if s2 == nil || s2.PublicationState == nil || *s2.PublicationState != "active_probationary" {
			t.Fatalf("unexpected prev:2 fallback summary: %+v", s2)
		}

		matchExpr, ok := BuildMatchQuery("alpha beta")
		if !ok {
			t.Fatalf("BuildMatchQuery failed")
		}
		hits, err := QueryFTSWithTieBreak(rx, `search_fts MATCH ?`, []any{matchExpr}, 2)
		if err != nil {
			return err
		}
		if len(hits) != 2 || hits[0].Doc.DocID != "doc:a" || hits[1].Doc.DocID != "doc:b" {
			got := make([]string, len(hits))
			for i, h := range hits {
				got[i] = h.Doc.DocID
			}
			t.Fatalf("QueryFTSWithTieBreak tie-break order = %s, want doc:a,doc:b", strings.Join(got, ","))
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}
