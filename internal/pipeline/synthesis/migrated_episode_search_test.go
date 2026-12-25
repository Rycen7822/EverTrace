package synthesis

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func openMigratedEpisodeTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir store dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod store dir: %v", err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeClosedWorkEpisode(
	t *testing.T,
	epID model.WorkEpisodeID,
	taskID model.TaskID,
	wsID model.WorkstreamID,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	label, goal string,
	obsID model.SourceObservationID,
	srcWM, semWM uint64,
) model.WorkEpisode {
	t.Helper()
	var pending *model.PendingSemanticInterval
	if semWM < srcWM {
		pending = &model.PendingSemanticInterval{AfterWatermark: semWM, ThroughWatermark: srcWM}
	}
	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           model.NewRevisionID(),
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &repoID,
		WorktreeInstanceID:   &wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal:               goal,
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              label,
			PrimaryTargets:          codec.NonNilSlice[string]{"internal/pipeline/synthesis/synthesis.go"},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "done",
			ExpectedStateTransition: "done",
		},
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       srcWM,
		SemanticWatermark:     semWM,
		ConfirmationWatermark: srcWM,
		SessionIDs:            codec.NonNilSlice[string]{"sess-migrated"},
		PendingSemanticDelta:  pending,
		CaptureSummary:        model.DefaultCaptureSummary(),
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsID},
	}
	if err := ep.Validate(); err != nil {
		t.Fatalf("episode validate: %v", err)
	}
	return ep
}

func makeEnrichedDigestForEpisode(ep model.WorkEpisode, insight string) model.SemanticDigest {
	epID := ep.EpisodeID
	epRevID := ep.RevisionID
	taskID := ep.TaskID
	srcWM := ep.SourceWatermark
	confWM := ep.ConfirmationWatermark
	return model.SemanticDigest{
		SemanticDigestID:             model.NewSemanticDigestID(),
		EpisodeID:                    &epID,
		EpisodeRevisionID:            &epRevID,
		TaskID:                       &taskID,
		RepositoryID:                 ep.RepositoryInstanceID,
		WorktreeID:                   ep.WorktreeInstanceID,
		FromWatermark:                0,
		ToWatermark:                  srcWM,
		EpisodeSourceWatermark:       &srcWM,
		EpisodeConfirmationWatermark: &confWM,
		Trigger:                      model.DigestTriggerEpisodeFinal,
		SelectedDirectRefs:           codec.NonNilSlice[string]{ep.SourceObservationRefs[0].String()},
		Application: model.SemanticDigestApplication{
			ProgressDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			FailedRoutes:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:     codec.NonNilSlice[model.SemanticOmission]{},
			Candidates:    codec.NonNilSlice[model.SemanticCandidate]{},
			Completeness:  model.CompletenessComplete,
			KeyInsight:    &insight,
		},
		ModelID:           "test-model",
		SchemaVersion:     SingleHopSchemaVersion,
		AlgorithmRevision: "semantic_synthesis_v2",
		Status:            model.DigestStatusLLMEnriched,
		CreatedAtUS:       2_000_000,
	}
}

func strPtrTest(s string) *string { return &s }

func TestPersistEpisodeSuccessorMarksMigratedSearchDocHistorical(t *testing.T) {
	st := openMigratedEpisodeTestStore(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	obsID := model.SourceObservationIDFromDigest([32]byte{0x71})

	prev := makeClosedWorkEpisode(
		t, epID, taskID, wsID, repoID, wtID,
		"legacy-phase", "OBSOLETE_V1_EPISODE_CANARY", obsID, 10, 0,
	)
	succ := makeClosedWorkEpisode(
		t, epID, taskID, wsID, repoID, wtID,
		"enriched-phase", "FRESH_V2_EPISODE_CANARY", obsID, 10, 10,
	)
	succ.RevisionGeneration = 2
	digest := makeEnrichedDigestForEpisode(prev, "FRESH_V2_SYNTH_DIGEST_CANARY")

	legacyDocID := "search:object:object:work:work_episode:" + prev.RevisionID.String()
	prevRaw, err := codec.MarshalCanonical(prev)
	if err != nil {
		t.Fatalf("marshal prev episode: %v", err)
	}
	repoStr := repoID.String()
	wtStr := wtID.String()
	var seedSeq int64
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        prev.RevisionID.String(),
			EpisodeID:         prev.EpisodeID.String(),
			IsCurrent:         true,
			TaskID:            prev.TaskID.String(),
			WorkstreamID:      prev.WorkstreamID.String(),
			RepositoryID:      &repoStr,
			WorktreeID:        &wtStr,
			LifecycleStatus:   string(prev.LifecycleStatus),
			BoundaryStatus:    string(prev.BoundaryStatus),
			SourceWatermark:   int64(prev.SourceWatermark),
			SemanticWatermark: 0,
			OccurredAtUS:      1_000_000,
			IngestedAtUS:      1_000_000,
			PayloadJSON:       string(prevRaw),
		}, "sess-migrated"); err != nil {
			return err
		}
		seedSeq = tx.Seq()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 legacyDocID,
			RowVariant:            "object",
			CandidateID:           strPtrTest(prev.RevisionID.String()),
			SourceRef:             strPtrTest(prev.EpisodeID.String()),
			SourceKind:            strPtrTest("object_projection"),
			ObjectKind:            strPtrTest("work_episode"),
			Currentness:           strPtrTest("current"),
			Lifecycle:             strPtrTest("terminal"),
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			TaskID:                strPtrTest(prev.TaskID.String()),
			RepositoryID:          &repoStr,
			WorktreeID:            &wtStr,
			SourceSequence:        int64(prev.SourceWatermark),
			TimeDomain:            "source_sequence",
			RetrievalCompleteness: "complete",
			Text:                  prev.EpisodeID.String() + " OBSOLETE_V1_EPISODE_CANARY",
			UpdatedSeq:            seedSeq,
		})
		return err
	}); err != nil {
		t.Fatalf("seed migrated episode: %v", err)
	}

	// Replace migrated episode via synthesis successor persistence.
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return persistEpisodeSuccessorTx(tx, prev, succ, digest, 2_000_000)
	}); err != nil {
		t.Fatalf("persistEpisodeSuccessorTx: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok {
			t.Fatalf("FTS parity mismatch: search_docs=%d search_fts_docsize=%d", docsCnt, ftsCnt)
		}

		oldDoc, err := rx.GetSearchDoc(legacyDocID)
		if err != nil {
			return err
		}
		if oldDoc.Currentness == nil || *oldDoc.Currentness != "historical" {
			t.Fatalf("legacy migrated episode doc currentness=%v, want historical", oldDoc.Currentness)
		}
		if oldDoc.UpdatedSeq <= seedSeq {
			t.Fatalf("legacy migrated episode doc updated_seq=%d, want > %d", oldDoc.UpdatedSeq, seedSeq)
		}

		newDoc, err := rx.GetSearchDoc(succ.RevisionID.String())
		if err != nil {
			return err
		}
		if newDoc.Currentness == nil || *newDoc.Currentness != "current" ||
			newDoc.Lifecycle == nil || *newDoc.Lifecycle != "terminal" {
			t.Fatalf("successor episode doc want (current, terminal), got (%v, %v)",
				newDoc.Currentness, newDoc.Lifecycle)
		}

		stmt, _, err := rx.Conn().Prepare(`
			SELECT COUNT(*) FROM search_docs
			WHERE object_kind = 'work_episode' AND source_ref = ? AND currentness = 'current'
		`)
		if err != nil {
			return err
		}
		stmt.BindText(1, epID.String())
		var curCount int64
		if stmt.Step() {
			curCount = stmt.ColumnInt64(0)
		}
		stmt.Close()
		if curCount != 1 {
			t.Fatalf("expected exactly 1 current work_episode search_doc for %s, got %d", epID, curCount)
		}

		obsHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: "OBSOLETE_V1_EPISODE_CANARY", Limit: 10, CurrentOnly: true,
		})
		if err != nil {
			return err
		}
		if len(obsHits) != 0 {
			t.Fatalf("obsolete migrated episode text leaked in current search: %+v", obsHits)
		}

		freshHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: "FRESH_V2_SYNTH_DIGEST_CANARY", Limit: 10, CurrentOnly: true,
		})
		if err != nil {
			return err
		}
		if len(freshHits) != 1 || freshHits[0].Doc.DocID != succ.RevisionID.String() {
			t.Fatalf("expected 1 fresh episode hit (%s), got %+v", succ.RevisionID, freshHits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPersistEpisodeSuccessorMarksAllMatchingPredecessorsWithoutTouchingOtherEpisodes(t *testing.T) {
	st := openMigratedEpisodeTestStore(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	otherEpID := model.NewWorkEpisodeID()
	obsID := model.SourceObservationIDFromDigest([32]byte{0x72})

	prev := makeClosedWorkEpisode(
		t, epID, taskID, wsID, repoID, wtID,
		"dup-phase", "DUP_PREDECESSOR_CANARY", obsID, 12, 0,
	)
	succ := makeClosedWorkEpisode(
		t, epID, taskID, wsID, repoID, wtID,
		"succ-phase", "FRESH_SUCC_CANARY", obsID, 12, 12,
	)
	succ.RevisionGeneration = 2
	digest := makeEnrichedDigestForEpisode(prev, "FRESH_SUCC_DIGEST_CANARY")

	legacyDocID := "search:object:object:work:work_episode:" + prev.RevisionID.String()
	bareDocID := prev.RevisionID.String()
	otherRevID := model.NewRevisionID().String()
	otherLegacyDocID := "search:object:object:work:work_episode:" + otherRevID

	repoStr := repoID.String()
	wtStr := wtID.String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		docs := []store.SearchDoc{
			{
				DocID:                 legacyDocID,
				RowVariant:            "object",
				CandidateID:           strPtrTest(prev.RevisionID.String()),
				SourceRef:             strPtrTest(epID.String()),
				SourceKind:            strPtrTest("object_projection"),
				ObjectKind:            strPtrTest("work_episode"),
				Currentness:           strPtrTest("current"),
				Lifecycle:             strPtrTest("terminal"),
				InstructionAuthority:  string(model.InstructionAuthorityNone),
				TaskID:                strPtrTest(taskID.String()),
				RepositoryID:          &repoStr,
				WorktreeID:            &wtStr,
				TimeDomain:            "source_sequence",
				RetrievalCompleteness: "complete",
				Text:                  "DUP_PREDECESSOR_CANARY legacy",
			},
			{
				DocID:                 bareDocID,
				RowVariant:            "object",
				CandidateID:           strPtrTest(epID.String()),
				SourceRef:             strPtrTest(epID.String()),
				ObjectKind:            strPtrTest("work_episode"),
				Currentness:           strPtrTest("current"),
				Lifecycle:             strPtrTest("terminal"),
				InstructionAuthority:  string(model.InstructionAuthorityNone),
				TaskID:                strPtrTest(taskID.String()),
				RepositoryID:          &repoStr,
				WorktreeID:            &wtStr,
				TimeDomain:            "source_sequence",
				RetrievalCompleteness: "complete",
				Text:                  "DUP_PREDECESSOR_CANARY bare",
			},
			{
				DocID:                 otherLegacyDocID,
				RowVariant:            "object",
				CandidateID:           strPtrTest(otherRevID),
				SourceRef:             strPtrTest(otherEpID.String()),
				SourceKind:            strPtrTest("object_projection"),
				ObjectKind:            strPtrTest("work_episode"),
				Currentness:           strPtrTest("current"),
				Lifecycle:             strPtrTest("terminal"),
				InstructionAuthority:  string(model.InstructionAuthorityNone),
				TaskID:                strPtrTest(taskID.String()),
				RepositoryID:          &repoStr,
				WorktreeID:            &wtStr,
				TimeDomain:            "source_sequence",
				RetrievalCompleteness: "complete",
				Text:                  "OTHER_EPISODE_MUST_STAY_CURRENT",
			},
		}
		for _, d := range docs {
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return persistEpisodeSuccessorTx(tx, prev, succ, digest, 2_000_000)
	}); err != nil {
		t.Fatalf("persistEpisodeSuccessorTx: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok {
			t.Fatalf("FTS parity mismatch: search_docs=%d search_fts_docsize=%d", docsCnt, ftsCnt)
		}
		for _, id := range []string{legacyDocID, bareDocID} {
			d, err := rx.GetSearchDoc(id)
			if err != nil {
				return err
			}
			if d.Currentness == nil || *d.Currentness != "historical" {
				t.Fatalf("predecessor doc %s currentness=%v, want historical", id, d.Currentness)
			}
		}
		otherDoc, err := rx.GetSearchDoc(otherLegacyDocID)
		if err != nil {
			return err
		}
		if otherDoc.Currentness == nil || *otherDoc.Currentness != "current" {
			t.Fatalf("unrelated episode doc %s currentness=%v, want current", otherLegacyDocID, otherDoc.Currentness)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
