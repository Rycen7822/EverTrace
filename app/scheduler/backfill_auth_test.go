package scheduler

import (
	"context"
	"strings"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

func TestEmbeddingBackfill_NullRepoClosureBlocksAllSixTablesAndProvenance(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC))
	st := openTestStoreWithVector(t, clk)
	nowUS, ctx := clk.NowUS(), context.Background()

	repoDisabled := model.NewRepositoryID().String()
	repoRevoked := model.NewRepositoryID().String()
	repoPurged := model.NewRepositoryID().String()
	repoActive := model.NewRepositoryID().String()
	wtDisabled := model.NewWorktreeID().String()
	wtRevoked := model.NewWorktreeID().String()
	wtPurged := model.NewWorktreeID().String()
	wtActive := model.NewWorktreeID().String()
	taskWSDis, taskWSWtRev := model.NewTaskID().String(), model.NewTaskID().String()
	taskEpRev, taskBindWtDis := model.NewTaskID().String(), model.NewTaskID().String()
	taskPayRepo, taskPayWt := model.NewTaskID().String(), model.NewTaskID().String()
	taskMixed, taskActive := model.NewTaskID().String(), model.NewTaskID().String()

	atomProvID, atomProvRev := model.NewAtomID().String(), model.NewRevisionID().String()
	atomSupID, atomSupRev := model.NewAtomID().String(), model.NewRevisionID().String()
	procProvID, procProvRev := model.NewProcedureID().String(), model.NewRevisionID().String()
	epSupID, epSupRev := model.NewWorkEpisodeID().String(), model.NewRevisionID().String()
	epLinkedID, epLinkedRev := model.NewWorkEpisodeID().String(), model.NewRevisionID().String()
	digestLinkedID := model.NewSemanticDigestID().String()

	obsSupAtom := model.SourceObservationIDFromDigest([32]byte{1})
	obsSupEp := model.SourceObservationIDFromDigest([32]byte{2})

	type docSpec struct {
		id, kind            string
		cand, src, wt, task *string
		text                string
	}
	blockedSpecs := []docSpec{
		{"doc-wt-disabled", "atom_revision", nil, nil, &wtDisabled, nil, "SECRET_WT_DIS"},
		{"doc-wt-revoked", "atom_revision", nil, nil, &wtRevoked, nil, "SECRET_WT_REV"},
		{"doc-wt-purged", "atom_revision", nil, nil, &wtPurged, nil, "SECRET_WT_PRG"},
		{"doc-ws-disabled", "atom_revision", nil, nil, nil, &taskWSDis, "SECRET_WS_DIS"},
		{"doc-ws-wt-revoked", "atom_revision", nil, nil, nil, &taskWSWtRev, "SECRET_WS_WT_REV"},
		{"doc-ep-revoked", "atom_revision", nil, nil, nil, &taskEpRev, "SECRET_EP_REV"},
		{"doc-binding-wt-disabled", "atom_revision", nil, nil, nil, &taskBindWtDis, "SECRET_WB_DIS"},
		{"doc-payload-repo-disabled", "atom_revision", nil, nil, nil, &taskPayRepo, "SECRET_TP_REPO"},
		{"doc-payload-wt-revoked", "atom_revision", nil, nil, nil, &taskPayWt, "SECRET_TP_WT"},
		{"doc-payload-mixed", "atom_revision", nil, nil, nil, &taskMixed, "SECRET_TP_MIXED"},
		{"doc-atom-prov-task", "atom_revision", &atomProvRev, &atomProvID, nil, nil, "SECRET_ATOM_PROV"},
		{"doc-atom-suppressed-obs", "atom_revision", &atomSupRev, &atomSupID, nil, nil, "SECRET_ATOM_SUP"},
		{"doc-proc-prov-wt", "procedure_revision", &procProvRev, &procProvID, nil, nil, "SECRET_PROC_WT"},
		{"doc-digest-linked-ep", "semantic_digest", &digestLinkedID, &digestLinkedID, nil, nil, "SECRET_DIGEST_EP"},
		{"doc-ep-suppressed-obs", "work_episode", &epSupRev, &epSupID, nil, nil, "SECRET_EP_SUP"},
	}
	blockedIDs := make([]string, len(blockedSpecs))
	for i, s := range blockedSpecs {
		blockedIDs[i] = s.id
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoDisabled, 101, true, false, nowUS)
		seedRepoRow(t, tx, repoRevoked, 102, false, true, nowUS)
		seedRepoRow(t, tx, repoPurged, 103, false, false, nowUS)
		seedRepoRow(t, tx, repoActive, 104, false, false, nowUS)
		seedWorktreeRow(t, tx, wtDisabled, repoDisabled, nowUS)
		seedWorktreeRow(t, tx, wtRevoked, repoRevoked, nowUS)
		seedWorktreeRow(t, tx, wtPurged, repoPurged, nowUS)
		seedWorktreeRow(t, tx, wtActive, repoActive, nowUS)

		for _, ws := range []store.Workstream{
			{
				RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				IsCurrent: true, TaskID: taskWSDis, RepositoryID: &repoDisabled, Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				IsCurrent: true, TaskID: taskWSWtRev, WorktreeID: &wtRevoked, Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				IsCurrent: true, TaskID: taskActive, RepositoryID: &repoActive, Status: "active", PayloadJSON: `{}`,
			},
		} {
			_ = tx.UpsertWorkstream(ws)
		}
		_ = tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epLinkedRev, EpisodeID: epLinkedID, IsCurrent: true, TaskID: taskEpRev, WorkstreamID: model.NewWorkstreamID().String(),
			RepositoryID: &repoRevoked, LifecycleStatus: "closed", BoundaryStatus: "closed", SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
		_ = tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epSupRev, EpisodeID: epSupID, IsCurrent: true, TaskID: taskActive, WorkstreamID: model.NewWorkstreamID().String(),
			LifecycleStatus: "closed", BoundaryStatus: "closed", SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"source_observation_refs":["` + obsSupEp.String() + `"]}`,
		})
		wbID := "wb:" + model.NewRevisionID().String()[4:]
		_ = tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: wbID, RecordKind: "work_binding", ObjectID: wbID, RevisionID: model.NewRevisionID().String(), Generation: 1,
			IsCurrent: true, PrimaryTaskID: &taskBindWtDis, WorktreeID: &wtDisabled, ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: `{}`,
		})
		for _, tk := range []struct{ id, payload string }{
			{taskPayRepo, `{"scope_memberships":[{"repository_instance_id":"` + repoDisabled + `"}]}`},
			{taskPayWt, `{"scope_memberships":[{"worktree_instance_ids":["` + wtRevoked + `"]}]}`},
			{taskMixed, `{"scope_memberships":[{"repository_instance_id":"` + repoActive + `"},{"repository_instance_id":"` + repoDisabled + `"}]}`},
		} {
			_ = tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: tk.id, IsCurrent: true, Lifecycle: "active",
				CanonicalGoal: "goal", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: tk.payload,
			})
		}
		_ = tx.UpsertAtom(store.Atom{
			RevisionID: atomProvRev, AtomID: atomProvID, IsCurrent: true, Kind: "fact", ScopeKind: "task", TaskID: &taskWSDis,
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "SECRET_ATOM_PROV",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
		_ = tx.UpsertAtom(store.Atom{
			RevisionID: atomSupRev, AtomID: atomSupID, IsCurrent: true, Kind: "fact", ScopeKind: "global",
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "SECRET_ATOM_SUP_OBS",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
		_ = tx.UpsertProcedure(store.Procedure{
			RevisionID: procProvRev, ProcedureID: procProvID, IsCurrent: true, ScopeKind: "worktree", WorktreeID: &wtDisabled,
			PublicationState: "active_stable", Title: "t", Summary: "s", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
		_ = tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digestLinkedID, EpisodeID: &epLinkedID, Status: "llm_enriched", TriggerKind: "episode_closed",
			FromWatermark: 0, ToWatermark: 1, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"episode_id":"` + epLinkedID + `"}`,
		})
		_ = seedSourceRecTx(tx, obsSupAtom, "inst-1", "id-1", "sess-1", model.ObservationRoleOther,
			1, nowUS, nil, nil, nil, memtest.StrPtr("sup-hash-atom"), "", "", "")
		_ = seedSourceRecTx(tx, obsSupEp, "inst-2", "id-2", "sess-2", model.ObservationRoleOther,
			1, nowUS, nil, nil, nil, memtest.StrPtr("sup-hash-ep"), "", "", "")
		_ = tx.UpsertRelation(store.Relation{RelationKind: "atom_from_source_observation", SourceID: atomSupRev, TargetID: obsSupAtom.String()})
		_ = tx.Conn().Exec(`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) ` +
			`VALUES ('sup-hash-atom','atom','atom:f1'),('sup-hash-ep','atom','atom:f2')`)
		_ = tx.Conn().Exec(`INSERT INTO scope_purges (repository_id, repository_revision, stage, ` +
			`confirmation_frontier, deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json) ` +
			`VALUES ('` + repoPurged + `', 1, 'purged', 1, 1, 0, 'job:purge-1', 100, 1, '{}')`)
		for _, s := range blockedSpecs {
			seedSearchDocRow(t, tx, s.id, s.kind, nil, s.cand, s.src, s.wt, s.task, s.text, nowUS)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled, embCfg.Model, embCfg.Dimensions, embCfg.BatchSize, embCfg.DailyCallBudget = true, "embed-auth", 32, 16, 100
	client := &fakeEmbeddingClient{model: "embed-auth", dim: 32, batchSize: 16}

	for range 5 {
		prog, err := coord.RunOnce(ctx, embCfg, st, client, nowUS)
		if err != nil {
			t.Fatalf("blocked-only RunOnce: %v", err)
		}
		if !prog.Retryable {
			break
		}
	}
	if calls, texts := client.snapshot(); calls != 0 || len(texts) != 0 {
		t.Fatalf("blocked docs exfiltrated to EmbedBatch: calls=%d texts=%v", calls, texts)
	}

	cleanIDs := []string{"doc-clean-global", "doc-clean-active-task", "doc-clean-active-wt"}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedSearchDocRow(t, tx, "doc-clean-global", "atom_revision", nil, nil, nil, nil, nil, "AUTHORIZED_GLOBAL_DOC", nowUS)
		seedSearchDocRow(t, tx, "doc-clean-active-task", "atom_revision", nil, nil, nil, nil, &taskActive, "AUTHORIZED_ACTIVE_TASK", nowUS)
		seedSearchDocRow(t, tx, "doc-clean-active-wt", "procedure_revision", nil, nil, nil, &wtActive, nil, "AUTHORIZED_ACTIVE_WT", nowUS)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for range 10 {
		prog, err := coord.RunOnce(ctx, embCfg, st, client, nowUS)
		if err != nil {
			t.Fatalf("mixed RunOnce: %v", err)
		}
		if !prog.Retryable {
			break
		}
	}
	calls, texts := client.snapshot()
	if calls != 1 || len(texts) != 3 {
		t.Fatalf("expected 1 EmbedBatch call with 3 clean texts, got calls=%d texts=%v", calls, texts)
	}
	for _, txt := range texts {
		if strings.Contains(txt, "SECRET_") {
			t.Fatalf("blocked canary leaked: %q", txt)
		}
	}
	var gotHashes map[string]string
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		gotHashes, err = rx.ExistingVectorHashes("embed-auth", 32, append(append([]string(nil), blockedIDs...), cleanIDs...))
		return err
	})
	for _, id := range blockedIDs {
		if _, ok := gotHashes[id]; ok {
			t.Fatalf("blocked doc %s persisted vector", id)
		}
	}
	for _, id := range cleanIDs {
		if _, ok := gotHashes[id]; !ok {
			t.Fatalf("clean doc %s missing vector", id)
		}
	}
}

func TestEmbeddingBackfill_PostHTTPReAuthBlocksMidFlightNullRepoMutations(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC))
	st := openTestStoreWithVector(t, clk)
	nowUS, ctx := clk.NowUS(), context.Background()

	repoDis, repoRev := model.NewRepositoryID().String(), model.NewRepositoryID().String()
	repoPurge, repoKeep := model.NewRepositoryID().String(), model.NewRepositoryID().String()
	wtRev := model.NewWorktreeID().String()
	taskDis, taskPurge, taskKeep := model.NewTaskID().String(), model.NewTaskID().String(), model.NewTaskID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoDis, 201, false, false, nowUS)
		seedRepoRow(t, tx, repoRev, 202, false, false, nowUS)
		seedRepoRow(t, tx, repoPurge, 203, false, false, nowUS)
		seedRepoRow(t, tx, repoKeep, 204, false, false, nowUS)
		seedWorktreeRow(t, tx, wtRev, repoRev, nowUS)
		_ = tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: taskDis, RepositoryID: &repoDis, Status: "active", PayloadJSON: `{}`,
		})
		_ = tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: taskKeep, RepositoryID: &repoKeep, Status: "active", PayloadJSON: `{}`,
		})
		_ = tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskPurge, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "goal", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoPurge + `"}]}`,
		})
		seedSearchDocRow(t, tx, "doc-mid-disable", "atom_revision", nil, nil, nil, nil, &taskDis, "mid disabled", nowUS)
		seedSearchDocRow(t, tx, "doc-mid-revoke", "atom_revision", nil, nil, nil, &wtRev, nil, "mid revoked", nowUS)
		seedSearchDocRow(t, tx, "doc-mid-purge", "atom_revision", nil, nil, nil, nil, &taskPurge, "mid purged", nowUS)
		seedSearchDocRow(t, tx, "doc-mid-keep", "atom_revision", nil, nil, nil, nil, &taskKeep, "surviving active", nowUS)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	coord.BeforeEmbedHook = func(_ []string) {
		_ = st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedRepoRow(t, tx, repoDis, 201, true, false, nowUS+1)
			seedRepoRow(t, tx, repoRev, 202, false, true, nowUS+1)
			return nil
		})
		_, _ = st.PurgeRepository(ctx, store.PurgeRepositoryRequest{RepositoryID: repoPurge, RecordedAtUS: nowUS + 2})
	}

	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled, embCfg.Model, embCfg.Dimensions, embCfg.BatchSize, embCfg.DailyCallBudget = true, "embed-mid", 32, 16, 100
	client := &fakeEmbeddingClient{model: "embed-mid", dim: 32, batchSize: 16}

	if _, err := coord.RunOnce(ctx, embCfg, st, client, nowUS); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	var hashes map[string]string
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		hashes, err = rx.ExistingVectorHashes("embed-mid", 32, []string{"doc-mid-disable", "doc-mid-revoke", "doc-mid-purge", "doc-mid-keep"})
		return err
	})
	for _, id := range []string{"doc-mid-disable", "doc-mid-revoke", "doc-mid-purge"} {
		if _, ok := hashes[id]; ok {
			t.Fatalf("mid-flight blocked doc %s persisted vector", id)
		}
	}
	if _, ok := hashes["doc-mid-keep"]; !ok {
		t.Fatalf("surviving active doc missing vector")
	}
}

func TestEmbeddingBackfill_CommitsDuringConcurrentIngestWithoutStarvation(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 6, 30, 0, 0, time.UTC))
	st := openTestStoreWithVector(t, clk)
	nowUS, ctx := clk.NowUS(), context.Background()

	repoID := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoID, 250, false, false, nowUS)
		seedSearchDocRow(t, tx, "doc-ingest-1", "atom_revision", &repoID, nil, nil, nil, nil, "embed me while ingest runs", nowUS)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	coord.BeforeEmbedHook = func(_ []string) {
		// Simulate unrelated concurrent ingest advancing SeqCounter mid-HTTP.
		upsertJobsTx(t, st, makeQueuedJob(JobKindSessionImport, "ingest:concurrent", "src:new", 1, 1, 1, [32]byte{}, nil, ""))
	}

	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled, embCfg.Model, embCfg.Dimensions, embCfg.BatchSize, embCfg.DailyCallBudget = true, "embed-nostarve", 32, 16, 100
	client := &fakeEmbeddingClient{model: "embed-nostarve", dim: 32, batchSize: 16}

	prog, err := coord.RunOnce(ctx, embCfg, st, client, nowUS)
	if err != nil || prog.Completed != 1 {
		t.Fatalf("expected backfill to commit despite concurrent SeqCounter bump, got prog=%+v err=%v", prog, err)
	}
	var hashes map[string]string
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		hashes, err = rx.ExistingVectorHashes("embed-nostarve", 32, []string{"doc-ingest-1"})
		return err
	})
	if _, ok := hashes["doc-ingest-1"]; !ok {
		t.Fatalf("doc-ingest-1 vector was starved/dropped on unrelated concurrent write")
	}
}

func TestEmbeddingBackfill_MonotonicUTCDayRejectsStalePreMidnightRollback(t *testing.T) {
	dayD := time.Date(2026, 12, 25, 23, 59, 0, 0, time.UTC)
	dayD1 := time.Date(2026, 12, 26, 0, 5, 0, 0, time.UTC)
	dayD2 := time.Date(2026, 12, 27, 0, 5, 0, 0, time.UTC)
	clk := newFakeClock(dayD1)
	st := openTestStoreWithVector(t, clk)
	ctx := context.Background()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, id := range []string{"doc-day-1", "doc-day-2", "doc-day-3"} {
			seedSearchDocRow(t, tx, id, "atom_revision", nil, nil, nil, nil, nil, "budget "+id, dayD1.UnixMicro())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled, embCfg.Model, embCfg.Dimensions, embCfg.BatchSize, embCfg.DailyCallBudget = true, "embed-day", 32, 1, 1
	client := &fakeEmbeddingClient{model: "embed-day", dim: 32, batchSize: 1}

	_, _ = coord.RunOnce(ctx, embCfg, st, client, dayD1.UnixMicro())
	_, _ = coord.RunOnce(ctx, embCfg, st, client, dayD.UnixMicro())
	_, _ = coord.RunOnce(ctx, embCfg, st, client, dayD1.UnixMicro()+1_000_000)
	if calls, _ := client.snapshot(); calls != 1 {
		t.Fatalf("stale pre-midnight timestamp reset daily budget: calls=%d want 1", calls)
	}

	staleDay, curDay := dayD.UnixMicro()/86_400_000_000, dayD1.UnixMicro()/86_400_000_000
	if !coord.isDailyBudgetExhausted(staleDay, 5) || coord.isDailyBudgetExhausted(curDay, 2) {
		t.Fatalf("unexpected monotonic day budget exhaustion state")
	}
	if rem, ok := coord.consumeDailyCall(staleDay, 5); ok || rem != 0 {
		t.Fatalf("expected consumeDailyCall(staleDay) rejected, got (%d, %v)", rem, ok)
	}
	_, _ = coord.RunOnce(ctx, embCfg, st, client, dayD2.UnixMicro())
	if calls, _ := client.snapshot(); calls != 2 {
		t.Fatalf("expected forward advance to Day D+2 to allow 2nd call, got %d", calls)
	}
}
