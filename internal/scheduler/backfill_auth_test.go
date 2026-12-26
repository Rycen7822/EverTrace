package scheduler

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/vector"
)

type recordingEmbeddingClient struct {
	model     string
	dim       uint32
	batchSize uint16
	mu        sync.Mutex
	calls     int
	seenTexts []string
}

func (f *recordingEmbeddingClient) Model() string      { return f.model }
func (f *recordingEmbeddingClient) Dimensions() uint32 { return f.dim }
func (f *recordingEmbeddingClient) BatchSize() uint16  { return f.batchSize }

func (f *recordingEmbeddingClient) EmbedBatch(_ context.Context, texts []string) ([][]float32, error) {
	f.mu.Lock()
	f.calls++
	f.seenTexts = append(f.seenTexts, texts...)
	dim := int(f.dim)
	f.mu.Unlock()
	out := make([][]float32, len(texts))
	for i, txt := range texts {
		vec := make([]float32, dim)
		for d := 0; d < dim; d++ {
			vec[d] = float32(len(txt)+i+d+1) / float32(dim+10)
		}
		out[i] = vec
	}
	return out, nil
}

func (f *recordingEmbeddingClient) snapshot() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, append([]string(nil), f.seenTexts...)
}

func strPtr(s string) *string { return &s }

func seedBackfillRepo(
	t *testing.T,
	tx *store.Tx,
	repoID string,
	ino int64,
	userDisabled bool,
	trustRevoked bool,
	nowUS int64,
) {
	t.Helper()
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID:       repoID,
		RepositoryRevision: 1,
		ObjectFormat:       "sha1",
		CommonDirDev:       1,
		CommonDirIno:       ino,
		CurrentPath:        "/tmp/" + repoID,
		UserDisabled:       userDisabled,
		TrustRevoked:       trustRevoked,
		RecordedAtUS:       nowUS,
		PayloadJSON:        `{}`,
	}); err != nil {
		t.Fatalf("UpsertRepository(%s): %v", repoID, err)
	}
}

func seedBackfillWorktree(t *testing.T, tx *store.Tx, wtID, repoID string, nowUS int64) {
	t.Helper()
	if err := tx.UpsertWorktree(store.Worktree{
		WorktreeID:       wtID,
		WorktreeRevision: 1,
		IsCurrent:        true,
		RepositoryID:     repoID,
		Kind:             "main",
		Lifecycle:        "active",
		RecordedAtUS:     nowUS,
		PayloadJSON:      `{}`,
	}); err != nil {
		t.Fatalf("UpsertWorktree(%s): %v", wtID, err)
	}
}

func seedNullRepoSearchDoc(
	t *testing.T,
	tx *store.Tx,
	docID, objKind string,
	candID, srcRef, wtID, taskID *string,
	text string,
	nowUS int64,
) {
	t.Helper()
	cur := "current"
	life := "active"
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 docID,
		RowVariant:            "object",
		CandidateID:           candID,
		SourceRef:             srcRef,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &life,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		TaskID:                taskID,
		RepositoryID:          nil,
		WorktreeID:            wtID,
		EventTimeUS:           nowUS,
		RecordedAtUS:          nowUS,
		SourceSequence:        1,
		TimeDomain:            "event_time",
		RetrievalCompleteness: "complete",
		Text:                  text,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", docID, err)
	}
}

func TestEmbeddingBackfill_NullRepoClosureBlocksAllSixTablesAndProvenance(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC))
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(newPrivateDataDir(t), store.WithClock(clk.Now), store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	nowUS := clk.NowUS()
	ctx := context.Background()

	repoDisabled := model.NewRepositoryID().String()
	repoRevoked := model.NewRepositoryID().String()
	repoPurged := model.NewRepositoryID().String()
	repoActive := model.NewRepositoryID().String()

	wtDisabled := model.NewWorktreeID().String()
	wtRevoked := model.NewWorktreeID().String()
	wtPurged := model.NewWorktreeID().String()
	wtActive := model.NewWorktreeID().String()

	taskWSDisabled := model.NewTaskID().String()
	taskWSWtRevoked := model.NewTaskID().String()
	taskEpRevoked := model.NewTaskID().String()
	taskAttemptPurged := model.NewTaskID().String()
	taskBindingWtDis := model.NewTaskID().String()
	taskPayloadRepo := model.NewTaskID().String()
	taskPayloadWt := model.NewTaskID().String()
	taskMixed := model.NewTaskID().String()
	taskActive := model.NewTaskID().String()

	atomProvID := model.NewAtomID().String()
	atomProvRev := model.NewRevisionID().String()
	atomSupID := model.NewAtomID().String()
	atomSupRev := model.NewRevisionID().String()
	procProvID := model.NewProcedureID().String()
	procProvRev := model.NewRevisionID().String()
	epSupID := model.NewWorkEpisodeID().String()
	epSupRev := model.NewRevisionID().String()
	epLinkedID := model.NewWorkEpisodeID().String()
	epLinkedRev := model.NewRevisionID().String()
	digestLinkedID := model.NewSemanticDigestID().String()

	obsSupAtom := model.SourceObservationIDFromDigest([32]byte{1}).String()
	srcSupAtom := model.SourceReceiptIDFromDigest([32]byte{1}).String()
	obsSupEp := model.SourceObservationIDFromDigest([32]byte{2}).String()
	srcSupEp := model.SourceReceiptIDFromDigest([32]byte{2}).String()

	blockedIDs := []string{
		"doc-wt-disabled",
		"doc-wt-revoked",
		"doc-wt-purged",
		"doc-ws-disabled",
		"doc-ws-wt-revoked",
		"doc-ep-revoked",
		"doc-attempt-purged",
		"doc-binding-wt-disabled",
		"doc-payload-repo-disabled",
		"doc-payload-wt-revoked",
		"doc-payload-mixed",
		"doc-atom-prov-task",
		"doc-atom-suppressed-obs",
		"doc-proc-prov-wt",
		"doc-digest-linked-ep",
		"doc-ep-suppressed-obs",
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedBackfillRepo(t, tx, repoDisabled, 101, true, false, nowUS)
		seedBackfillRepo(t, tx, repoRevoked, 102, false, true, nowUS)
		seedBackfillRepo(t, tx, repoPurged, 103, false, false, nowUS)
		seedBackfillRepo(t, tx, repoActive, 104, false, false, nowUS)

		seedBackfillWorktree(t, tx, wtDisabled, repoDisabled, nowUS)
		seedBackfillWorktree(t, tx, wtRevoked, repoRevoked, nowUS)
		seedBackfillWorktree(t, tx, wtPurged, repoPurged, nowUS)
		seedBackfillWorktree(t, tx, wtActive, repoActive, nowUS)

		// Table 1: workstreams (direct repo + worktree-only + active).
		for _, ws := range []store.Workstream{
			{
				RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				IsCurrent: true, TaskID: taskWSDisabled, RepositoryID: &repoDisabled,
				Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				IsCurrent: true, TaskID: taskWSWtRevoked, WorktreeID: &wtRevoked,
				Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
				IsCurrent: true, TaskID: taskActive, RepositoryID: &repoActive,
				Status: "active", PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return err
			}
		}

		// Table 2: work_episodes (task -> repoRevoked; plus episode linked by digest & suppressed-obs ep).
		for _, ep := range []store.WorkEpisode{
			{
				RevisionID: epLinkedRev, EpisodeID: epLinkedID, IsCurrent: true,
				TaskID: taskEpRevoked, WorkstreamID: model.NewWorkstreamID().String(),
				RepositoryID: &repoRevoked, LifecycleStatus: "closed", BoundaryStatus: "closed",
				SourceWatermark: 1, SemanticWatermark: 1, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
				PayloadJSON: `{}`,
			},
			{
				RevisionID: epSupRev, EpisodeID: epSupID, IsCurrent: true,
				TaskID: taskActive, WorkstreamID: model.NewWorkstreamID().String(),
				RepositoryID: nil, LifecycleStatus: "closed", BoundaryStatus: "closed",
				SourceWatermark: 1, SemanticWatermark: 1, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
				PayloadJSON: `{"source_observation_refs":["` + obsSupEp + `"]}`,
			},
		} {
			if err := tx.UpsertWorkEpisode(ep); err != nil {
				return err
			}
		}

		// Table 3: work_attempts (task -> repoPurged).
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID: model.NewRevisionID().String(), AttemptID: model.NewAttemptID().String(),
			IsCurrent: true, TaskID: taskAttemptPurged, WorkstreamID: model.NewWorkstreamID().String(),
			RepositoryID: &repoPurged, LifecycleStatus: "active", Actionable: true, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Table 4: work_bindings (primary_task_id -> worktree_id -> worktrees.repository_id).
		wbID := "wb:" + model.NewRevisionID().String()[4:]
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: wbID, RecordKind: "work_binding", ObjectID: wbID,
			RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
			PrimaryTaskID: &taskBindingWtDis, WorktreeID: &wtDisabled,
			ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Table 5: tasks.payload_json.scope_memberships (direct repo, transitive worktree, mixed).
		for _, tk := range []struct {
			id      string
			payload string
		}{
			{taskPayloadRepo, `{"scope_memberships":[{"repository_instance_id":"` + repoDisabled + `"}]}`},
			{taskPayloadWt, `{"scope_memberships":[{"worktree_instance_ids":["` + wtRevoked + `"]}]}`},
			{taskMixed, `{"scope_memberships":[{"repository_instance_id":"` + repoActive + `"},` +
				`{"repository_instance_id":"` + repoDisabled + `"}]}`},
		} {
			if err := tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: tk.id, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal", CreatedAtUS: nowUS,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: tk.payload,
			}); err != nil {
				return err
			}
		}

		// Authoritative provenance tables (atoms, procedures, semantic_digests, source_records, relations).
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomProvRev, AtomID: atomProvID, IsCurrent: true, Kind: "fact",
			ScopeKind: "task", RepositoryID: nil, TaskID: &taskWSDisabled,
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "s", Predicate: "p", Text: "SECRET_ATOM_PROV",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomSupRev, AtomID: atomSupID, IsCurrent: true, Kind: "fact",
			ScopeKind: "global", RepositoryID: nil,
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "s", Predicate: "p", Text: "SECRET_ATOM_SUP_OBS",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procProvRev, ProcedureID: procProvID, IsCurrent: true,
			ScopeKind: "worktree", RepositoryID: nil, WorktreeID: &wtDisabled,
			PublicationState: "active_stable", Title: "t", Summary: "s",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digestLinkedID, EpisodeID: &epLinkedID, Status: "llm_enriched",
			TriggerKind: "episode_closed", FromWatermark: 0, ToWatermark: 1,
			RepositoryID: nil, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"episode_id":"` + epLinkedID + `"}`,
		}); err != nil {
			return err
		}

		// Suppressed source_records + atom_from_source_observation relation.
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsSupAtom, SourceReceiptID: srcSupAtom,
			SourceInstanceID: "inst-1", SourceRevision: "rev-1", SourceRecordIdentity: "id-1",
			SourceSessionRef: "sess-1", SourceKind: "codex_rollout", ObservationRole: "user",
			ArchiveMode: "redacted", SourceSequence: 1, CasRef: "cas-1",
			ProtectedLength: 10, OriginalLength: 10, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			SuppressionRefHash: strPtr("sup-hash-atom"), ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsSupEp, SourceReceiptID: srcSupEp,
			SourceInstanceID: "inst-2", SourceRevision: "rev-1", SourceRecordIdentity: "id-2",
			SourceSessionRef: "sess-2", SourceKind: "codex_rollout", ObservationRole: "user",
			ArchiveMode: "redacted", SourceSequence: 1, CasRef: "cas-2",
			ProtectedLength: 10, OriginalLength: 10, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			SuppressionRefHash: strPtr("sup-hash-ep"), ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: "atom_from_source_observation",
			SourceID:     atomSupRev,
			TargetID:     obsSupAtom,
		}); err != nil {
			return err
		}
		if err := tx.Conn().Exec(`
			INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES
			  ('sup-hash-atom', 'atom', 'atom:forgotten-1'),
			  ('sup-hash-ep', 'atom', 'atom:forgotten-2')
		`); err != nil {
			return err
		}

		// Mark repoPurged in scope_purges.
		if err := tx.Conn().Exec(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES ('` + repoPurged + `', 1, 'purged', 1, 1, 0, 'job:purge-1', 100, 1, '{}')
		`); err != nil {
			return err
		}

		// Seed ONLY blocked repository_id = NULL search_docs first.
		seedNullRepoSearchDoc(t, tx, "doc-wt-disabled", "atom_revision", nil, nil, &wtDisabled, nil, "SECRET_WT_DIS", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-wt-revoked", "atom_revision", nil, nil, &wtRevoked, nil, "SECRET_WT_REV", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-wt-purged", "atom_revision", nil, nil, &wtPurged, nil, "SECRET_WT_PRG", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-ws-disabled", "atom_revision", nil, nil, nil, &taskWSDisabled, "SECRET_WS_DIS", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-ws-wt-revoked", "atom_revision", nil, nil, nil, &taskWSWtRevoked, "SECRET_WS_WT_REV", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-ep-revoked", "atom_revision", nil, nil, nil, &taskEpRevoked, "SECRET_EP_REV", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-attempt-purged", "atom_revision", nil, nil, nil, &taskAttemptPurged, "SECRET_ATT_PRG", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-binding-wt-disabled", "atom_revision", nil, nil, nil, &taskBindingWtDis, "SECRET_WB_DIS", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-payload-repo-disabled", "atom_revision", nil, nil, nil, &taskPayloadRepo, "SECRET_TP_REPO", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-payload-wt-revoked", "atom_revision", nil, nil, nil, &taskPayloadWt, "SECRET_TP_WT", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-payload-mixed", "atom_revision", nil, nil, nil, &taskMixed, "SECRET_TP_MIXED", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-atom-prov-task", "atom_revision", &atomProvRev, &atomProvID, nil, nil, "SECRET_ATOM_PROV", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-atom-suppressed-obs", "atom_revision", &atomSupRev, &atomSupID, nil, nil, "SECRET_ATOM_SUP", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-proc-prov-wt", "procedure_revision", &procProvRev, &procProvID, nil, nil, "SECRET_PROC_WT", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-digest-linked-ep", "semantic_digest", &digestLinkedID, &digestLinkedID, nil, nil, "SECRET_DIGEST_EP", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-ep-suppressed-obs", "work_episode", &epSupRev, &epSupID, nil, nil, "SECRET_EP_SUP", nowUS)
		return nil
	}); err != nil {
		t.Fatalf("seed blocked fixtures: %v", err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled = true
	embCfg.Model = "embed-auth"
	embCfg.Dimensions = 32
	embCfg.BatchSize = 16
	embCfg.DailyCallBudget = 100
	client := &recordingEmbeddingClient{model: "embed-auth", dim: 32, batchSize: 16}

	// Phase 1: ONLY blocked docs exist -> MUST issue 0 HTTP EmbedBatch calls and store 0 vectors!
	for i := 0; i < 5; i++ {
		prog, err := coord.RunOnce(ctx, embCfg, st, client, nil, nil, nowUS)
		if err != nil {
			t.Fatalf("blocked-only RunOnce %d: %v", i, err)
		}
		if !prog.Retryable {
			break
		}
	}
	calls, texts := client.snapshot()
	if calls != 0 || coord.EmbedCallCount() != 0 || len(texts) != 0 {
		t.Fatalf("blocked null-repo docs exfiltrated to EmbedBatch: calls=%d coordCalls=%d texts=%v",
			calls, coord.EmbedCallCount(), texts)
	}
	var gotHashes map[string]string
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		gotHashes, rErr = rx.ExistingVectorHashes("embed-auth", 32, blockedIDs)
		return rErr
	}); err != nil {
		t.Fatalf("ExistingVectorHashes blocked: %v", err)
	}
	if len(gotHashes) != 0 {
		t.Fatalf("blocked null-repo docs persisted vectors: %v", gotHashes)
	}

	// Phase 2: Add clean authorized repository_id = NULL docs (global, active task, active worktree).
	cleanIDs := []string{"doc-clean-global", "doc-clean-active-task", "doc-clean-active-wt"}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedNullRepoSearchDoc(t, tx, "doc-clean-global", "atom_revision", nil, nil, nil, nil, "AUTHORIZED_GLOBAL_DOC", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-clean-active-task", "atom_revision", nil, nil, nil, &taskActive, "AUTHORIZED_ACTIVE_TASK", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-clean-active-wt", "procedure_revision", nil, nil, &wtActive, nil, "AUTHORIZED_ACTIVE_WT", nowUS)
		return nil
	}); err != nil {
		t.Fatalf("seed clean docs: %v", err)
	}

	for i := 0; i < 10; i++ {
		prog, err := coord.RunOnce(ctx, embCfg, st, client, nil, nil, nowUS)
		if err != nil {
			t.Fatalf("mixed RunOnce %d: %v", i, err)
		}
		if !prog.Retryable {
			break
		}
	}
	calls, texts = client.snapshot()
	if calls != 1 || len(texts) != 3 {
		t.Fatalf("expected exactly 1 EmbedBatch call with 3 clean texts, got calls=%d texts=%v", calls, texts)
	}
	for _, txt := range texts {
		if strings.Contains(txt, "SECRET_") {
			t.Fatalf("blocked canary leaked into EmbedBatch: %q", txt)
		}
	}
	allIDs := append(append([]string(nil), blockedIDs...), cleanIDs...)
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		gotHashes, rErr = rx.ExistingVectorHashes("embed-auth", 32, allIDs)
		return rErr
	}); err != nil {
		t.Fatalf("ExistingVectorHashes mixed: %v", err)
	}
	for _, id := range blockedIDs {
		if _, ok := gotHashes[id]; ok {
			t.Fatalf("blocked doc %s persisted vector in search_vectors", id)
		}
	}
	for _, id := range cleanIDs {
		if _, ok := gotHashes[id]; !ok {
			t.Fatalf("clean authorized doc %s missing vector in search_vectors", id)
		}
	}
}

func TestEmbeddingBackfill_PostHTTPReAuthBlocksMidFlightNullRepoMutations(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC))
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(newPrivateDataDir(t), store.WithClock(clk.Now), store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	nowUS := clk.NowUS()
	ctx := context.Background()

	repoMidDisable := model.NewRepositoryID().String()
	repoMidRevoke := model.NewRepositoryID().String()
	repoMidPurge := model.NewRepositoryID().String()
	repoKeep := model.NewRepositoryID().String()

	wtMidRevoke := model.NewWorktreeID().String()
	taskMidDisable := model.NewTaskID().String()
	taskMidPurge := model.NewTaskID().String()
	taskKeep := model.NewTaskID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedBackfillRepo(t, tx, repoMidDisable, 201, false, false, nowUS)
		seedBackfillRepo(t, tx, repoMidRevoke, 202, false, false, nowUS)
		seedBackfillRepo(t, tx, repoMidPurge, 203, false, false, nowUS)
		seedBackfillRepo(t, tx, repoKeep, 204, false, false, nowUS)
		seedBackfillWorktree(t, tx, wtMidRevoke, repoMidRevoke, nowUS)

		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: taskMidDisable, RepositoryID: &repoMidDisable,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: taskKeep, RepositoryID: &repoKeep,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskMidPurge, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "goal", CreatedAtUS: nowUS,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoMidPurge + `"}]}`,
		}); err != nil {
			return err
		}

		seedNullRepoSearchDoc(t, tx, "doc-mid-disable", "atom_revision", nil, nil, nil, &taskMidDisable, "mid-flight disabled repo doc", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-mid-revoke", "atom_revision", nil, nil, &wtMidRevoke, nil, "mid-flight revoked repo doc", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-mid-purge", "atom_revision", nil, nil, nil, &taskMidPurge, "mid-flight purged repo doc", nowUS)
		seedNullRepoSearchDoc(t, tx, "doc-mid-keep", "atom_revision", nil, nil, nil, &taskKeep, "surviving active repo doc", nowUS)
		return nil
	}); err != nil {
		t.Fatalf("seed mid-flight fixtures: %v", err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	coord.BeforeEmbedHook = func(_ []string) {
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedBackfillRepo(t, tx, repoMidDisable, 201, true, false, nowUS+1)
			seedBackfillRepo(t, tx, repoMidRevoke, 202, false, true, nowUS+1)
			return nil
		}); err != nil {
			t.Errorf("mid-flight disable/revoke: %v", err)
		}
		if _, err := st.PurgeRepository(ctx, store.PurgeRepositoryRequest{
			RepositoryID: repoMidPurge,
			RecordedAtUS: nowUS + 2,
		}); err != nil {
			t.Errorf("mid-flight purge: %v", err)
		}
	}

	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled = true
	embCfg.Model = "embed-mid"
	embCfg.Dimensions = 32
	embCfg.BatchSize = 16
	embCfg.DailyCallBudget = 100
	client := &recordingEmbeddingClient{model: "embed-mid", dim: 32, batchSize: 16}

	if _, err := coord.RunOnce(ctx, embCfg, st, client, nil, nil, nowUS); err != nil {
		t.Fatalf("RunOnce mid-flight: %v", err)
	}

	var hashes map[string]string
	allIDs := []string{"doc-mid-disable", "doc-mid-revoke", "doc-mid-purge", "doc-mid-keep"}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		hashes, rErr = rx.ExistingVectorHashes("embed-mid", 32, allIDs)
		return rErr
	}); err != nil {
		t.Fatalf("ExistingVectorHashes mid-flight: %v", err)
	}
	for _, id := range []string{"doc-mid-disable", "doc-mid-revoke", "doc-mid-purge"} {
		if _, ok := hashes[id]; ok {
			t.Fatalf("mid-flight blocked doc %s persisted vector in search_vectors!", id)
		}
	}
	if _, ok := hashes["doc-mid-keep"]; !ok {
		t.Fatalf("surviving active doc doc-mid-keep missing vector in search_vectors")
	}
}

func TestEmbeddingBackfill_MonotonicUTCDayRejectsStalePreMidnightRollback(t *testing.T) {
	dayD := time.Date(2026, 12, 25, 23, 59, 0, 0, time.UTC)
	dayDPlus1 := time.Date(2026, 12, 26, 0, 5, 0, 0, time.UTC)
	dayDPlus2 := time.Date(2026, 12, 27, 0, 5, 0, 0, time.UTC)

	clk := newFakeClock(dayDPlus1)
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(newPrivateDataDir(t), store.WithClock(clk.Now), store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedNullRepoSearchDoc(t, tx, "doc-day-1", "atom_revision", nil, nil, nil, nil, "day budget doc 1", dayDPlus1.UnixMicro())
		seedNullRepoSearchDoc(t, tx, "doc-day-2", "atom_revision", nil, nil, nil, nil, "day budget doc 2", dayDPlus1.UnixMicro())
		seedNullRepoSearchDoc(t, tx, "doc-day-3", "atom_revision", nil, nil, nil, nil, "day budget doc 3", dayDPlus1.UnixMicro())
		return nil
	}); err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	coord := NewEmbeddingBackfillCoordinator()
	embCfg := config.DefaultConfig().Embedding
	embCfg.Enabled = true
	embCfg.Model = "embed-day"
	embCfg.Dimensions = 32
	embCfg.BatchSize = 1
	embCfg.DailyCallBudget = 1
	client := &recordingEmbeddingClient{model: "embed-day", dim: 32, batchSize: 1}

	// 1. Day D+1 consumes 1/1 daily call budget.
	if _, err := coord.RunOnce(ctx, embCfg, st, client, nil, nil, dayDPlus1.UnixMicro()); err != nil {
		t.Fatalf("Day D+1 RunOnce: %v", err)
	}
	if calls, _ := client.snapshot(); calls != 1 {
		t.Fatalf("expected 1 call on Day D+1, got %d", calls)
	}

	// 2. Stale pre-midnight Day D timestamp MUST be rejected without rolling dailyDay back!
	if _, err := coord.RunOnce(ctx, embCfg, st, client, nil, nil, dayD.UnixMicro()); err != nil {
		t.Fatalf("stale Day D RunOnce: %v", err)
	}
	if calls, _ := client.snapshot(); calls != 1 {
		t.Fatalf("stale Day D rolled dailyDay backwards and made extra call: calls=%d", calls)
	}

	// 3. Subsequent Day D+1 RunOnce MUST remain capped at DailyCallBudget=1 (0 extra calls)!
	if _, err := coord.RunOnce(ctx, embCfg, st, client, nil, nil, dayDPlus1.UnixMicro()+1_000_000); err != nil {
		t.Fatalf("second Day D+1 RunOnce: %v", err)
	}
	if calls, _ := client.snapshot(); calls != 1 {
		t.Fatalf("Day D+1 budget was reset after stale Day D: expected 1 total call, got %d", calls)
	}

	// Direct check: stale day never mutates even when budget > dailyCalls.
	staleDay := dayD.UnixMicro() / 86_400_000_000
	curDay := dayDPlus1.UnixMicro() / 86_400_000_000
	if !coord.isDailyBudgetExhausted(staleDay, 5) {
		t.Fatalf("expected isDailyBudgetExhausted(staleDay) == true")
	}
	if rem, ok := coord.consumeDailyCall(staleDay, 5); ok || rem != 0 {
		t.Fatalf("expected consumeDailyCall(staleDay) == (0, false), got (%d, %v)", rem, ok)
	}
	if coord.isDailyBudgetExhausted(curDay, 2) {
		t.Fatalf("expected curDay still valid with budget=2 after 1 call")
	}

	// 4. Advancing forward to Day D+2 resets dailyCalls cleanly and embeds the next doc.
	if _, err := coord.RunOnce(ctx, embCfg, st, client, nil, nil, dayDPlus2.UnixMicro()); err != nil {
		t.Fatalf("Day D+2 RunOnce: %v", err)
	}
	if calls, _ := client.snapshot(); calls != 2 {
		t.Fatalf("expected forward advance to Day D+2 to make 2nd call, got %d", calls)
	}
}
