//go:build linux

package work_and_segmentation_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/importer"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func TestDecoupledDigestHasDistillationSignal24281f95VsAtomReconcile(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	nowUS := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC).UnixMicro()

	// Seed 3 closed repository episodes with single-hop v2 digests that have:
	//   - has_exploration = true, outcome_score = 85, structured approach + key_insight
	//   - ZERO Atom candidates!
	// Commit 24281f95 invariant:
	//   - extract.DigestEligibleForAtomReconcile MUST be false -> extract.PlanJobsTx plans 0 jobs!
	//   - extract.DigestHasDistillationSignal MUST be true -> distill.PlanJobsTx plans 1 distillation job!
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		rStr := repoID.String()
		wStr := wtID.String()
		for i := 1; i <= 3; i++ {
			digID := model.NewSemanticDigestID()
			epID := model.NewWorkEpisodeID()
			epRev := model.NewRevisionID()
			obsID, _ := deriveObs(t, "inst-24281f95", "r1", string(rune('a'+i)))

			dig := model.SemanticDigest{
				SemanticDigestID:   digID,
				EpisodeID:          &epID,
				EpisodeRevisionID:  &epRev,
				TaskID:             &taskID,
				RepositoryID:       &repoID,
				WorktreeID:         &wtID,
				SchemaVersion:      model.SingleHopSchemaVersion,
				Status:             model.DigestStatusLLMEnriched,
				Trigger:            model.DigestTriggerEpisodeFinal,
				FromWatermark:      0,
				ToWatermark:        uint64(i * 10),
				SelectedDirectRefs: codec.NonNilSlice[string]{obsID.String()},
				CreatedAtUS:        nowUS + int64(i)*1_000,
				Application: model.SemanticDigestApplication{
					Approach:       strPtr("Investigated database deadlock and switched to single-writer transaction ordering."),
					KeyInsight:     strPtr("Acquire fence.RLock before reader pool permit to prevent deadlock."),
					OutcomeScore:   u8Ptr(85),
					HasExploration: boolPtr(true),
					Candidates:     codec.NonNilSlice[model.SemanticCandidate]{}, // ZERO atom candidates!
				},
			}
			ep := model.WorkEpisode{
				EpisodeID:             epID,
				RevisionID:            epRev,
				RevisionGeneration:    1,
				TaskID:                taskID,
				WorkstreamID:          wsID,
				RepositoryInstanceID:  &repoID,
				WorktreeInstanceID:    &wtID,
				PhaseContract:         model.PhaseContract{PhaseKind: model.PhaseDiagnose, PhaseLabel: "Diagnose lock", LocalGoal: "Resolve lock inversion"},
				LifecycleStatus:       model.EpisodeClosed,
				BoundaryStatus:        model.BoundaryConfirmed,
				SourceWatermark:       uint64(i * 10),
				SemanticWatermark:     uint64(i * 10),
				ConfirmationWatermark: uint64(i * 10),
				SessionIDs:            codec.NonNilSlice[string]{"sess-24281f95"},
				SemanticDigestRefs:    codec.NonNilSlice[string]{digID.String()},
				CaptureSummary:        model.DefaultCaptureSummary(),
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsID},
			}

			// Verify pure predicate decoupling directly on each pair.
			if extract.DigestEligibleForAtomReconcile(dig, ep) {
				t.Fatalf("v2 digest with 0 atom candidates must NOT pass DigestEligibleForAtomReconcile")
			}
			if !extract.DigestHasDistillationSignal(dig, ep) {
				t.Fatalf("24281f95 regression: v2 digest with 0 atom candidates + has_exploration=true MUST pass DigestHasDistillationSignal")
			}

			digRaw, err := codec.MarshalCanonical(dig)
			if err != nil {
				return err
			}
			epRaw, err := codec.MarshalCanonical(ep)
			if err != nil {
				return err
			}
			epIDStr := epID.String()
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID:        epRev.String(),
				EpisodeID:         epIDStr,
				IsCurrent:         true,
				TaskID:            taskID.String(),
				WorkstreamID:      wsID.String(),
				RepositoryID:      &rStr,
				WorktreeID:        &wStr,
				LifecycleStatus:   string(ep.LifecycleStatus),
				BoundaryStatus:    string(ep.BoundaryStatus),
				SourceWatermark:   int64(ep.SourceWatermark),
				SemanticWatermark: int64(ep.SemanticWatermark),
				OccurredAtUS:      nowUS + int64(i)*1_000,
				IngestedAtUS:      nowUS + int64(i)*1_000,
				PayloadJSON:       string(epRaw),
			}, "sess-24281f95"); err != nil {
				return err
			}
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: digID.String(),
				EpisodeID:        &epIDStr,
				Status:           string(dig.Status),
				TriggerKind:      string(dig.Trigger),
				FromWatermark:    int64(dig.FromWatermark),
				ToWatermark:      int64(dig.ToWatermark),
				RepositoryID:     &rStr,
				WorktreeID:       &wStr,
				CreatedAtUS:      dig.CreatedAtUS,
				OccurredAtUS:     dig.CreatedAtUS,
				IngestedAtUS:     dig.CreatedAtUS,
				PayloadJSON:      string(digRaw),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed 24281f95 digests: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
	var cfgHash [32]byte
	cfgHash[0] = 0x95

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		extJobs, err := extract.PlanJobsTx(rx, cfg, cfgHash, time.Minute, 10, nowUS)
		if err != nil {
			return err
		}
		if len(extJobs) != 0 {
			t.Fatalf("extract.PlanJobsTx should plan 0 jobs for 0-atom v2 digests, got %d", len(extJobs))
		}

		collected, err := distill.CollectRepoDigests(rx)
		if err != nil {
			return err
		}
		if len(collected[repoID]) != 3 {
			t.Fatalf("distill.CollectRepoDigests found %d digests for repo, want 3", len(collected[repoID]))
		}

		distillJobs, err := distill.PlanJobsTx(rx, cfg, cfgHash, time.Minute, 10, nowUS)
		if err != nil {
			return err
		}
		if len(distillJobs) != 1 {
			t.Fatalf("24281f95 regression: distill.PlanJobsTx planned %d jobs for 3 exploration v2 digests, want 1", len(distillJobs))
		}

		// Bidirectional decoupling: a v2 digest WITH an Atom candidate but has_exploration=false
		// passes DigestEligibleForAtomReconcile while failing DigestHasDistillationSignal!
		obsAtom, _ := deriveObs(t, "inst-atom-only", "r1", "a")
		epAtom := model.WorkEpisode{
			EpisodeID:             model.NewWorkEpisodeID(),
			RevisionID:            model.NewRevisionID(),
			TaskID:                taskID,
			WorkstreamID:          wsID,
			RepositoryInstanceID:  &repoID,
			LifecycleStatus:       model.EpisodeClosed,
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsAtom},
		}
		digAtomOnly := model.SemanticDigest{
			SemanticDigestID:   model.NewSemanticDigestID(),
			SchemaVersion:      model.SingleHopSchemaVersion,
			Status:             model.DigestStatusLLMEnriched,
			SelectedDirectRefs: codec.NonNilSlice[string]{obsAtom.String()},
			Application: model.SemanticDigestApplication{
				Approach:          strPtr("Routine fix emitting a single explicit constraint."),
				HasExploration:    boolPtr(false),
				HasUserCorrection: boolPtr(false),
				Candidates: codec.NonNilSlice[model.SemanticCandidate]{
					{
						Kind: model.CandidateKindAtomProposal,
						AtomPayload: &model.AtomProposalPayload{
							Operation: model.ProposalOpCreate,
							Draft:     &model.AtomDraft{Kind: model.AtomKindFact},
						},
					},
				},
			},
		}
		if !extract.DigestEligibleForAtomReconcile(digAtomOnly, epAtom) {
			t.Fatalf("v2 digest with Atom candidate must pass DigestEligibleForAtomReconcile")
		}
		if extract.DigestHasDistillationSignal(digAtomOnly, epAtom) {
			t.Fatalf("v2 digest with has_exploration=false and has_user_correction=false must NOT pass DigestHasDistillationSignal")
		}
		return nil
	}); err != nil {
		t.Fatalf("plan decoupling check: %v", err)
	}
}

func TestSourceStartBoundaryCatalogResolutionAndWorkIdentityRelationalInvariants(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	key, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC))

	// Create 3 workspaces: trusted git repo, untrusted git repo, and non-git dir.
	trustedRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "trusted-repo"))
	trustedSHA := trustedRepo.CommitFile(t, "main.go", []byte("package main\n"), "init")

	untrustedRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "untrusted-repo"))
	untrustedRepo.CommitFile(t, "secret.txt", []byte("private\n"), "init")

	nonGitDir := filepath.Join(env.Root, "plain-notes")
	testkit.Mkdir700(t, nonGitDir)

	codexFx := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	piFx := testkit.NewPiFixtureRoot(t, env.HomeDir)

	// Configure Codex config.toml explicitly marking untrustedRepo as untrusted
	// while leaving trustedRepo unlisted (default-trust!).
	codexCfgTOML := "[projects.\"" + untrustedRepo.Dir + "\"]\ntrust_level = \"untrusted\"\n"
	testkit.WriteFile600(t, filepath.Join(codexFx.CodexHome, "config.toml"), []byte(codexCfgTOML))

	rTrusted := codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       trustedRepo.Dir,
		Timestamp: clk.Now(),
		Git:       &testkit.CodexGitMeta{CommitHash: trustedSHA, Branch: "main"},
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(clk.Now(), "work in trusted repo")},
	})
	rUntrusted := codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       untrustedRepo.Dir,
		Timestamp: clk.Now().Add(time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(clk.Now(), "work in untrusted repo")},
	})
	rNonGit := codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       nonGitDir,
		Timestamp: clk.Now().Add(2 * time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(clk.Now(), "work in non-git dir")},
	})

	codexAd := codex.New()
	piAd := pi.New()
	t.Cleanup(func() { _ = codexAd.Close() })

	auth := repo.NewCurrentConfigAuthority(codexFx.CodexHome, piFx.AgentDir, filepath.Join(env.HomeDir, ".gemini", "config"))
	deps := &importer.Dependencies{
		Store:     st,
		DeviceKey: key,
		Ingest:    ingest.NewService(st, key, ingest.WithClock(clk.Now)),
		Authority: auth,
		GitProbe:  repo.DefaultGitProbe{},
		Policy:    config.DefaultConfig().SessionImport,
		Adapters: map[adapter.HostKind]adapter.HostAdapter{
			adapter.HostCodex: codexAd,
			adapter.HostPi:    piAd,
		},
		RootsProvider: func() []importer.CatalogRoot {
			return []importer.CatalogRoot{
				{HostKind: adapter.HostCodex, RootPath: codexFx.SessionsDir, State: importer.RootStateReady},
				{HostKind: adapter.HostPi, RootPath: piFx.SessionsDir, State: importer.RootStateReady},
			}
		},
		Clock:   clk.Now,
		HomeDir: env.HomeDir,
	}
	cat := importer.NewCatalogService(deps)
	t.Cleanup(func() { _ = cat.Close() })

	// Refresh resolves source_start_boundary workspace kinds across all 3 Codex sessions!
	if _, err := cat.Refresh(ctx); err != nil {
		t.Fatalf("CatalogService.Refresh: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{Limit: 16})
		if err != nil {
			return err
		}
		bySession := make(map[string]store.Session, len(page.Items))
		for _, s := range page.Items {
			bySession[s.SessionID] = s
		}
		sTrusted, ok1 := bySession[rTrusted.ThreadID]
		sUntrusted, ok2 := bySession[rUntrusted.ThreadID]
		sNonGit, ok3 := bySession[rNonGit.ThreadID]
		if !ok1 || !ok2 || !ok3 {
			t.Fatalf("expected all 3 sessions in catalog, got %+v", bySession)
		}
		if sTrusted.WorkspaceResolutionKind != importer.WorkspaceResolutionRepository || sTrusted.ResolvedRepositoryID == nil || sTrusted.ResolvedWorktreeID == nil {
			t.Fatalf("trusted repo session did not resolve repository+worktree: %+v", sTrusted)
		}
		if sUntrusted.BodyState != importer.BodyStateBlockedUntrusted {
			t.Fatalf("untrusted repo session body_state=%q want blocked_untrusted", sUntrusted.BodyState)
		}
		if sNonGit.WorkspaceResolutionKind != importer.WorkspaceResolutionNonRepository || sNonGit.ResolvedRepositoryID != nil {
			t.Fatalf("non-git session resolution mismatch: %+v", sNonGit)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify catalog resolution: %v", err)
	}

	// Relational Work Identity invariants:
	// - One session holds two distinct workstreams in distinct open episodes.
	// - Completed task continuation creates a new TaskID without mutating the closed task.
	// - Checkpoints attach idempotently to episode revision and persist across reopen.
	task1 := model.NewTaskID().String()
	task1Cont := model.NewTaskID().String()
	ws1 := model.NewWorkstreamID().String()
	ws2 := model.NewWorkstreamID().String()
	ep1 := model.NewWorkEpisodeID().String()
	ep1Rev := model.NewRevisionID().String()
	ep2 := model.NewWorkEpisodeID().String()
	ep2Rev := model.NewRevisionID().String()
	att1 := model.NewAttemptID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: task1, IsCurrent: true,
			Lifecycle: "completed", CanonicalGoal: "Initial completed task",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		// Continuation allocates new TaskID without mutating task1.
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: task1Cont, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "Follow-up task",
			CreatedAtUS: 200, OccurredAtUS: 200, IngestedAtUS: 200,
			PayloadJSON: `{"continuation_of_task_id":"` + task1 + `"}`,
		}); err != nil {
			return err
		}
		for _, ws := range []store.Workstream{
			{RevisionID: model.NewRevisionID().String(), WorkstreamID: ws1, IsCurrent: true, TaskID: task1Cont, Status: "active", PayloadJSON: `{}`},
			{RevisionID: model.NewRevisionID().String(), WorkstreamID: ws2, IsCurrent: true, TaskID: task1Cont, Status: "active", PayloadJSON: `{}`},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return err
			}
		}
		for _, ep := range []store.WorkEpisode{
			{RevisionID: ep1Rev, EpisodeID: ep1, IsCurrent: true, TaskID: task1Cont, WorkstreamID: ws1, LifecycleStatus: "open", BoundaryStatus: "open", SourceWatermark: 10, OccurredAtUS: 210, IngestedAtUS: 210, PayloadJSON: `{}`},
			{RevisionID: ep2Rev, EpisodeID: ep2, IsCurrent: true, TaskID: task1Cont, WorkstreamID: ws2, LifecycleStatus: "open", BoundaryStatus: "open", SourceWatermark: 20, OccurredAtUS: 220, IngestedAtUS: 220, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertWorkEpisode(ep, "sess-two-ws"); err != nil {
				return err
			}
		}
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID: model.NewRevisionID().String(), AttemptID: att1, IsCurrent: true,
			TaskID: task1Cont, WorkstreamID: ws1, EpisodeID: &ep1,
			LifecycleStatus: "completed", Actionable: true, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		// Idempotent checkpoint upsert (same CheckpointKey twice -> single row).
		cp := store.WorkCheckpoint{CheckpointKey: "cp:ep1:1", EpisodeRevisionID: ep1Rev, PayloadJSON: `{"step":"verified"}`}
		if err := tx.UpsertWorkCheckpoint(cp); err != nil {
			return err
		}
		return tx.UpsertWorkCheckpoint(cp)
	}); err != nil {
		t.Fatalf("seed work identity rows: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		tClosed, err := rx.GetCurrentTask(task1)
		if err != nil || tClosed.Lifecycle != "completed" {
			t.Fatalf("completed task1 mutated: %+v err=%v", tClosed, err)
		}
		tCont, err := rx.GetCurrentTask(task1Cont)
		if err != nil || tCont.Lifecycle != "active" {
			t.Fatalf("continuation task1Cont missing: %+v err=%v", tCont, err)
		}
		page, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: "sess-two-ws", Descending: false, Limit: 10})
		if err != nil || len(page.Items) != 2 || page.Items[0].Episode.WorkstreamID == page.Items[1].Episode.WorkstreamID {
			t.Fatalf("expected 2 distinct open workstream episodes in one session, got %+v err=%v", page, err)
		}
		cps, err := rx.ListWorkCheckpointsByEpisode(ep1Rev, 10)
		if err != nil || len(cps) != 1 || cps[0].CheckpointKey != "cp:ep1:1" {
			t.Fatalf("expected 1 idempotent checkpoint for ep1Rev, got %+v err=%v", cps, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify work identity invariants: %v", err)
	}
}
