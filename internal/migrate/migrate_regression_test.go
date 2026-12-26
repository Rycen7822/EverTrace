package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
)

// TestMigrateDerivationRunQuotaUsagePreserved verifies BUG-043 (#709):
// canonical `quota_usage` is preserved into derivation_runs.usage_json (and
// store.ReadDailyLLMUsage), with legacy `usage` accepted only as fallback when
// `quota_usage` is absent/null.
func TestMigrateDerivationRunQuotaUsagePreserved(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)
	const dayBaseUS = int64(1_700_000_000_000_000)

	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	srunCanonical := model.NewSemanticDerivationRunID()
	srunFallback := model.NewSemanticDerivationRunID()
	srunPrecedence := model.NewSemanticDerivationRunID()
	srunNull := model.NewSemanticDerivationRunID()
	srunFailed := model.NewSemanticDerivationRunID()

	// 1. Canonical model.SemanticDerivationRun with `quota_usage` only (BUG-043 repro).
	seq1 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:semantic_derivation_run:" + srunCanonical.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "semantic_derivation_run", ObjectID: strPtr(srunCanonical.String()),
		PayloadJSON: wrapEnvelope("semantic_derivation_run_recorded", map[string]any{
			"derivation_run_id":   srunCanonical.String(),
			"episode_id":          epID.String(),
			"episode_revision_id": epRev.String(),
			"to_watermark":        10,
			"status":              "succeeded",
			"job_fingerprint":     [32]byte{0x11},
			"created_at_us":       dayBaseUS + 1000,
			"quota_usage": map[string]any{
				"input_tokens":  1234,
				"output_tokens": 567,
				"calls":         2,
				"wall_time_us":  89000,
			},
		}),
		Seq: seq1, CodecTag: TagZstdDictV1,
	})

	// 2. Legacy fallback with only `usage` key.
	seq2 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:semantic_derivation_run:" + srunFallback.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "semantic_derivation_run", ObjectID: strPtr(srunFallback.String()),
		PayloadJSON: wrapEnvelope("semantic_derivation_run_recorded", map[string]any{
			"derivation_run_id": srunFallback.String(),
			"episode_id":        epID.String(),
			"to_watermark":      20,
			"status":            "succeeded",
			"created_at_us":     dayBaseUS + 2000,
			"usage": map[string]any{
				"input_tokens":  100,
				"output_tokens": 50,
				"calls":         1,
				"wall_time_us":  5000,
			},
		}),
		Seq: seq2, CodecTag: TagZstdDictV1,
	})

	// 3. Both `quota_usage` and `usage` present -> `quota_usage` MUST win.
	seq3 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:semantic_derivation_run:" + srunPrecedence.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "semantic_derivation_run", ObjectID: strPtr(srunPrecedence.String()),
		PayloadJSON: wrapEnvelope("semantic_derivation_run_recorded", map[string]any{
			"derivation_run_id": srunPrecedence.String(),
			"episode_id":        epID.String(),
			"to_watermark":      30,
			"status":            "succeeded",
			"created_at_us":     dayBaseUS + 3000,
			"quota_usage": map[string]any{
				"input_tokens":  300,
				"output_tokens": 40,
				"calls":         3,
				"wall_time_us":  6000,
			},
			"usage": map[string]any{
				"input_tokens":  99999,
				"output_tokens": 99999,
				"calls":         99,
				"wall_time_us":  99999,
			},
		}),
		Seq: seq3, CodecTag: TagZstdDictV1,
	})

	// 4. Null quota_usage and null usage -> defaults cleanly to "{}".
	seq4 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:semantic_derivation_run:" + srunNull.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "semantic_derivation_run", ObjectID: strPtr(srunNull.String()),
		PayloadJSON: wrapEnvelope("semantic_derivation_run_recorded", map[string]any{
			"derivation_run_id": srunNull.String(),
			"episode_id":        epID.String(),
			"to_watermark":      40,
			"status":            "succeeded",
			"created_at_us":     dayBaseUS + 4000,
			"quota_usage":       nil,
			"usage":             nil,
		}),
		Seq: seq4, CodecTag: TagZstdDictV1,
	})

	// 5. Failed derivation run with quota_usage -> still skipped.
	seq5 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:semantic_derivation_run:" + srunFailed.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "semantic_derivation_run", ObjectID: strPtr(srunFailed.String()),
		PayloadJSON: wrapEnvelope("semantic_derivation_run_recorded", map[string]any{
			"derivation_run_id": srunFailed.String(),
			"episode_id":        epID.String(),
			"to_watermark":      50,
			"status":            "provider_failed",
			"created_at_us":     dayBaseUS + 5000,
			"quota_usage": map[string]any{
				"input_tokens": 7777, "output_tokens": 7777, "calls": 7, "wall_time_us": 7777,
			},
		}),
		Seq: seq5, CodecTag: TagZstdDictV1,
	})

	b.sealMeta(seq5)
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-bug043")
	rep, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir: b.dataDir,
		TargetDataDir: targetDir,
	})
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if rep.Counts.DerivationRunsSucceeded != 4 || rep.Counts.SkippedFailedDerivationRuns != 1 {
		t.Fatalf("unexpected derivation run counts: %+v", rep.Counts)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	daily, _, err := st.ReadDailyLLMUsage(context.Background(), dayBaseUS+5000, "")
	if err != nil {
		t.Fatalf("ReadDailyLLMUsage: %v", err)
	}
	want := model.DerivationQuotaUsage{
		InputTokens:  1234 + 100 + 300,
		OutputTokens: 567 + 50 + 40,
		Calls:        2 + 1 + 3,
		WallTimeUS:   89000 + 5000 + 6000,
	}
	if daily != want {
		t.Fatalf("ReadDailyLLMUsage = %+v, want %+v", daily, want)
	}

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT usage_json FROM derivation_runs WHERE derivation_run_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, srunCanonical.String())
		if !stmt.Step() {
			t.Fatalf("missing canonical derivation run %s", srunCanonical)
		}
		var got model.DerivationQuotaUsage
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &got); err != nil {
			t.Fatalf("unmarshal usage_json: %v", err)
		}
		if got.InputTokens != 1234 || got.OutputTokens != 567 || got.Calls != 2 || got.WallTimeUS != 89000 {
			t.Fatalf("canonical derivation run usage_json = %+v, want 1234/567/2/89000", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateAllPurgedChildEventsAndRelationPrefixes verifies BUG-044 (#710):
//  1. When ALL procedures belong to purged repos (len(liveProcRevs) == 0),
//     procedure_state_events, procedure_usages, and procedure_negative_evidence
//     do NOT resurrect into v2.
//  2. When ALL recall_needs belong to purged repos (len(liveNeedIDs) == 0),
//     recall_ledger_events from journal_events do NOT resurrect into v2.
//  3. isOrphanedRelationEndpoint checks canonical "coremem:" and "scenario:"
//     (and all other migrated/dormant entity prefixes), plus purged bare
//     revision IDs, dropping relations to purged core_memberships, purged bare
//     revisions, and dormant scenarios/wikis while preserving live edges.
func TestMigrateAllPurgedChildEventsAndRelationPrefixes(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)

	repoPurged := model.NewRepositoryID()
	repoLive := model.NewRepositoryID()
	wtPurged := model.NewWorktreeID()
	wtLive := model.NewWorktreeID()
	wtsPurged := model.NewWorktreeSnapshotID()
	wtsLive := model.NewWorktreeSnapshotID()
	wttPurged := model.NewWorktreeTransitionID()
	wttLive := model.NewWorktreeTransitionID()

	// Purge repoPurged.
	seqPurge := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:scope_purge:repository:" + repoPurged.String(), RowClass: "projection",
		ObjectKind: "scope_purge_progress", ObjectID: strPtr(repoPurged.String()),
		PayloadJSON: wrapEnvelope("scope_purge_progress_recorded", map[string]any{
			"schema_version": 1,
			"target": map[string]any{
				"kind": "repository", "repository_id": repoPurged.String(), "repository_revision": 1,
			},
			"confirmation_frontier": seqPurge,
			"deletion_generation":   1,
			"stage":                 "purged",
			"next_ordinal":          1,
			"purge_job_id":          model.NewJobID().String(),
			"recorded_at_us":        1000,
		}),
		Seq: seqPurge, CodecTag: TagZstdDictV1,
	})

	// Live repo + live worktree + live snapshot + live transition; purged repo + purged worktree/snapshot/transition.
	for _, repoID := range []model.RepositoryID{repoLive, repoPurged} {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:repository:" + repoID.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "repository", ObjectID: strPtr(repoID.String()),
			RepositoryID: strPtr(repoID.String()),
			PayloadJSON: wrapEnvelope("repository_instance_recorded", map[string]any{
				"repository_id": repoID.String(), "repository_revision": 1,
				"current_path": "/tmp/" + repoID.String(), "recorded_at_us": 1000,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	for _, spec := range []struct {
		wt   model.WorktreeID
		repo model.RepositoryID
		snap model.WorktreeSnapshotID
		tr   model.WorktreeTransitionID
	}{
		{wtLive, repoLive, wtsLive, wttLive},
		{wtPurged, repoPurged, wtsPurged, wttPurged},
	} {
		seqWT := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:worktree:" + spec.wt.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "worktree", ObjectID: strPtr(spec.wt.String()),
			RepositoryID: strPtr(spec.repo.String()), WorktreeID: strPtr(spec.wt.String()),
			PayloadJSON: wrapEnvelope("worktree_instance_recorded", map[string]any{
				"worktree_instance_id": spec.wt.String(), "worktree_revision": 1,
				"repository_instance_id": spec.repo.String(), "kind": "primary", "lifecycle": "active",
				"recorded_at_us": 1000,
			}),
			Seq: seqWT, CodecTag: TagZstdDictV1,
		})
		seqSnap := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:worktree_snapshot:" + spec.snap.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "worktree_snapshot", ObjectID: strPtr(spec.snap.String()),
			RepositoryID: strPtr(spec.repo.String()), WorktreeID: strPtr(spec.wt.String()),
			PayloadJSON: wrapEnvelope("worktree_snapshot_recorded", map[string]any{
				"worktree_snapshot_id": spec.snap.String(), "worktree_instance_id": spec.wt.String(),
				"capture_status": "clean", "captured_at_us": 1000,
			}),
			Seq: seqSnap, CodecTag: TagZstdDictV1,
		})
		seqTr := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:worktree_transition:" + spec.tr.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "worktree_transition", ObjectID: strPtr(spec.tr.String()),
			RepositoryID: strPtr(spec.repo.String()), WorktreeID: strPtr(spec.wt.String()),
			PayloadJSON: wrapEnvelope("worktree_transition_recorded", map[string]any{
				"worktree_transition_id": spec.tr.String(), "transition_revision": 1,
				"from_worktree_instance_id": spec.wt.String(), "to_worktree_instance_id": spec.wt.String(),
				"kind": "branch_switch", "lineage_assessment": "same_lineage", "source_watermark": 1,
			}),
			Seq: seqTr, CodecTag: TagZstdDictV1,
		})
	}

	// ONLY procedure in DB belongs to repoPurged -> len(liveProcRevs) == 0!
	procPurged := model.NewProcedureID()
	procPurgedRev := model.NewRevisionID()
	seqProc := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:procedure:" + procPurged.String() + ":" + procPurgedRev.String(), RowClass: "object",
		ObjectFamily: strPtr("procedure"), ObjectKind: "procedure_revision",
		ObjectID: strPtr(procPurged.String()), CurrentRevID: strPtr(procPurgedRev.String()),
		RepositoryID: strPtr(repoPurged.String()),
		PayloadJSON: wrapEnvelope("procedure_revision_recorded", map[string]any{
			"procedure_id": procPurged.String(), "revision_id": procPurgedRev.String(),
			"draft": map[string]any{
				"scope": map[string]any{"kind": "repository", "repository_id": repoPurged.String()},
				"title": "Purged Proc", "summary": "Belongs to purged repo",
			},
			"created_at_us": 1000,
		}),
		Seq: seqProc, CodecTag: TagZstdDictV1,
	})

	// Procedure state event, usage (with nil repository_id), and negative evidence (with nil local_context) for purged proc.
	seqPS := b.nextSeq()
	psID := model.NewRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:procedure_state:" + psID.String(), RowClass: "object",
		ObjectFamily: strPtr("procedure"), ObjectKind: "procedure_state_event",
		PayloadJSON: wrapEnvelope("procedure_state_recorded", map[string]any{
			"state_event_id": psID.String(), "procedure_revision_id": procPurgedRev.String(),
			"to_state": "active_stable", "reason": "promoted", "created_at_us": 1010,
		}),
		Seq: seqPS, CodecTag: TagZstdDictV1,
	})
	seqPU := b.nextSeq()
	puID := model.NewProcedureUsageID()
	puRev := model.NewRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:procedure_usage:" + puRev.String(), RowClass: "object",
		ObjectFamily: strPtr("procedure"), ObjectKind: "procedure_usage_revision",
		PayloadJSON: wrapEnvelope("procedure_usage_recorded", map[string]any{
			"usage_revision_id": puRev.String(), "procedure_usage_id": puID.String(),
			"procedure_revision_id": procPurgedRev.String(), "task_id": model.NewTaskID().String(),
			"workstream_id": model.NewWorkstreamID().String(), "outcome_supported": "supported",
			"local_context": map[string]any{},
		}),
		Seq: seqPU, CodecTag: TagZstdDictV1,
	})
	seqPN := b.nextSeq()
	pnID := model.NewProcedureNegativeEvidenceID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:procedure_negative:" + pnID.String(), RowClass: "object",
		ObjectFamily: strPtr("procedure"), ObjectKind: "procedure_negative_evidence",
		PayloadJSON: wrapEnvelope("procedure_negative_evidence_recorded", map[string]any{
			"negative_evidence_id": pnID.String(), "procedure_revision_id": procPurgedRev.String(),
			"task_id": model.NewTaskID().String(), "level": "hard",
		}),
		Seq: seqPN, CodecTag: TagZstdDictV1,
	})

	// ONLY recall_need belongs to repoPurged -> len(liveNeedIDs) == 0!
	needPurged := model.NewRecallNeedID()
	needGhost := model.NewRecallNeedID()
	seqNeed := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:recall_need:" + needPurged.String(), RowClass: "runtime",
		ObjectKind: "recall_need", RepositoryID: strPtr(repoPurged.String()),
		PayloadJSON: wrapEnvelope("recall_need", map[string]any{
			"recall_need_id": needPurged.String(), "revision_id": model.NewRevisionID().String(),
			"session_id": "s-purged", "execution_lane_id": model.NewExecutionLaneID().String(),
			"task_id": model.NewTaskID().String(), "workstream_id": model.NewWorkstreamID().String(),
			"episode_revision_id": model.NewRevisionID().String(), "repository_id": repoPurged.String(),
			"obligation_state": "active", "delivery_state": "detected", "agent_response": "not_retrieved",
		}),
		Seq: seqNeed, CodecTag: TagZstdDictV1,
	})
	// Recall ledger events in journal_events for BOTH purged need and already-deleted ghost need.
	for _, nid := range []model.RecallNeedID{needPurged, needGhost} {
		seqEv := b.nextSeq()
		b.addJournalEvent(seqEv, "recall_ledger_recorded_v1", 1200, 1201, wrapEnvelope("recall_ledger_recorded", map[string]any{
			"kind": "need_recorded",
			"need": map[string]any{"recall_need_id": nid.String()},
		}), TagZstdDictV1)
	}

	// Live atom + purged atom + live coremem + purged coremem + dormant scenario + dormant wiki.
	atomLive := model.NewAtomID()
	atomLiveRev := model.NewRevisionID()
	atomPurged := model.NewAtomID()
	atomPurgedRev := model.NewRevisionID()
	for _, spec := range []struct {
		id   model.AtomID
		rev  model.RevisionID
		repo model.RepositoryID
	}{
		{atomLive, atomLiveRev, repoLive},
		{atomPurged, atomPurgedRev, repoPurged},
	} {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:atom:atom_revision:" + spec.rev.String(), RowClass: "object",
			ObjectFamily: strPtr("atom"), ObjectKind: "atom_revision",
			ObjectID: strPtr(spec.id.String()), CurrentRevID: strPtr(spec.rev.String()),
			RepositoryID: strPtr(spec.repo.String()),
			PayloadJSON: wrapEnvelope("atom_recorded", map[string]any{
				"atom_id": spec.id.String(), "revision_id": spec.rev.String(), "kind": "fact",
				"epistemic_status": "verified", "lifecycle_status": "active", "authority": "user_explicit",
				"value":         map[string]any{"text": "atom " + spec.id.String(), "subject": "s", "predicate": "p"},
				"scope":         map[string]any{"kind": "repository", "repository_instance_id": spec.repo.String()},
				"created_at_us": 1000,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}

	cmLive := model.NewCoreMembershipID()
	cmLiveRev := model.NewRevisionID()
	cmPurged := model.NewCoreMembershipID()
	cmPurgedRev := model.NewRevisionID()
	for _, spec := range []struct {
		id      model.CoreMembershipID
		rev     model.RevisionID
		atomRev model.RevisionID
		repo    model.RepositoryID
	}{
		{cmLive, cmLiveRev, atomLiveRev, repoLive},
		{cmPurged, cmPurgedRev, atomPurgedRev, repoPurged},
	} {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:atom:core_membership:" + spec.rev.String(), RowClass: "object",
			ObjectFamily: strPtr("atom"), ObjectKind: "core_membership",
			ObjectID: strPtr(spec.id.String()), CurrentRevID: strPtr(spec.rev.String()),
			RepositoryID: strPtr(spec.repo.String()),
			PayloadJSON: wrapEnvelope("core_membership_recorded", map[string]any{
				"core_membership_id": spec.id.String(), "membership_revision_id": spec.rev.String(),
				"atom_revision_id":     spec.atomRev.String(),
				"scope_identity":       map[string]any{"kind": "repository", "id": spec.repo.String()},
				"support_contract_ref": model.NewRevisionID().String(),
				"active":               true,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}

	scenarioID := model.ScenarioID("scenario:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	wikiID := model.WikiProjectionID("wiki:" + "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	seqScn := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:scenario:" + scenarioID.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "scenario", ObjectID: strPtr(scenarioID.String()),
		PayloadJSON: `{}`, Seq: seqScn, CodecTag: 0,
	})

	// Relations: ONLY the 2 live edges must survive; ALL 6 orphaned/purged/dormant edges must be dropped!
	b.addRelation("core_membership_to_atom_revision", cmLive.String(), atomLiveRev.String(), b.nextSeq())      // LIVE
	b.addRelation("transition_from_snapshot", fmt.Sprintf("%s@1", wttLive), wtsLive.String(), b.nextSeq())     // LIVE (numbered rev!)
	b.addRelation("core_membership_to_atom_revision", cmPurged.String(), atomLiveRev.String(), b.nextSeq())    // DROP: purged coremem:
	b.addRelation("core_membership_to_atom_revision", cmPurgedRev.String(), atomLiveRev.String(), b.nextSeq()) // DROP: purged bare rev
	b.addRelation("atom_supports", atomLiveRev.String(), atomPurgedRev.String(), b.nextSeq())                  // DROP: purged bare atom rev
	b.addRelation("scenario_contains_atom", scenarioID.String(), atomLive.String(), b.nextSeq())               // DROP: dormant scenario:
	b.addRelation("wiki_references_atom", wikiID.String(), atomLive.String(), b.nextSeq())                     // DROP: dormant wiki:
	b.addRelation("transition_from_snapshot", fmt.Sprintf("%s@1", wttPurged), wtsPurged.String(), b.nextSeq()) // DROP: purged wtt:/wts:

	b.sealMeta(b.seq)
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-bug044")
	rep, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir: b.dataDir,
		TargetDataDir: targetDir,
	})
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if rep.Counts.ProcedureStateEvents != 0 || rep.Counts.ProcedureUsages != 0 || rep.Counts.ProcedureNegativeEvidence != 0 {
		t.Fatalf("purged procedure child rows resurrected: %+v", rep.Counts)
	}
	if rep.Counts.RecallNeeds != 0 || rep.Counts.RecallLedgerEvents != 0 {
		t.Fatalf("purged recall rows resurrected: %+v", rep.Counts)
	}
	if rep.Counts.Relations != 2 {
		t.Fatalf("report.Counts.Relations = %d, want 2 (kinds=%+v)", rep.Counts.Relations, rep.Counts.RelationKinds)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		for _, tbl := range []string{
			"procedures", "procedure_state_events", "procedure_usages",
			"procedure_negative_evidence", "recall_needs", "recall_ledger_events",
		} {
			n, err := sqliteutil.QuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tbl)
			if err != nil {
				return err
			}
			if n != 0 {
				t.Fatalf("table %s leaked %d rows when all parents belonged to purged repo", tbl, n)
			}
		}

		stmt, _, err := rx.Conn().Prepare(`SELECT relation_kind, source_id, target_id FROM relations ORDER BY relation_kind, source_id, target_id`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		var got []string
		for stmt.Step() {
			got = append(got, stmt.ColumnText(0)+"|"+stmt.ColumnText(1)+"|"+stmt.ColumnText(2))
		}
		want := []string{
			"core_membership_to_atom_revision|" + cmLive.String() + "|" + atomLiveRev.String(),
			"transition_from_snapshot|" + fmt.Sprintf("%s@1", wttLive) + "|" + wtsLive.String(),
		}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("migrated relations = %v, want %v", got, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateRecallNeedDowngradeSyncsPayloadJSON verifies BUG-045 (#711):
// downgrading claimed_for_boundary -> presentation_unknown and
// retrieval_claimed -> retrieval_unknown updates BOTH SQL columns AND
// recall_needs.payload_json, preserving active_presentation_attempt_id and
// active_retrieval_request_id so model.RecallNeed.Validate() succeeds, while
// leaving emitted/returned/scheduled needs untouched.
func TestMigrateRecallNeedDowngradeSyncsPayloadJSON(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	laneID := model.NewExecutionLaneID()
	epRev := model.NewRevisionID()
	srcRev := model.NewRevisionID()

	makeNeed := func(
		delivery model.RecallDeliveryState,
		resp model.RecallAgentResponse,
		attID *model.PresentationAttemptID,
		reqID *string,
		boundary string,
	) model.RecallNeed {
		t.Helper()
		n := model.RecallNeed{
			RecallNeedID:       model.NewRecallNeedID(),
			RevisionID:         model.NewRevisionID(),
			TriggerFamily:      model.TriggerProspectiveObligation,
			SourceRevisionIDs:  codec.NonNilSlice[model.RevisionID]{srcRev},
			MatchedContractIDs: codec.NonNilSlice[[32]byte]{{0x22}},
			SessionID:          "sess-recall-sync",
			ExecutionLaneID:    laneID,
			TaskID:             taskID,
			WorkstreamID:       wsID,
			EpisodeRevisionID:  epRev,
			RepositoryID:       &repoID,
			WorktreeID:         &wtID,
			BoundaryEventRef:   boundary,
			TriggerState: model.RecallTriggerState{
				PhaseKind:       model.PhaseVerify,
				VerifierState:   model.VerifierUnverified,
				AttemptIDs:      codec.NonNilSlice[model.AttemptID]{},
				ScopeEffectRefs: codec.NonNilSlice[model.ScopeEffectID]{},
			},
			SourceWatermark: 7,
			RecallPlan: model.RecallPlan{
				Reason:                  "verify contract",
				NormativeConstraintRefs: codec.NonNilSlice[string]{"constraint:1"},
				OpenLoops:               codec.NonNilSlice[string]{},
				StaleDeliveredObjects:   codec.NonNilSlice[string]{},
				SupportingEvidenceRefs:  codec.NonNilSlice[string]{},
			},
			DeliveryState:               delivery,
			AgentResponse:               resp,
			ObligationState:             model.RecallObligationActive,
			CreatedAtUS:                 1000,
			PresentationExpiresAtUS:     5000,
			ActivePresentationAttemptID: attID,
			ActiveRetrievalRequestID:    reqID,
		}
		if err := n.Seal(); err != nil {
			t.Fatalf("Seal recall need: %v", err)
		}
		if err := n.Validate(); err != nil {
			t.Fatalf("Validate recall need: %v", err)
		}
		return n
	}

	claimedAtt := model.NewPresentationAttemptID()
	claimedReq := "req-claimed-01"
	needClaimed := makeNeed(model.RecallDeliveryClaimedForBoundary, model.RecallResponseRetrievalClaimed, &claimedAtt, &claimedReq, "bnd:claimed")

	emittedAtt := model.NewPresentationAttemptID()
	emittedReq := "req-returned-02"
	needEmitted := makeNeed(model.RecallDeliveryEmitted, model.RecallResponseRetrievalReturned, &emittedAtt, &emittedReq, "bnd:emitted")

	needScheduled := makeNeed(model.RecallDeliveryScheduled, model.RecallResponseNotRetrieved, nil, nil, "bnd:scheduled")

	for _, n := range []model.RecallNeed{needClaimed, needEmitted, needScheduled} {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "runtime:recall_need:" + n.RecallNeedID.String(), RowClass: "runtime",
			ObjectKind: "recall_need", RepositoryID: strPtr(repoID.String()),
			PayloadJSON: wrapEnvelope("recall_need", n), Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	b.sealMeta(b.seq)
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-bug045")
	if _, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir: b.dataDir,
		TargetDataDir: targetDir,
	}); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		// 1. Claimed need downgraded in BOTH SQL and payload_json, preserving attempt/request IDs & passing Validate().
		rowClaimed, err := rx.GetRecallNeed(needClaimed.RecallNeedID.String())
		if err != nil {
			return err
		}
		if rowClaimed.DeliveryState != string(model.RecallDeliveryPresentationUnknown) ||
			rowClaimed.AgentResponse != string(model.RecallResponseRetrievalUnknown) {
			t.Fatalf("claimed SQL columns = (%q, %q), want (presentation_unknown, retrieval_unknown)",
				rowClaimed.DeliveryState, rowClaimed.AgentResponse)
		}
		if rowClaimed.ActivePresentationAttemptID == nil || *rowClaimed.ActivePresentationAttemptID != claimedAtt.String() ||
			rowClaimed.ActiveRetrievalRequestID == nil || *rowClaimed.ActiveRetrievalRequestID != claimedReq {
			t.Fatalf("claimed SQL active IDs lost: att=%v req=%v", rowClaimed.ActivePresentationAttemptID, rowClaimed.ActiveRetrievalRequestID)
		}
		var decClaimed model.RecallNeed
		if err := codec.UnmarshalStrict([]byte(rowClaimed.PayloadJSON), &decClaimed); err != nil {
			t.Fatalf("unmarshal downgraded recall_need payload_json: %v", err)
		}
		if decClaimed.DeliveryState != model.RecallDeliveryPresentationUnknown ||
			decClaimed.AgentResponse != model.RecallResponseRetrievalUnknown {
			t.Fatalf("payload_json desynced: got (%q, %q), want (presentation_unknown, retrieval_unknown)",
				decClaimed.DeliveryState, decClaimed.AgentResponse)
		}
		if decClaimed.ActivePresentationAttemptID == nil || *decClaimed.ActivePresentationAttemptID != claimedAtt ||
			decClaimed.ActiveRetrievalRequestID == nil || *decClaimed.ActiveRetrievalRequestID != claimedReq {
			t.Fatalf("payload_json lost active IDs: att=%v req=%v", decClaimed.ActivePresentationAttemptID, decClaimed.ActiveRetrievalRequestID)
		}
		if err := decClaimed.Validate(); err != nil {
			t.Fatalf("downgraded RecallNeed.Validate() failed: %v", err)
		}

		// 2. Emitted/returned need untouched in BOTH SQL and payload_json.
		rowEmitted, err := rx.GetRecallNeed(needEmitted.RecallNeedID.String())
		if err != nil {
			return err
		}
		var decEmitted model.RecallNeed
		if err := codec.UnmarshalStrict([]byte(rowEmitted.PayloadJSON), &decEmitted); err != nil {
			t.Fatalf("unmarshal emitted payload_json: %v", err)
		}
		if rowEmitted.DeliveryState != string(model.RecallDeliveryEmitted) ||
			rowEmitted.AgentResponse != string(model.RecallResponseRetrievalReturned) ||
			decEmitted.DeliveryState != model.RecallDeliveryEmitted ||
			decEmitted.AgentResponse != model.RecallResponseRetrievalReturned {
			t.Fatalf("emitted need unexpectedly altered: sql=(%q,%q) json=(%q,%q)",
				rowEmitted.DeliveryState, rowEmitted.AgentResponse, decEmitted.DeliveryState, decEmitted.AgentResponse)
		}
		if err := decEmitted.Validate(); err != nil {
			t.Fatalf("emitted RecallNeed.Validate() failed: %v", err)
		}

		// 3. Scheduled/not_retrieved need untouched.
		rowSched, err := rx.GetRecallNeed(needScheduled.RecallNeedID.String())
		if err != nil {
			return err
		}
		var decSched model.RecallNeed
		if err := codec.UnmarshalStrict([]byte(rowSched.PayloadJSON), &decSched); err != nil {
			t.Fatalf("unmarshal scheduled payload_json: %v", err)
		}
		if rowSched.DeliveryState != string(model.RecallDeliveryScheduled) ||
			decSched.DeliveryState != model.RecallDeliveryScheduled ||
			decSched.AgentResponse != model.RecallResponseNotRetrieved {
			t.Fatalf("scheduled need unexpectedly altered: sql=(%q,%q) json=(%q,%q)",
				rowSched.DeliveryState, rowSched.AgentResponse, decSched.DeliveryState, decSched.AgentResponse)
		}
		return decSched.Validate()
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateTiedSeqRevisionsSingleCurrentParity verifies BUG-046 (#712):
// when multiple revisions of an entity share the exact same source_event_seq,
// migrate selects strictly ONE deterministic current revision per entity ID
// across ALL versioned entity tables, keeping report counts, SQL is_current=1,
// and search_docs currentness='current' 100% consistent.
func TestMigrateTiedSeqRevisionsSingleCurrentParity(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)
	const tiedSeq uint64 = 42

	repoID := model.NewRepositoryID()
	obsID := model.SourceObservationID("obs:" + "1111111111111111111111111111111111111111111111111111111111111111")

	// Deterministic revision pairs (revLo < revHi) for every entity family.
	revPair := func(tag string) (lo, hi string) {
		return "01960000-0000-7000-8000-000000" + tag + "0001", "01960000-0000-7000-8000-000000" + tag + "0002"
	}

	atomID := model.NewAtomID()
	atomLo, atomHi := revPair("01")
	for _, rev := range []string{atomHi, atomLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:atom:atom_revision:" + rev, RowClass: "object",
			ObjectFamily: strPtr("atom"), ObjectKind: "atom_revision",
			ObjectID: strPtr(atomID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("atom_recorded", map[string]any{
				"atom_id": atomID.String(), "revision_id": rev, "kind": "fact",
				"epistemic_status": "verified", "lifecycle_status": "active", "authority": "user_explicit",
				"value": map[string]any{"text": "tied atom " + rev, "subject": "tie", "predicate": "seq"},
				"scope": map[string]any{"kind": "global"}, "created_at_us": 1000,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	procID := model.NewProcedureID()
	procLo, procHi := revPair("02")
	for _, rev := range []string{procHi, procLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:procedure:" + procID.String() + ":" + rev, RowClass: "object",
			ObjectFamily: strPtr("procedure"), ObjectKind: "procedure_revision",
			ObjectID: strPtr(procID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("procedure_revision_recorded", map[string]any{
				"procedure_id": procID.String(), "revision_id": rev,
				"draft": map[string]any{
					"scope": map[string]any{"kind": "global"}, "title": "tied proc " + rev, "summary": "summary",
				},
				"created_at_us": 1000,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	psLo, psHi := revPair("03")
	for _, evID := range []string{psHi, psLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:procedure_state:" + evID, RowClass: "object",
			ObjectFamily: strPtr("procedure"), ObjectKind: "procedure_state_event",
			PayloadJSON: wrapEnvelope("procedure_state_recorded", map[string]any{
				"state_event_id": evID, "procedure_revision_id": procHi,
				"to_state": "active_stable", "reason": "tied " + evID, "created_at_us": 1000,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	puID := model.NewProcedureUsageID()
	puLo, puHi := revPair("04")
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	for _, rev := range []string{puHi, puLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:procedure_usage:" + rev, RowClass: "object",
			ObjectFamily: strPtr("procedure"), ObjectKind: "procedure_usage_revision",
			PayloadJSON: wrapEnvelope("procedure_usage_recorded", map[string]any{
				"usage_revision_id": rev, "procedure_usage_id": puID.String(),
				"procedure_revision_id": procHi, "task_id": taskID.String(),
				"workstream_id": wsID.String(), "outcome_supported": "supported",
				"local_context": map[string]any{},
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	taskLo, taskHi := revPair("05")
	for _, rev := range []string{taskHi, taskLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:task:" + rev, RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "task",
			ObjectID: strPtr(taskID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("task_recorded", map[string]any{
				"task_id": taskID.String(), "revision_id": rev,
				"lifecycle": "active", "canonical_goal": "tied task " + rev, "created_at_us": 1000,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	wsLo, wsHi := revPair("06")
	for _, rev := range []string{wsHi, wsLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:workstream:" + rev, RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "workstream",
			ObjectID: strPtr(wsID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("workstream_recorded", map[string]any{
				"workstream_id": wsID.String(), "revision_id": rev,
				"task_id": taskID.String(), "status": "active",
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	propID := model.NewRevisionProposalID()
	propLo, propHi := revPair("07")
	for _, rev := range []string{propHi, propLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:revision_proposal:revision_proposal_revision:" + rev, RowClass: "object",
			ObjectFamily: strPtr("revision_proposal"), ObjectKind: "revision_proposal_revision",
			ObjectID: strPtr(propID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("revision_proposal_recorded", map[string]any{
				"proposal_id": propID.String(), "proposal_revision_id": rev,
				"parent_proposal_revision_id": nil, "target_kind": "procedure",
				"target_id": nil, "base_revision_id": nil, "operation": "create",
				"payload": map[string]any{
					"kind": "procedure",
					"value": map[string]any{
						"operation": "create",
						"draft": map[string]any{
							"scope":                map[string]any{"kind": "repository", "repository_id": repoID.String()},
							"title":                "Tied Proposal " + rev,
							"summary":              "Tied proposal summary",
							"kind":                 "workflow",
							"condition_ir_version": 1,
							"when": map[string]any{
								"goals": []string{"g"}, "targets": []string{"t"}, "signals": []string{"s"},
								"stage": "verify", "requires": []string{}, "excludes": []string{},
							},
							"applicability_expr":    map[string]any{"op": "eq", "field": "revision_active", "value": map[string]any{"kind": "boolean", "value": true}},
							"avoid_expr":            map[string]any{"op": "eq", "field": "revision_active", "value": map[string]any{"kind": "boolean", "value": false}},
							"completion_expr":       map[string]any{"op": "eq", "field": "verifier_state", "value": map[string]any{"kind": "text", "value": "passed"}},
							"actions":               map[string]any{"stages": []string{"s1"}, "branches": []any{}, "avoid": []string{}},
							"done":                  map[string]any{"success": []string{"ok"}, "abort": []string{"fail"}, "verify": []string{"check"}},
							"pitfalls":              []string{},
							"evidence_refs":         []string{obsID.String()},
							"support_revision_refs": []string{},
						},
					},
				},
				"evidence_refs":      []string{obsID.String()},
				"source_cohort_refs": []string{obsID.String()},
				"source_cohort_hash": [32]byte{0x11},
				"fingerprint":        [32]byte{0x22},
				"eligibility":        "manual_required",
				"status":             "pending",
				"waiting_on":         []string{},
				"created_by":         "agent",
				"acceptance":         nil,
				"created_at_us":      1000,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	epID := model.NewWorkEpisodeID()
	epLo, epHi := revPair("08")
	for _, rev := range []string{epHi, epLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:work_episode:" + rev, RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "work_episode",
			ObjectID: strPtr(epID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("work_episode_recorded", map[string]any{
				"episode_id": epID.String(), "revision_id": rev,
				"task_id": taskID.String(), "workstream_id": wsID.String(),
				"lifecycle_status": "closed", "boundary_status": "closed",
				"source_watermark": 10, "semantic_watermark": 10,
				"session_ids": []string{"sess-tied-1"},
				"phase_contract": map[string]any{
					"local_goal": "tied episode " + rev, "phase_label": "verify",
				},
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	cmID := model.NewCoreMembershipID()
	cmLo, cmHi := revPair("09")
	for _, rev := range []string{cmHi, cmLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:atom:core_membership:" + rev, RowClass: "object",
			ObjectFamily: strPtr("atom"), ObjectKind: "core_membership",
			ObjectID: strPtr(cmID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("core_membership_recorded", map[string]any{
				"core_membership_id": cmID.String(), "membership_revision_id": rev,
				"atom_revision_id": atomHi, "scope_identity": map[string]any{"kind": "global"},
				"support_contract_ref": model.NewRevisionID().String(), "active": true,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	attID := model.NewAttemptID()
	attLo, attHi := revPair("10")
	for _, rev := range []string{attHi, attLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:attempt:" + rev, RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "attempt",
			ObjectID: strPtr(attID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("attempt_recorded", map[string]any{
				"attempt_id": attID.String(), "revision_id": rev,
				"task_id": taskID.String(), "workstream_id": wsID.String(),
				"lifecycle_status": "active",
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	artID := model.NewWorkArtifactID()
	artLo, artHi := revPair("11")
	for _, rev := range []string{artHi, artLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:work_artifact:" + rev, RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "work_artifact",
			ObjectID: strPtr(artID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("work_artifact_recorded", map[string]any{
				"work_artifact_id": artID.String(),
				"revision": map[string]any{
					"revision_id": rev, "payload_status": "available", "created_at_us": 1000,
				},
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	resID := model.NewResultEvidenceID()
	resLo, resHi := revPair("12")
	for _, rev := range []string{resHi, resLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:result_evidence:" + rev, RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "result_evidence",
			ObjectID: strPtr(resID.String()), CurrentRevID: strPtr(rev),
			PayloadJSON: wrapEnvelope("result_evidence_recorded", map[string]any{
				"result_evidence_id": resID.String(), "revision_id": rev,
				"attempt_id": attID.String(), "completeness": "complete", "created_at_us": 1000,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	wbObjID := "wb:01960000-0000-7000-8000-000000130000"
	wbLo := "wb:01960000-0000-7000-8000-000000130001"
	wbHi := "wb:01960000-0000-7000-8000-000000130002"
	for _, rev := range []string{wbHi, wbLo} {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:work_binding:" + rev, RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "work_binding",
			PayloadJSON: wrapEnvelope("work_binding_recorded", map[string]any{
				"work_binding_revision_id": rev, "work_binding_id": wbObjID,
				"revision_generation": 1, "assignment_status": "resolved", "recorded_at_us": 1000,
			}),
			Seq: tiedSeq, CodecTag: TagZstdDictV1,
		})
	}

	b.sealMeta(tiedSeq)
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-bug046")
	rep, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir: b.dataDir,
		TargetDataDir: targetDir,
	})
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	// Verify report counts never double-count tied revisions.
	if rep.Counts.AtomsTotal != 2 || rep.Counts.AtomsCurrent != 1 || rep.Counts.AtomsActive != 1 || rep.Counts.AtomKinds["fact"] != 1 {
		t.Fatalf("atom report counts drifted: %+v", rep.Counts)
	}
	if rep.Counts.ProceduresTotal != 2 || rep.Counts.ProceduresCurrent != 1 {
		t.Fatalf("procedure report counts drifted: %+v", rep.Counts)
	}
	if rep.Counts.Tasks != 1 || rep.Counts.Workstreams != 1 {
		t.Fatalf("task/workstream report counts drifted: tasks=%d ws=%d", rep.Counts.Tasks, rep.Counts.Workstreams)
	}
	if rep.Counts.ProposalsTotal != 2 || rep.Counts.ProposalsDistinct != 1 ||
		rep.Counts.ProposalsPending != 1 || rep.Counts.ProposalsPendingProcedure != 1 {
		t.Fatalf("proposal report counts drifted: %+v", rep.Counts)
	}
	if rep.Counts.WorkEpisodesTotal != 2 || rep.Counts.WorkEpisodesCurrent != 1 ||
		rep.Counts.WorkEpisodesClosed != 1 || rep.Counts.EpisodeSessions != 1 {
		t.Fatalf("episode report counts drifted: %+v", rep.Counts)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		// 1. Every versioned SQL table must have strictly 1 is_current=1 row (the highest rev ID) and 1 is_current=0 row.
		tableChecks := []struct {
			table   string
			revCol  string
			wantCur string
		}{
			{"atoms", "revision_id", atomHi},
			{"procedures", "revision_id", procHi},
			{"procedure_state_events", "state_event_id", psHi},
			{"procedure_usages", "usage_revision_id", puHi},
			{"tasks", "revision_id", taskHi},
			{"workstreams", "revision_id", wsHi},
			{"proposals", "proposal_revision_id", propHi},
			{"work_episodes", "revision_id", epHi},
			{"core_memberships", "membership_revision_id", cmHi},
			{"work_attempts", "revision_id", attHi},
			{"work_artifacts", "revision_id", artHi},
			{"result_evidence", "revision_id", resHi},
			{"work_bindings", "record_id", wbHi},
		}
		for _, tc := range tableChecks {
			curCnt, err := sqliteutil.QuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tc.table+` WHERE is_current = 1`)
			if err != nil {
				return err
			}
			histCnt, err := sqliteutil.QuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tc.table+` WHERE is_current = 0`)
			if err != nil {
				return err
			}
			if curCnt != 1 || histCnt != 1 {
				t.Fatalf("table %s is_current counts = (cur=%d, hist=%d), want (1, 1)", tc.table, curCnt, histCnt)
			}
			stmt, _, err := rx.Conn().Prepare(`SELECT ` + tc.revCol + ` FROM ` + tc.table + ` WHERE is_current = 1`)
			if err != nil {
				return err
			}
			if !stmt.Step() {
				stmt.Close()
				t.Fatalf("table %s missing current row", tc.table)
			}
			gotRev := stmt.ColumnText(0)
			stmt.Close()
			if gotRev != tc.wantCur {
				t.Fatalf("table %s current %s = %q, want %q", tc.table, tc.revCol, gotRev, tc.wantCur)
			}
		}

		// 2. Every search_docs object_kind must match SQL is_current 100% (1 current == wantCur, 1 historical).
		searchChecks := []struct {
			objectKind string
			wantCur    string
		}{
			{"atom_revision", atomHi},
			{"procedure_revision", procHi},
			{"revision_proposal_revision", propHi},
			{"work_episode", epHi},
			{"task", taskHi},
			{"workstream", wsHi},
			{"attempt", attHi},
			{"work_artifact", artHi},
			{"result_evidence", resHi},
			{"core_membership", cmHi},
		}
		for _, sc := range searchChecks {
			curCnt, err := sqliteutil.QuerySingleInt64(rx.Conn(),
				`SELECT COUNT(*) FROM search_docs WHERE object_kind = ? AND currentness = 'current'`, sc.objectKind)
			if err != nil {
				return err
			}
			histCnt, err := sqliteutil.QuerySingleInt64(rx.Conn(),
				`SELECT COUNT(*) FROM search_docs WHERE object_kind = ? AND currentness = 'historical'`, sc.objectKind)
			if err != nil {
				return err
			}
			if curCnt != 1 || histCnt != 1 {
				t.Fatalf("search_docs %s counts = (current=%d, historical=%d), want (1, 1)", sc.objectKind, curCnt, histCnt)
			}
			stmt, _, err := rx.Conn().Prepare(
				`SELECT candidate_id FROM search_docs WHERE object_kind = ? AND currentness = 'current'`)
			if err != nil {
				return err
			}
			stmt.BindText(1, sc.objectKind)
			if !stmt.Step() {
				stmt.Close()
				t.Fatalf("search_docs %s missing current doc", sc.objectKind)
			}
			gotCand := stmt.ColumnText(0)
			stmt.Close()
			if gotCand != sc.wantCur {
				t.Fatalf("search_docs %s current candidate_id = %q, want %q", sc.objectKind, gotCand, sc.wantCur)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateJournalFallbackOverlayPreservesObjectRows verifies R2-BUG-001 (#847):
// when journalFrontier > metaFrontier && objRowCount > 0, useJournalFallback
// preserves ALL existing projected object_rows up to metaFrontier (repositories,
// sessions, recall_needs + recall_ledger_events, recall_triggers, work_attempts,
// work_artifacts, result_evidence, work_bindings, capability_inventories,
// capture_lanes/receipts/gaps, config:current, and raw source_records) while
// overlaying ONLY journal_events with seq > metaFrontier cleanly on top.
func TestMigrateJournalFallbackOverlayPreservesObjectRows(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	laneID := model.NewExecutionLaneID()
	epRev := model.NewRevisionID()

	// 1. Projected repo, worktree, and config:current (version 7) in object_rows.
	seqRepo := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:repository:" + repoID.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "repository", ObjectID: strPtr(repoID.String()),
		RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("repository_instance_recorded", map[string]any{
			"repository_id": repoID.String(), "repository_revision": 1,
			"current_path": "/tmp/r2-fallback-repo", "recorded_at_us": 1000,
		}),
		Seq: seqRepo, CodecTag: TagZstdDictV1,
	})
	seqWT := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:worktree:" + wtID.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "worktree", ObjectID: strPtr(wtID.String()),
		RepositoryID: strPtr(repoID.String()), WorktreeID: strPtr(wtID.String()),
		PayloadJSON: wrapEnvelope("worktree_instance_recorded", map[string]any{
			"worktree_instance_id": wtID.String(), "worktree_revision": 1,
			"repository_instance_id": repoID.String(), "kind": "primary",
			"lifecycle": "active", "recorded_at_us": 1000,
		}),
		Seq: seqWT, CodecTag: TagZstdDictV1,
	})
	seqCfg := b.nextSeq()
	wantCfgHash := [32]byte{0x77, 0x01, 0x02}
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:config:current", RowClass: "runtime", ObjectKind: "config_audit",
		PayloadJSON: wrapEnvelope("config_audit", map[string]any{
			"config_version":        7,
			"effective_config_hash": wantCfgHash,
		}),
		Seq: seqCfg, CodecTag: TagZstdDictV1,
	})

	// 2. Two sessions in object_rows: sessKeep stays untouched, sessAdvance gets seq > metaFrontier delta.
	seqSess1 := b.nextSeq()
	sessKeepRaw, err := codec.MarshalCanonical(map[string]any{
		"session_id": "sess-keep", "source_instance_id": "session-pi:keep", "revision": 1,
		"access_decision": nil, "body_state": "imported", "source_event_seq": seqSess1,
		"metadata": map[string]any{
			"source_path": "/tmp/keep.jsonl", "source_format": "pi_session_jsonl",
			"workspace_resolution_kind":       "repository",
			"resolved_repository_instance_id": repoID.String(),
			"resolved_worktree_instance_id":   wtID.String(),
			"file_size":                       512, "file_mtime_us": 2000,
			"source_fingerprint": "fp-keep", "source_revision": "rev1",
			"parser_version": 2, "metadata_state": "ready",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:session_import:session-pi:keep", RowClass: "runtime",
		ObjectKind: "session_import_current", SessionID: strPtr("sess-keep"),
		RepositoryID: strPtr(repoID.String()), PayloadJSON: string(sessKeepRaw),
		Seq: seqSess1, CodecTag: TagZstdDictV1,
	})

	seqSess2 := b.nextSeq()
	sessAdvRaw, err := codec.MarshalCanonical(map[string]any{
		"session_id": "sess-adv", "source_instance_id": "session-pi:adv", "revision": 1,
		"access_decision": nil, "body_state": "not_imported", "source_event_seq": seqSess2,
		"metadata": map[string]any{
			"source_path": "/tmp/adv.jsonl", "source_format": "pi_session_jsonl",
			"workspace_resolution_kind":       "repository",
			"resolved_repository_instance_id": repoID.String(),
			"resolved_worktree_instance_id":   wtID.String(),
			"file_size":                       1024, "file_mtime_us": 2100,
			"source_fingerprint": "fp-adv", "source_revision": "rev1",
			"parser_version": 2, "metadata_state": "ready",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:session_import:session-pi:adv", RowClass: "runtime",
		ObjectKind: "session_import_current", SessionID: strPtr("sess-adv"),
		RepositoryID: strPtr(repoID.String()), PayloadJSON: string(sessAdvRaw),
		Seq: seqSess2, CodecTag: TagZstdDictV1,
	})

	// 3. Two recall_needs in object_rows (one in canonical Rust recall_ledger_recorded envelope,
	// one synthetic recall_need envelope) + recall_trigger + seq <= metaFrontier recall ledger event.
	needKeep := model.NewRecallNeedID()
	needUpdate := model.NewRecallNeedID()
	srcRev := model.NewRevisionID()
	seqNeed1 := b.nextSeq()
	needKeepPayload := wrapEnvelope("recall_ledger_recorded", map[string]any{
		"kind": "need_recorded",
		"need": map[string]any{
			"recall_need_id": needKeep.String(), "revision_id": model.NewRevisionID().String(),
			"session_id": "sess-keep", "execution_lane_id": laneID.String(),
			"task_id": taskID.String(), "workstream_id": wsID.String(),
			"episode_revision_id": epRev.String(), "repository_id": repoID.String(),
			"worktree_id": wtID.String(), "obligation_state": "active",
			"delivery_state": "emitted", "agent_response": "not_retrieved",
		},
	})
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:recall_need:" + needKeep.String(), RowClass: "runtime",
		ObjectKind: "recall_need", RepositoryID: strPtr(repoID.String()),
		PayloadJSON: needKeepPayload, Seq: seqNeed1, CodecTag: TagZstdDictV1,
	})
	b.addJournalEvent(seqNeed1, "recall_ledger_recorded_v1", 2200, 2201, needKeepPayload, TagZstdDictV1)

	seqNeed2 := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:recall_need:" + needUpdate.String(), RowClass: "runtime",
		ObjectKind: "recall_need", RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("recall_need", map[string]any{
			"recall_need_id": needUpdate.String(), "revision_id": model.NewRevisionID().String(),
			"session_id": "sess-adv", "execution_lane_id": laneID.String(),
			"task_id": taskID.String(), "workstream_id": wsID.String(),
			"episode_revision_id": epRev.String(), "repository_id": repoID.String(),
			"obligation_state": "active", "delivery_state": "detected",
			"agent_response": "not_retrieved",
		}),
		Seq: seqNeed2, CodecTag: TagZstdDictV1,
	})

	seqTrig := b.nextSeq()
	trigID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:recall_trigger:" + trigID, RowClass: "projection",
		ObjectKind: "recall_trigger_index", RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("recall_trigger", map[string]any{
			"source_revision_id": srcRev.String(), "source_watermark": seqTrig,
		}),
		Seq: seqTrig, CodecTag: TagZstdDictV1,
	})

	// 4. Work attempts, work_artifacts, result_evidence, work_bindings, capability_inventory,
	// execution_lane, capture_receipt, capture_gap_marker in object_rows.
	attID := model.NewAttemptID()
	attRev := model.NewRevisionID()
	seqAtt := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:attempt:" + attRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "attempt", ObjectID: strPtr(attID.String()),
		CurrentRevID: strPtr(attRev.String()), RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("attempt_recorded", map[string]any{
			"attempt_id": attID.String(), "revision_id": attRev.String(),
			"task_id": taskID.String(), "workstream_id": wsID.String(),
			"repository_instance_id": repoID.String(), "lifecycle_status": "active",
		}),
		Seq: seqAtt, CodecTag: TagZstdDictV1,
	})

	artID := model.NewWorkArtifactID()
	artRev := model.NewRevisionID()
	seqArt := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_artifact:" + artRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "work_artifact", ObjectID: strPtr(artID.String()),
		CurrentRevID: strPtr(artRev.String()), RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("work_artifact_recorded", map[string]any{
			"work_artifact_id": artID.String(),
			"revision": map[string]any{
				"revision_id": artRev.String(), "payload_status": "available", "created_at_us": 2300,
			},
		}),
		Seq: seqArt, CodecTag: TagZstdDictV1,
	})

	resID := model.NewResultEvidenceID()
	resRev := model.NewRevisionID()
	seqRes := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:result_evidence:" + resRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "result_evidence", ObjectID: strPtr(resID.String()),
		CurrentRevID: strPtr(resRev.String()), RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("result_evidence_recorded", map[string]any{
			"result_evidence_id": resID.String(), "revision_id": resRev.String(),
			"attempt_id": attID.String(), "completeness": "complete", "created_at_us": 2310,
		}),
		Seq: seqRes, CodecTag: TagZstdDictV1,
	})

	wbRev := "wb:01960000-0000-7000-8000-000000847001"
	seqWB := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_binding:" + wbRev, RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "work_binding",
		RepositoryID: strPtr(repoID.String()), TaskID: strPtr(taskID.String()),
		PayloadJSON: wrapEnvelope("work_binding_recorded", map[string]any{
			"work_binding_revision_id": wbRev, "work_binding_id": wbRev,
			"revision_generation": 1, "assignment_status": "resolved", "recorded_at_us": 2320,
		}),
		Seq: seqWB, CodecTag: TagZstdDictV1,
	})

	invJob := model.NewJobID()
	seqInv := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:evidence:capability_inventory:" + invJob.String(), RowClass: "object",
		ObjectFamily: strPtr("evidence"), ObjectKind: "capability_inventory",
		ObjectID: strPtr(invJob.String()),
		PayloadJSON: wrapEnvelope("capability_inventory_recorded", map[string]any{
			"job_id": invJob.String(),
			"context": map[string]any{
				"repository_id": repoID.String(),
				"worktree_id":   wtID.String(),
				"cwd":           "/tmp/r2-fallback-repo",
			},
			"repository_revision": 1,
			"snapshot_cas_ref":    "1111111111111111111111111111111111111111111111111111111111111111",
			"recorded_at_us":      2330,
		}),
		Seq: seqInv, CodecTag: TagZstdDictV1,
	})

	capRecRev := model.NewCaptureReceiptID()
	seqLane := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:execution_lane:" + laneID.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "execution_lane", ObjectID: strPtr(laneID.String()),
		RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("execution_lane_recorded", map[string]any{
			"execution_lane_id": laneID.String(), "lane_revision": 1, "status": "active",
			"active_capture_receipt_revision_id": capRecRev.String(),
		}),
		Seq: seqLane, CodecTag: TagZstdDictV1,
	})
	seqCapRec := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:evidence:capture_receipt:" + laneID.String(), RowClass: "object",
		ObjectFamily: strPtr("evidence"), ObjectKind: "capture_receipt", ObjectID: strPtr(laneID.String()),
		PayloadJSON: wrapEnvelope("capture_receipt_recorded", map[string]any{
			"capture_receipt_revision_id": capRecRev.String(), "execution_lane_id": laneID.String(),
		}),
		Seq: seqCapRec, CodecTag: TagZstdDictV1,
	})
	seqGap := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:evidence:capture_gap_marker:gap-1", RowClass: "object",
		ObjectFamily: strPtr("evidence"), ObjectKind: "capture_gap_marker", ObjectID: strPtr("gap-1"),
		PayloadJSON: wrapEnvelope("capture_gap_marker_recorded", map[string]any{
			"marker_id": "gap-1", "session_ref": "sess-keep",
			"reconciled": false, "reconciliation_revision": 1,
		}),
		Seq: seqGap, CodecTag: TagZstdDictV1,
	})

	// 5. Projected source_record in object_rows (seq <= metaFrontier).
	obsOld, _ := model.DeriveSourceObservationID("session-pi:keep", "rev1", "bytes:0..64")
	recOld, _ := model.DeriveSourceReceiptID("session-pi:keep", "rev1", "bytes:0..64")
	seqRecOld := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:evidence:source_receipt:" + recOld.String(), RowClass: "object",
		ObjectFamily: strPtr("evidence"), ObjectKind: "source_receipt", ObjectID: strPtr(recOld.String()),
		SessionID: strPtr("sess-keep"), RepositoryID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("source_receipt_recorded", map[string]any{
			"source_receipt_id": recOld.String(), "source_observation_id": obsOld.String(),
			"source_instance_id": "session-pi:keep", "source_revision": "rev1",
			"source_record_identity": "bytes:0..64", "source_session_ref": "sess-keep",
			"source_kind": "pi_session_jsonl", "identity_domain": "pi-session-jsonl-v1",
			"observation_role": "message", "archive_mode": "external_indexed", "source_sequence": 1,
			"cas_ref":          "2222222222222222222222222222222222222222222222222222222222222222",
			"protected_length": 12, "original_length": 12,
			"event_time_us": 2400, "recorded_at_us": 2400,
			"repository_instance_id": repoID.String(), "worktree_instance_id": wtID.String(),
		}),
		Seq: seqRecOld, CodecTag: TagZstdDictV1,
	})
	seqObsOld := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:evidence:source_observation:" + obsOld.String(), RowClass: "object",
		ObjectFamily: strPtr("evidence"), ObjectKind: "source_observation", ObjectID: strPtr(obsOld.String()),
		PayloadJSON: wrapEnvelope("source_observation_recorded", map[string]any{
			"source_observation_id": obsOld.String(), "source_receipt_ref": recOld.String(),
		}),
		Seq: seqObsOld, CodecTag: TagZstdDictV1,
	})

	// Seal store_meta at metaFrontier BEFORE appending unprojected journal_events!
	metaFrontier := b.seq
	b.sealMeta(metaFrontier)

	// ---- Unprojected journal_events (seq > metaFrontier) ----
	// A. New atom_recorded at seq > metaFrontier.
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	seqNewAtom := b.nextSeq()
	b.addJournalEvent(seqNewAtom, "atom_recorded_v1", 3000, 3001, wrapEnvelope("atom_recorded", map[string]any{
		"atom_id": atomID.String(), "revision_id": atomRev.String(), "kind": "constraint",
		"epistemic_status": "verified", "lifecycle_status": "active", "authority": "user_explicit",
		"value": map[string]any{
			"text": "R2_BUG_001_UNPROJECTED_ATOM_SURVIVED", "subject": "migrate", "predicate": "overlay",
		},
		"scope":         map[string]any{"kind": "repository", "repository_instance_id": repoID.String()},
		"created_at_us": 3000,
	}), TagZstdDictV1)

	// B. Stateful session_import_event_recorded advancing sess-adv body_state -> imported.
	seqSessAdv := b.nextSeq()
	b.addJournalEvent(seqSessAdv, "session_import_event_recorded_v1", 3010, 3011,
		wrapEnvelope("session_import_event_recorded", map[string]any{
			"session_id": "sess-adv", "source_instance_id": "session-pi:adv",
			"revision": 2, "predecessor_revision": 1, "occurred_at_us": 3010,
			"event": map[string]any{
				"kind": "body_state_advanced", "body_state": "imported", "reason": "import_completed",
			},
		}), TagZstdDictV1)

	// C. Stateful recall_ledger_recorded (presentation_attempt claimed_for_boundary on needUpdate).
	presAttID := model.NewPresentationAttemptID()
	seqPresAtt := b.nextSeq()
	b.addJournalEvent(seqPresAtt, "recall_ledger_recorded_v1", 3020, 3021,
		wrapEnvelope("recall_ledger_recorded", map[string]any{
			"kind": "presentation_attempt",
			"attempt": map[string]any{
				"presentation_attempt_id": presAttID.String(),
				"recall_need_id":          needUpdate.String(),
				"state":                   "claimed_for_boundary",
				"occurred_at_us":          3020,
			},
		}), TagZstdDictV1)

	// D. Rejected config reload attempt at seq > metaFrontier must NOT wipe config_version=7!
	seqCfgRej := b.nextSeq()
	b.addJournalEvent(seqCfgRej, "config_audit_v1", 3030, 3031,
		wrapEnvelope("config_audit", map[string]any{
			"config_version":        8,
			"effective_config_hash": [32]byte{0x88},
			"reload": map[string]any{
				"previous_config_hash": wantCfgHash,
				"outcome":              "rejected",
				"source":               "cli",
				"actor":                "test",
			},
		}), TagZstdDictV1)

	// E. New source_receipt + source_observation at seq > metaFrontier.
	obsNew, _ := model.DeriveSourceObservationID("session-pi:adv", "rev1", "bytes:0..64")
	recNew, _ := model.DeriveSourceReceiptID("session-pi:adv", "rev1", "bytes:0..64")
	seqRecNew := b.nextSeq()
	b.addJournalEvent(seqRecNew, "source_receipt_recorded_v1", 3040, 3041,
		wrapEnvelope("source_receipt_recorded", map[string]any{
			"source_receipt_id": recNew.String(), "source_observation_id": obsNew.String(),
			"source_instance_id": "session-pi:adv", "source_revision": "rev1",
			"source_record_identity": "bytes:0..64", "source_session_ref": "sess-adv",
			"source_kind": "pi_session_jsonl", "identity_domain": "pi-session-jsonl-v1",
			"observation_role": "message", "archive_mode": "external_indexed", "source_sequence": 1,
			"cas_ref":          "3333333333333333333333333333333333333333333333333333333333333333",
			"protected_length": 14, "original_length": 14,
			"event_time_us": 3040, "recorded_at_us": 3040,
			"repository_instance_id": repoID.String(), "worktree_instance_id": wtID.String(),
		}), TagZstdDictV1)
	seqObsNew := b.nextSeq()
	b.addJournalEvent(seqObsNew, "source_observation_recorded_v1", 3042, 3043,
		wrapEnvelope("source_observation_recorded", map[string]any{
			"source_observation_id": obsNew.String(), "source_receipt_ref": recNew.String(),
		}), TagZstdDictV1)

	finalFrontier := b.seq
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-r2-bug001-overlay")
	rep, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir:      b.dataDir,
		TargetDataDir:      targetDir,
		IncludeRawEvidence: true,
	})
	if err != nil {
		t.Fatalf("Migrate overlay fallback failed: %v", err)
	}
	if !rep.UsedJournalFallback || rep.LegacyFrontier != int64(finalFrontier) {
		t.Fatalf("expected UsedJournalFallback=true frontier=%d, got %+v", finalFrontier, rep)
	}
	c := rep.Counts
	if c.Repositories != 1 || c.Worktrees != 1 || c.Sessions != 2 || c.RecallNeeds != 2 ||
		c.RecallLedgerEvents != 2 || c.RecallTriggers != 1 || c.AtomsActive != 1 ||
		c.WorkAttempts != 1 || c.WorkArtifacts != 1 || c.ResultEvidence != 1 ||
		c.WorkBindings != 1 || c.CapabilityInventories != 1 || c.CaptureLanes != 1 ||
		c.CaptureGaps != 1 || c.SourceRecords != 2 {
		t.Fatalf("overlay fallback lost rows: %+v", c)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		if meta.SeqCounter != int64(finalFrontier) || meta.ConfigVersion != 7 ||
			meta.EffectiveConfigHash != wantCfgHash ||
			meta.ConfigCurrentJSON == nil || meta.ConfigAttemptJSON == nil {
			t.Fatalf("store_meta config audit corrupted: %+v", meta)
		}

		sKeep, err := rx.GetSession("session-pi:keep", true)
		if err != nil || sKeep.BodyState != "imported" || sKeep.Revision != 1 {
			t.Fatalf("untouched session corrupted: %+v err=%v", sKeep, err)
		}
		sAdv, err := rx.GetSession("session-pi:adv", true)
		if err != nil || sAdv.BodyState != "imported" || sAdv.Revision != 2 || sAdv.UpdatedSeq != int64(seqSessAdv) {
			t.Fatalf("overlaid session did not advance cleanly: %+v err=%v", sAdv, err)
		}

		rnKeep, err := rx.GetRecallNeed(needKeep.String())
		if err != nil || rnKeep.DeliveryState != "emitted" {
			t.Fatalf("untouched canonical recall_need corrupted: %+v err=%v", rnKeep, err)
		}
		rnUpd, err := rx.GetRecallNeed(needUpdate.String())
		if err != nil || rnUpd.DeliveryState != "presentation_unknown" ||
			rnUpd.ActivePresentationAttemptID == nil || *rnUpd.ActivePresentationAttemptID != presAttID.String() {
			t.Fatalf("overlaid recall_need not updated/downgraded cleanly: %+v err=%v", rnUpd, err)
		}

		invs, err := rx.ListCapabilityInventories(repoID.String(), wtID.String(), "/tmp/r2-fallback-repo", 10)
		if err != nil || len(invs) != 1 || invs[0].JobID != invJob.String() {
			t.Fatalf("capability_inventory lost in overlay fallback: %+v err=%v", invs, err)
		}

		hits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: "R2_BUG_001_UNPROJECTED_ATOM_SURVIVED", Limit: 5,
		})
		if err != nil || len(hits) != 1 {
			t.Fatalf("unprojected seq > metaFrontier atom missing in FTS: hits=%+v err=%v", hits, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateJournalFallbackFullReplayAllEventKinds verifies the objRowCount == 0
// full journal replay path covers all previously omitted event kinds:
// session_import_event_recorded, recall_ledger_recorded, FutureCueContract
// recall_triggers compiled from active normative WebAcceptance atoms,
// work_attempts/artifacts/results/bindings, capability_inventory, execution_lane,
// capture_{receipt,gap_marker}, procedure_state/negative_review (review_event_id),
// config_audit (current + attempt), and scenario_recorded.
func TestMigrateJournalFallbackFullReplayAllEventKinds(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)
	b.sealMeta(0) // objRowCount == 0 full journal replay!

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	taskRev := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	wsRev := model.NewRevisionID()
	laneID := model.NewExecutionLaneID()
	epRev := model.NewRevisionID()
	obsRef, _ := model.DeriveSourceObservationID("session-pi:full", "rev1", "bytes:0..64")

	// 1. Repo, worktree, task, workstream (ONLY in journal_events, ZERO object_rows).
	b.addJournalEvent(b.nextSeq(), "repository_instance_recorded_v1", 1000, 1001,
		wrapEnvelope("repository_instance_recorded", map[string]any{
			"repository_id": repoID.String(), "repository_revision": 1,
			"current_path": "/tmp/full-replay", "recorded_at_us": 1000,
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "worktree_instance_recorded_v1", 1010, 1011,
		wrapEnvelope("worktree_instance_recorded", map[string]any{
			"worktree_instance_id": wtID.String(), "worktree_revision": 1,
			"repository_instance_id": repoID.String(), "kind": "primary",
			"lifecycle": "active", "recorded_at_us": 1010,
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "task_recorded_v1", 1020, 1021,
		wrapEnvelope("task_recorded", map[string]any{
			"task_id": taskID.String(), "revision_id": taskRev.String(),
			"lifecycle": "active", "canonical_goal": "full replay", "created_at_us": 1020,
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "workstream_recorded_v1", 1030, 1031,
		wrapEnvelope("workstream_recorded", map[string]any{
			"workstream_id": wsID.String(), "revision_id": wsRev.String(),
			"task_id": taskID.String(), "repository_instance_id": repoID.String(),
			"active_worktree_instance_id": wtID.String(), "status": "active",
		}), TagZstdDictV1)

	// 2. Session import full event lifecycle: metadata_observed -> access_decision -> body_state_advanced.
	b.addJournalEvent(b.nextSeq(), "session_import_event_recorded_v1", 1040, 1041,
		wrapEnvelope("session_import_event_recorded", map[string]any{
			"session_id": "sess-full", "source_instance_id": "session-pi:full",
			"revision": 1, "predecessor_revision": nil, "occurred_at_us": 1040,
			"event": map[string]any{
				"kind": "metadata_observed",
				"metadata": map[string]any{
					"source_path": "/tmp/full.jsonl", "source_format": "pi_session_jsonl",
					"workspace_resolution_kind": "non_repository",
					"file_size":                 2048, "file_mtime_us": 1040,
					"source_fingerprint": "fp-full", "source_revision": "rev1",
					"parser_version": 2, "metadata_state": "ready",
				},
			},
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "session_import_event_recorded_v1", 1042, 1043,
		wrapEnvelope("session_import_event_recorded", map[string]any{
			"session_id": "sess-full", "source_instance_id": "session-pi:full",
			"revision": 2, "predecessor_revision": 1, "occurred_at_us": 1042,
			"event": map[string]any{"kind": "access_decision", "decision": "approved"},
		}), TagZstdDictV1)
	seqSessFinal := b.nextSeq()
	b.addJournalEvent(seqSessFinal, "session_import_event_recorded_v1", 1044, 1045,
		wrapEnvelope("session_import_event_recorded", map[string]any{
			"session_id": "sess-full", "source_instance_id": "session-pi:full",
			"revision": 3, "predecessor_revision": 2, "occurred_at_us": 1044,
			"event": map[string]any{
				"kind": "body_state_advanced", "body_state": "imported", "reason": "import_completed",
			},
		}), TagZstdDictV1)

	// 3. Capability inventory, execution lane, capture receipt, capture gap marker.
	invJob := model.NewJobID()
	b.addJournalEvent(b.nextSeq(), "capability_inventory_recorded_v1", 1050, 1051,
		wrapEnvelope("capability_inventory_recorded", map[string]any{
			"job_id": invJob.String(),
			"context": map[string]any{
				"repository_id": repoID.String(),
				"worktree_id":   wtID.String(),
				"cwd":           "/tmp/full-replay",
			},
			"repository_revision": 1,
			"snapshot_cas_ref":    "4444444444444444444444444444444444444444444444444444444444444444",
			"recorded_at_us":      1050,
		}), TagZstdDictV1)
	capRecID := model.NewCaptureReceiptID()
	b.addJournalEvent(b.nextSeq(), "execution_lane_recorded_v1", 1060, 1061,
		wrapEnvelope("execution_lane_recorded", map[string]any{
			"execution_lane_id": laneID.String(), "lane_revision": 2, "status": "unresolved",
			"active_capture_receipt_revision_id": capRecID.String(),
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "capture_receipt_recorded_v1", 1062, 1063,
		wrapEnvelope("capture_receipt_recorded", map[string]any{
			"capture_receipt_revision_id": capRecID.String(), "execution_lane_id": laneID.String(),
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "capture_gap_marker_recorded_v1", 1064, 1065,
		wrapEnvelope("capture_gap_marker_recorded", map[string]any{
			"marker_id": "gap-full-1", "session_ref": "sess-full",
			"reconciled": true, "reconciliation_revision": 2,
		}), TagZstdDictV1)

	// 4. Work attempt, work artifact (nested scope), result evidence, work binding (nested primary_binding).
	attID := model.NewAttemptID()
	attRev := model.NewRevisionID()
	b.addJournalEvent(b.nextSeq(), "attempt_recorded_v1", 1070, 1071,
		wrapEnvelope("attempt_recorded", map[string]any{
			"attempt_id": attID.String(), "revision_id": attRev.String(),
			"task_id": taskID.String(), "workstream_id": wsID.String(),
			"repository_instance_id": repoID.String(), "lifecycle_status": "active",
		}), TagZstdDictV1)
	artID := model.NewWorkArtifactID()
	artRev := model.NewRevisionID()
	b.addJournalEvent(b.nextSeq(), "work_artifact_recorded_v1", 1072, 1073,
		wrapEnvelope("work_artifact_recorded", map[string]any{
			"work_artifact_id": artID.String(),
			"revision": map[string]any{
				"revision_id": artRev.String(), "payload_status": "available", "created_at_us": 1072,
				"scope": map[string]any{
					"kind": "worktree", "repository_instance_id": repoID.String(),
					"worktree_instance_id": wtID.String(),
				},
			},
		}), TagZstdDictV1)
	resID := model.NewResultEvidenceID()
	resRev := model.NewRevisionID()
	b.addJournalEvent(b.nextSeq(), "result_evidence_recorded_v1", 1074, 1075,
		wrapEnvelope("result_evidence_recorded", map[string]any{
			"result_evidence_id": resID.String(), "revision_id": resRev.String(),
			"attempt_id": attID.String(), "completeness": "complete", "created_at_us": 1074,
		}), TagZstdDictV1)
	wbRev := "wb:01960000-0000-7000-8000-000000847002"
	b.addJournalEvent(b.nextSeq(), "work_binding_recorded_v1", 1076, 1077,
		wrapEnvelope("work_binding_recorded", map[string]any{
			"work_binding_revision_id": wbRev, "revision_generation": 1,
			"assignment_status": "resolved", "recorded_at_us": 1076,
			"primary_binding": map[string]any{
				"task_id": taskID.String(), "workstream_id": wsID.String(),
			},
		}), TagZstdDictV1)

	// 5. Normative WebAcceptance atom -> compiles FutureCueContract recall_trigger in full replay!
	atomVal := model.AtomValue{
		Text: "Always verify migration parity.", Subject: "migrate", Predicate: "verify",
	}
	valHash, err := atomVal.ExactHash()
	if err != nil {
		t.Fatal(err)
	}
	propID := model.NewRevisionProposalID()
	propRev := model.NewRevisionID()
	accRef := "web-accept-full"
	cueAtom := model.Atom{
		AtomID:             model.NewAtomID(),
		RevisionID:         model.NewRevisionID(),
		Kind:               model.AtomKindConstraint,
		EpistemicStatus:    model.EpistemicNotApplicable,
		LifecycleStatus:    model.AtomLifecycleActive,
		Authority:          model.AuthorityUserExplicit,
		Value:              atomVal,
		Scope:              model.TaskScope(taskID),
		ConditionIRVersion: 1,
		ApplicabilityExpr: model.ApplicabilityConstraint(
			model.ConstraintEq(model.FieldPhaseKind, model.TextValue("verify")),
		),
		FutureCueLifecycleExprs: &model.FutureCueLifecycleExprs{
			SuppressExpr: model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
			ResolveExpr:  model.ConstraintEq(model.FieldPhaseKind, model.TextValue("deliver")),
		},
		ValidityInterval: model.ValidityInterval{ValidFromUS: 1080},
		Provenance:       codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		UserAuthorizationProvenance: &model.UserAuthorizationProvenance{
			Mode: model.UserAuthWebAcceptance, UserSourceObservationRef: obsRef,
			SourceMessageHash: [32]byte{1}, ExactValueHash: valHash,
			AuthorizedScopeCeiling: model.TaskScope(taskID), AcceptanceEventRef: &accRef,
		},
		SourceObservationRefs:      codec.NonNilSlice[model.SourceObservationID]{obsRef},
		AcceptedProposalID:         &propID,
		AcceptedProposalRevisionID: &propRev,
		CreatedAtUS:                1080,
	}
	if err := cueAtom.Validate(); err != nil {
		t.Fatalf("cueAtom.Validate: %v", err)
	}
	b.addJournalEvent(b.nextSeq(), "atom_recorded_v1", 1080, 1081,
		wrapEnvelope("atom_recorded", cueAtom), TagZstdDictV1)

	// 6. Procedure + procedure_state (active_stable) + negative_evidence + negative_review (review_event_id).
	procID := model.NewProcedureID()
	procRev := model.NewRevisionID()
	b.addJournalEvent(b.nextSeq(), "procedure_revision_recorded_v1", 1090, 1091,
		wrapEnvelope("procedure_revision_recorded", map[string]any{
			"procedure_id": procID.String(), "revision_id": procRev.String(),
			"draft": map[string]any{
				"scope": map[string]any{"kind": "repository", "repository_id": repoID.String()},
				"title": "Full Replay Proc", "summary": "Promoted via state event",
			},
			"created_at_us": 1090,
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "procedure_state_recorded_v1", 1092, 1093,
		wrapEnvelope("procedure_state_recorded", map[string]any{
			"state_event_id": model.NewRevisionID().String(), "procedure_revision_id": procRev.String(),
			"to_state": "active_stable", "reason": "promoted", "created_at_us": 1092,
		}), TagZstdDictV1)
	negID := model.NewProcedureNegativeEvidenceID()
	negRevID := model.NewRevisionID()
	b.addJournalEvent(b.nextSeq(), "procedure_negative_evidence_recorded_v1", 1094, 1095,
		wrapEnvelope("procedure_negative_evidence_recorded", map[string]any{
			"negative_evidence_id": negID.String(), "procedure_revision_id": procRev.String(),
			"task_id": taskID.String(), "level": "hard",
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "procedure_negative_review_recorded_v1", 1096, 1097,
		wrapEnvelope("procedure_negative_review_recorded", map[string]any{
			"review_event_id": negRevID.String(), "negative_evidence_id": negID.String(),
			"status": "dismissed",
		}), TagZstdDictV1)

	// 7. Recall ledger full replay: need_recorded -> presentation_attempt (emitted) -> retrieval_outcome (claimed).
	needID := model.NewRecallNeedID()
	presAtt := model.NewPresentationAttemptID()
	b.addJournalEvent(b.nextSeq(), "recall_ledger_recorded_v1", 1100, 1101,
		wrapEnvelope("recall_ledger_recorded", map[string]any{
			"kind": "need_recorded",
			"need": map[string]any{
				"recall_need_id": needID.String(), "revision_id": model.NewRevisionID().String(),
				"session_id": "sess-full", "execution_lane_id": laneID.String(),
				"task_id": taskID.String(), "workstream_id": wsID.String(),
				"episode_revision_id": epRev.String(), "repository_id": repoID.String(),
				"obligation_state": "active", "delivery_state": "detected",
				"agent_response": "not_retrieved",
			},
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "recall_ledger_recorded_v1", 1102, 1103,
		wrapEnvelope("recall_ledger_recorded", map[string]any{
			"kind": "presentation_attempt",
			"attempt": map[string]any{
				"presentation_attempt_id": presAtt.String(),
				"recall_need_id":          needID.String(),
				"state":                   "emitted",
			},
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "recall_ledger_recorded_v1", 1104, 1105,
		wrapEnvelope("recall_ledger_recorded", map[string]any{
			"kind": "retrieval_outcome",
			"outcome": map[string]any{
				"request_id":     "req-full-1",
				"recall_need_id": needID.String(),
				"state":          "claimed",
			},
		}), TagZstdDictV1)

	// 8. Config audit (applied v9, followed by rejected v10 attempt) + dormant scenario.
	cfgHash9 := [32]byte{0x09, 0xaa}
	b.addJournalEvent(b.nextSeq(), "config_audit_v1", 1110, 1111,
		wrapEnvelope("config_audit", map[string]any{
			"config_version": 9, "effective_config_hash": cfgHash9,
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "config_audit_v1", 1112, 1113,
		wrapEnvelope("config_audit", map[string]any{
			"config_version": 10, "effective_config_hash": [32]byte{0x0a},
			"reload": map[string]any{
				"previous_config_hash": cfgHash9, "outcome": "rejected",
				"source": "watcher", "actor": "daemon",
			},
		}), TagZstdDictV1)
	b.addJournalEvent(b.nextSeq(), "scenario_recorded_v1", 1114, 1115,
		wrapEnvelope("scenario_recorded", map[string]any{
			"scenario_id": "scenario:1", "revision_id": model.NewRevisionID().String(),
		}), TagZstdDictV1)

	finalFrontier := b.seq
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-r2-bug001-full-replay")
	rep, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir: b.dataDir,
		TargetDataDir: targetDir,
	})
	if err != nil {
		t.Fatalf("Migrate full replay failed: %v", err)
	}
	if !rep.UsedJournalFallback || rep.LegacyFrontier != int64(finalFrontier) {
		t.Fatalf("unexpected full replay header: %+v", rep)
	}
	c := rep.Counts
	if c.Repositories != 1 || c.Worktrees != 1 || c.Tasks != 1 || c.Workstreams != 1 ||
		c.Sessions != 1 || c.CapabilityInventories != 1 || c.CaptureLanes != 1 || c.CaptureGaps != 1 ||
		c.WorkAttempts != 1 || c.WorkArtifacts != 1 || c.ResultEvidence != 1 || c.WorkBindings != 1 ||
		c.AtomsActive != 1 || c.RecallTriggers != 1 || c.ProceduresCurrent != 1 ||
		c.ProcedureStateEvents != 1 || c.ProcedureNegativeEvidence != 1 ||
		c.RecallNeeds != 1 || c.RecallLedgerEvents != 3 || c.SkippedScenarios != 1 {
		t.Fatalf("full journal replay counts mismatch: %+v", c)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		if meta.ConfigVersion != 9 || meta.EffectiveConfigHash != cfgHash9 ||
			meta.ConfigCurrentJSON == nil || meta.ConfigAttemptJSON == nil {
			t.Fatalf("full replay store_meta config mismatch: %+v", meta)
		}

		sess, err := rx.GetSession("session-pi:full", true)
		if err != nil || sess.Revision != 3 || sess.BodyState != "imported" ||
			sess.AccessDecision == nil || *sess.AccessDecision != "approved" ||
			sess.UpdatedSeq != int64(seqSessFinal) {
			t.Fatalf("full replay session mismatch: %+v err=%v", sess, err)
		}

		rn, err := rx.GetRecallNeed(needID.String())
		if err != nil || rn.DeliveryState != "emitted" || rn.AgentResponse != "retrieval_unknown" ||
			rn.ActiveRetrievalRequestID == nil || *rn.ActiveRetrievalRequestID != "req-full-1" {
			t.Fatalf("full replay recall_need mismatch: %+v err=%v", rn, err)
		}

		proc, err := rx.GetCurrentProcedure(procID.String())
		if err != nil || proc.PublicationState != "active_stable" {
			t.Fatalf("full replay procedure state not applied: %+v err=%v", proc, err)
		}

		var negStatus string
		var negRev string
		stmt, _, err := rx.Conn().Prepare(
			`SELECT review_status, latest_review_id FROM procedure_negative_evidence WHERE negative_evidence_id = ?`,
		)
		if err != nil {
			return err
		}
		stmt.BindText(1, negID.String())
		if !stmt.Step() {
			stmt.Close()
			t.Fatal("missing procedure_negative_evidence row")
		}
		negStatus = stmt.ColumnText(0)
		negRev = stmt.ColumnText(1)
		stmt.Close()
		if negStatus != "dismissed" || negRev != negRevID.String() {
			t.Fatalf("negative review not applied: status=%q rev=%q", negStatus, negRev)
		}

		var laneReceipt string
		lStmt, _, err := rx.Conn().Prepare(
			`SELECT receipt_json FROM capture_lanes WHERE execution_lane_id = ?`,
		)
		if err != nil {
			return err
		}
		lStmt.BindText(1, laneID.String())
		if !lStmt.Step() {
			lStmt.Close()
			t.Fatal("missing capture_lanes row")
		}
		laneReceipt = lStmt.ColumnText(0)
		lStmt.Close()
		if laneReceipt == "" {
			t.Fatal("capture_lanes missing joined capture_receipt payload")
		}

		var artRepo string
		aStmt, _, err := rx.Conn().Prepare(
			`SELECT repository_id FROM work_artifacts WHERE revision_id = ?`,
		)
		if err != nil {
			return err
		}
		aStmt.BindText(1, artRev.String())
		if !aStmt.Step() {
			aStmt.Close()
			t.Fatal("missing work_artifacts row")
		}
		artRepo = aStmt.ColumnText(0)
		aStmt.Close()
		if artRepo != repoID.String() {
			t.Fatalf("work_artifact scope repository_id = %q, want %q", artRepo, repoID)
		}

		var wbTask string
		wStmt, _, err := rx.Conn().Prepare(
			`SELECT primary_task_id FROM work_bindings WHERE record_id = ?`,
		)
		if err != nil {
			return err
		}
		wStmt.BindText(1, wbRev)
		if !wStmt.Step() {
			wStmt.Close()
			t.Fatal("missing work_bindings row")
		}
		wbTask = wStmt.ColumnText(0)
		wStmt.Close()
		if wbTask != taskID.String() {
			t.Fatalf("work_binding primary_task_id = %q, want %q", wbTask, taskID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMigrateProcedureRollbackAndTerminalSearchLifecycle covers R2-BUG-051:
//  1. Rolled-back procedures where rev1 (seq=10) is restored after rev2 (seq=20)
//     was rolled back (rev2 -> rolled_back at seq=30, rev1 -> active_probationary
//     at seq=31) must mark rev1 is_current=1 (search_docs: current/active) and
//     rev2 is_current=0 with publication_state=rolled_back (historical/terminal).
//  2. State events reconcile stale/empty object_rows.publication_state, and all-
//     terminal procedures fall back to the highest state-event/creation seq.
//  3. Both rolled_back and suspended procedures index search_docs.lifecycle=terminal
//     while keeping search_docs == search_fts_docsize parity.
func TestMigrateProcedureRollbackAndTerminalSearchLifecycle(t *testing.T) {
	b := newLegacyDBBuilder(t, 8)
	repoID := model.NewRepositoryID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:repository:" + repoID.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "repository",
		ObjectID: strPtr(repoID.String()),
		PayloadJSON: wrapEnvelope("repository_instance_recorded", map[string]any{
			"repository_id": repoID.String(),
			"identity": map[string]any{
				"kind": "git_root", "canonical_root_path": "/repo/proc-rb",
			},
			"revision": 1, "created_at_us": 500, "updated_at_us": 500,
		}),
		Seq: 1, CodecTag: TagZstdDictV1,
	})

	addProc := func(
		procID model.ProcedureID,
		revID model.RevisionID,
		title string,
		stalePub *string,
		seq uint64,
		createdAt int64,
	) {
		b.addObjectRow(legacyObjInsert{
			RowID:            "object:procedure:" + procID.String() + ":" + revID.String(),
			RowClass:         "object",
			ObjectFamily:     strPtr("procedure"),
			ObjectKind:       "procedure_revision",
			ObjectID:         strPtr(procID.String()),
			CurrentRevID:     strPtr(revID.String()),
			PublicationState: stalePub,
			RepositoryID:     strPtr(repoID.String()),
			PayloadJSON: wrapEnvelope("procedure_revision_recorded", map[string]any{
				"procedure_id": procID.String(),
				"revision_id":  revID.String(),
				"draft": map[string]any{
					"scope": map[string]any{
						"kind": "repository", "repository_id": repoID.String(),
					},
					"title": title, "summary": title + " summary",
				},
				"created_at_us": createdAt,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	addState := func(
		revID model.RevisionID,
		fromState *string,
		toState string,
		reason string,
		seq uint64,
		createdAt int64,
	) string {
		evID := model.NewRevisionID().String()
		payload := map[string]any{
			"state_event_id":        evID,
			"procedure_revision_id": revID.String(),
			"to_state":              toState,
			"reason":                reason,
			"created_at_us":         createdAt,
		}
		if fromState != nil {
			payload["from_state"] = *fromState
		}
		b.addObjectRow(legacyObjInsert{
			RowID:            "object:procedure_state:" + evID,
			RowClass:         "object",
			ObjectFamily:     strPtr("procedure"),
			ObjectKind:       "procedure_state_event",
			PublicationState: strPtr(toState),
			RepositoryID:     strPtr(repoID.String()),
			PayloadJSON:      wrapEnvelope("procedure_state_recorded", payload),
			Seq:              seq,
			CodecTag:         TagZstdDictV1,
		})
		return evID
	}

	// 1. Rolled-back procedure with restored rev1 (stale object_rows.publication_state).
	procRB := model.NewProcedureID()
	rbRev1 := model.NewRevisionID()
	rbRev2 := model.NewRevisionID()
	addProc(procRB, rbRev1, "Rollback Restored Rev1", strPtr("superseded"), 10, 1000)
	evRB1Init := addState(rbRev1, nil, "active_probationary", "accepted", 11, 1001)
	addProc(procRB, rbRev2, "Rollback Broken Rev2", strPtr("active_probationary"), 20, 2000)
	evRB1Sup := addState(rbRev1, strPtr("active_probationary"), "superseded", "replaced", 21, 2001)
	evRB2Init := addState(rbRev2, nil, "active_probationary", "accepted", 22, 2002)
	evRB2Roll := addState(rbRev2, strPtr("active_probationary"), "rolled_back", "rollback", 30, 3000)
	evRB1Rest := addState(rbRev1, strPtr("superseded"), "active_probationary", "rollback", 31, 3001)

	// 2. All-terminal procedure (rolled_back without restoration -> latest seq revB wins).
	procAllTerm := model.NewProcedureID()
	termRevA := model.NewRevisionID()
	termRevB := model.NewRevisionID()
	addProc(procAllTerm, termRevA, "Terminal RevA", strPtr("superseded"), 40, 4000)
	addState(termRevA, nil, "active_probationary", "accepted", 41, 4001)
	addProc(procAllTerm, termRevB, "Terminal RevB", nil, 50, 5000)
	addState(termRevA, strPtr("active_probationary"), "superseded", "replaced", 51, 5001)
	addState(termRevB, nil, "active_probationary", "accepted", 52, 5002)
	addState(termRevB, strPtr("active_probationary"), "rolled_back", "rollback", 60, 6000)

	// 3. Suspended procedure -> must index search_docs.lifecycle="terminal".
	procSusp := model.NewProcedureID()
	suspRev := model.NewRevisionID()
	addProc(procSusp, suspRev, "Suspended Procedure", strPtr("suspended"), 70, 7000)
	addState(suspRev, nil, "active_probationary", "accepted", 71, 7001)
	addState(suspRev, strPtr("active_probationary"), "suspended", "confirmed_harm", 72, 7002)

	// 4. Live review_hold rev1 must beat rolled_back rev2 despite lower creation/state seq.
	procHold := model.NewProcedureID()
	holdRev1 := model.NewRevisionID()
	holdRev2 := model.NewRevisionID()
	addProc(procHold, holdRev1, "ReviewHold Rev1", strPtr("review_hold"), 80, 8000)
	addState(holdRev1, nil, "active_probationary", "accepted", 81, 8001)
	addState(holdRev1, strPtr("active_probationary"), "review_hold", "suspected_harm", 82, 8002)
	addProc(procHold, holdRev2, "RolledBack Rev2", strPtr("rolled_back"), 83, 8003)
	addState(holdRev2, nil, "active_probationary", "accepted", 84, 8004)
	addState(holdRev2, strPtr("active_probationary"), "rolled_back", "rollback", 85, 8005)

	b.sealMeta(85)
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-r2-bug051")
	rep, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir: b.dataDir,
		TargetDataDir: targetDir,
	})
	if err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}
	if rep.Counts.ProceduresTotal != 7 || rep.Counts.ProceduresCurrent != 4 {
		t.Fatalf("unexpected procedure counts: %+v", rep.Counts)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	type procExpect struct {
		revID       string
		isCurrent   int
		pubState    string
		currentness string
		lifecycle   string
	}
	wants := []procExpect{
		{rbRev1.String(), 1, "active_probationary", "current", "active"},
		{rbRev2.String(), 0, "rolled_back", "historical", "terminal"},
		{termRevA.String(), 0, "superseded", "historical", "terminal"},
		{termRevB.String(), 1, "rolled_back", "current", "terminal"},
		{suspRev.String(), 1, "suspended", "current", "terminal"},
		{holdRev1.String(), 1, "review_hold", "current", "active"},
		{holdRev2.String(), 0, "rolled_back", "historical", "terminal"},
	}

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		curRB, err := rx.GetCurrentProcedure(procRB.String())
		if err != nil {
			t.Fatalf("GetCurrentProcedure(procRB): %v", err)
		}
		if curRB.RevisionID != rbRev1.String() || curRB.PublicationState != "active_probationary" {
			t.Fatalf("GetCurrentProcedure(procRB) = %+v, want rev1 active_probationary", curRB)
		}

		for _, w := range wants {
			pStmt, _, err := rx.Conn().Prepare(
				`SELECT is_current, publication_state FROM procedures WHERE revision_id = ?`,
			)
			if err != nil {
				return err
			}
			pStmt.BindText(1, w.revID)
			if !pStmt.Step() {
				pStmt.Close()
				t.Fatalf("missing procedures row for %s", w.revID)
			}
			gotCur := int(pStmt.ColumnInt64(0))
			gotPub := pStmt.ColumnText(1)
			pStmt.Close()
			if gotCur != w.isCurrent || gotPub != w.pubState {
				t.Fatalf(
					"procedure %s: got (is_current=%d, pub=%q), want (%d, %q)",
					w.revID, gotCur, gotPub, w.isCurrent, w.pubState,
				)
			}

			sStmt, _, err := rx.Conn().Prepare(
				`SELECT currentness, lifecycle FROM search_docs
				 WHERE object_kind = 'procedure_revision' AND candidate_id = ?`,
			)
			if err != nil {
				return err
			}
			sStmt.BindText(1, w.revID)
			if !sStmt.Step() {
				sStmt.Close()
				t.Fatalf("missing search_docs row for procedure %s", w.revID)
			}
			gotCurr := sStmt.ColumnText(0)
			gotLife := sStmt.ColumnText(1)
			sStmt.Close()
			if gotCurr != w.currentness || gotLife != w.lifecycle {
				t.Fatalf(
					"search_docs %s: got (%q, %q), want (%q, %q)",
					w.revID, gotCurr, gotLife, w.currentness, w.lifecycle,
				)
			}
		}

		// Verify procedure_state_events is_current flags on the rolled-back procedure.
		evWants := map[string]int{
			evRB1Init: 0, evRB1Sup: 0, evRB1Rest: 1,
			evRB2Init: 0, evRB2Roll: 1,
		}
		for evID, wantCur := range evWants {
			eStmt, _, err := rx.Conn().Prepare(
				`SELECT is_current FROM procedure_state_events WHERE state_event_id = ?`,
			)
			if err != nil {
				return err
			}
			eStmt.BindText(1, evID)
			if !eStmt.Step() {
				eStmt.Close()
				t.Fatalf("missing procedure_state_event %s", evID)
			}
			got := int(eStmt.ColumnInt64(0))
			eStmt.Close()
			if got != wantCur {
				t.Fatalf("state_event %s is_current=%d, want %d", evID, got, wantCur)
			}
		}

		// Verify search_docs == search_fts_docsize parity.
		var docsCnt, ftsCnt int64
		for _, pair := range []struct {
			q   string
			dst *int64
		}{
			{`SELECT COUNT(*) FROM search_docs`, &docsCnt},
			{`SELECT COUNT(*) FROM search_fts_docsize`, &ftsCnt},
		} {
			cStmt, _, err := rx.Conn().Prepare(pair.q)
			if err != nil {
				return err
			}
			if cStmt.Step() {
				*pair.dst = cStmt.ColumnInt64(0)
			}
			cStmt.Close()
		}
		if docsCnt == 0 || docsCnt != ftsCnt {
			t.Fatalf("search parity broken: search_docs=%d search_fts_docsize=%d", docsCnt, ftsCnt)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestMigratePurgedRepoTaskClosureNoResurrection verifies R3-BUG-015 (#1050):
// migrating a v1 DB with a scope_purges tombstone for R1 must compute the full
// purgedTasks closure (repo membership, worktree-only membership, and purged-only
// workstream/binding tasks) so ZERO task-scoped atoms, proposals, work_artifacts,
// semantic_digests, work/recall/source/relation rows, or search_docs/search_fts
// entries resurrect, while a multi-repo task retaining live R2 still migrates cleanly.
func TestMigratePurgedRepoTaskClosureNoResurrection(t *testing.T) {
	for _, includeRaw := range []bool{false, true} {
		name := "lean"
		if includeRaw {
			name = "include_raw_evidence"
		}
		t.Run(name, func(t *testing.T) {
			runPurgedRepoTaskClosureCase(t, includeRaw)
		})
	}
}

func runPurgedRepoTaskClosureCase(t *testing.T, includeRaw bool) {
	t.Helper()
	b := newLegacyDBBuilder(t, 8)

	repoR1 := model.NewRepositoryID()
	repoR2 := model.NewRepositoryID()
	wt1 := model.NewWorktreeID()
	wt2 := model.NewWorktreeID()

	// Scope purge tombstone for R1.
	seqPurge := b.nextSeq()
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:scope_purge:repository:" + repoR1.String(), RowClass: "projection",
		ObjectKind: "scope_purge_progress", ObjectID: strPtr(repoR1.String()),
		PayloadJSON: wrapEnvelope("scope_purge_progress_recorded", map[string]any{
			"schema_version": 1,
			"target": map[string]any{
				"kind": "repository", "repository_id": repoR1.String(), "repository_revision": 1,
			},
			"confirmation_frontier": seqPurge,
			"deletion_generation":   1,
			"stage":                 "purged",
			"next_ordinal":          1,
			"purge_job_id":          model.NewJobID().String(),
			"recorded_at_us":        1000,
		}),
		Seq: seqPurge, CodecTag: TagZstdDictV1,
	})

	// Residual R1 + live R2 repositories and their worktrees.
	for _, repoID := range []model.RepositoryID{repoR1, repoR2} {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:repository:" + repoID.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "repository",
			ObjectID: strPtr(repoID.String()), RepositoryID: strPtr(repoID.String()),
			PayloadJSON: wrapEnvelope("repository_instance_recorded", map[string]any{
				"repository_id": repoID.String(), "repository_revision": 1,
				"current_path": "/tmp/" + repoID.String(), "recorded_at_us": 1000,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	for _, pair := range []struct {
		wt   model.WorktreeID
		repo model.RepositoryID
	}{
		{wt1, repoR1},
		{wt2, repoR2},
	} {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:worktree:" + pair.wt.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "worktree",
			ObjectID: strPtr(pair.wt.String()), RepositoryID: strPtr(pair.repo.String()),
			WorktreeID: strPtr(pair.wt.String()),
			PayloadJSON: wrapEnvelope("worktree_instance_recorded", map[string]any{
				"worktree_instance_id": pair.wt.String(), "worktree_revision": 1,
				"repository_instance_id": pair.repo.String(), "kind": "primary",
				"lifecycle": "active", "recorded_at_us": 1000,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}

	// Task variants:
	//  - t1Repo:   purged via scope_memberships:[{repository_instance_id: R1}]
	//  - t1WT:     purged via worktree-only scope_memberships:[{worktree_instance_ids: [WT1]}]
	//  - t1WSOnly: empty scope_memberships, whose only workstream belongs to purged R1
	//  - tMulti:   multi-repo task retaining live R2 (plus historical purged-only rev in journal)
	t1Repo := model.NewTaskID()
	t1RepoRev := model.NewRevisionID()
	t1WT := model.NewTaskID()
	t1WTRev := model.NewRevisionID()
	t1WSOnly := model.NewTaskID()
	t1WSOnlyRev := model.NewRevisionID()
	tMulti := model.NewTaskID()
	tMultiOldRev := model.NewRevisionID()
	tMultiLiveRev := model.NewRevisionID()

	addTaskRow := func(tid model.TaskID, rev model.RevisionID, goal string, memberships []any) {
		seq := b.nextSeq()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:task:" + tid.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "task",
			ObjectID: strPtr(tid.String()), CurrentRevID: strPtr(rev.String()),
			PayloadJSON: wrapEnvelope("task_recorded", map[string]any{
				"task_id": tid.String(), "revision_id": rev.String(),
				"lifecycle": "active", "canonical_goal": goal,
				"created_at_us": 1100, "scope_memberships": memberships,
			}),
			Seq: seq, CodecTag: TagZstdDictV1,
		})
	}
	addTaskRow(t1Repo, t1RepoRev, "PURGED_T1_REPO_TASK_CANARY", []any{
		map[string]any{"repository_instance_id": repoR1.String()},
	})
	addTaskRow(t1WT, t1WTRev, "PURGED_T1_WT_TASK_CANARY", []any{
		map[string]any{"worktree_instance_ids": []string{wt1.String()}},
	})
	addTaskRow(t1WSOnly, t1WSOnlyRev, "PURGED_T1_WSONLY_TASK_CANARY", []any{})

	// Historical journal revision of tMulti had only R1, but current revision retains live R2.
	b.addJournalEvent(b.nextSeq(), "task_recorded_v1", 1050, 1051, wrapEnvelope("task_recorded", map[string]any{
		"task_id": tMulti.String(), "revision_id": tMultiOldRev.String(),
		"lifecycle": "active", "canonical_goal": "historical R1-only rev",
		"created_at_us": 1050,
		"scope_memberships": []any{
			map[string]any{"repository_instance_id": repoR1.String()},
		},
	}), TagZstdDictV1)
	addTaskRow(tMulti, tMultiLiveRev, "LIVE_MULTI_REPO_TASK_CANARY", []any{
		map[string]any{"repository_instance_id": repoR1.String()},
		map[string]any{"repository_instance_id": repoR2.String()},
	})

	// Workstreams:
	//  - wsT1Repo has repository_instance_id=nil (only task_id=t1Repo links it to purged R1!)
	//  - wsT1WSOnly has repository_instance_id=R1 (marks t1WSOnly as purged!)
	wsT1Repo := model.NewWorkstreamID()
	wsT1RepoRev := model.NewRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:workstream:" + wsT1Repo.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "workstream",
		ObjectID: strPtr(wsT1Repo.String()), CurrentRevID: strPtr(wsT1RepoRev.String()),
		PayloadJSON: wrapEnvelope("workstream_recorded", map[string]any{
			"workstream_id": wsT1Repo.String(), "revision_id": wsT1RepoRev.String(),
			"task_id": t1Repo.String(), "status": "active",
			"workstream_goal": "PURGED_T1_REPO_WS_CANARY",
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})
	wsT1Only := model.NewWorkstreamID()
	wsT1OnlyRev := model.NewRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:workstream:" + wsT1Only.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "workstream",
		ObjectID: strPtr(wsT1Only.String()), CurrentRevID: strPtr(wsT1OnlyRev.String()),
		PayloadJSON: wrapEnvelope("workstream_recorded", map[string]any{
			"workstream_id": wsT1Only.String(), "revision_id": wsT1OnlyRev.String(),
			"task_id": t1WSOnly.String(), "repository_instance_id": repoR1.String(),
			"status": "active", "workstream_goal": "PURGED_T1_WSONLY_WS_CANARY",
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})

	// Helper to add task-scoped atom, proposal, work_artifact, and semantic_digest
	// (ALL with repository_id=nil, worktree_id=nil!).
	addTaskScopedChildren := func(tid model.TaskID, obs model.SourceObservationID, tag string) (model.AtomID, model.RevisionID) {
		aid := model.NewAtomID()
		arev := model.NewRevisionID()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:atom:atom_revision:" + arev.String(), RowClass: "object",
			ObjectFamily: strPtr("atom"), ObjectKind: "atom_revision",
			ObjectID: strPtr(aid.String()), CurrentRevID: strPtr(arev.String()),
			PayloadJSON: wrapEnvelope("atom_recorded", map[string]any{
				"atom_id": aid.String(), "revision_id": arev.String(), "kind": "fact",
				"epistemic_status": "verified", "lifecycle_status": "active",
				"authority": "user_explicit",
				"value": map[string]any{
					"text": tag + "_ATOM_CANARY", "subject": "sub", "predicate": "pred",
				},
				"scope":                   map[string]any{"kind": "task", "task_id": tid.String()},
				"source_observation_refs": []string{obs.String()},
				"created_at_us":           1200,
			}),
			Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
		})

		propID := model.NewRevisionProposalID()
		propRev := model.NewRevisionID()
		draft := model.AtomDraft{
			Kind:            model.AtomKindFact,
			EpistemicStatus: model.EpistemicUnverified,
			Value: model.AtomValue{
				Text:                 tag + "_PROP_CANARY",
				Subject:              "prop_sub",
				Predicate:            "prop_pred",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   model.TaskScope(tid),
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: 1250},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
			EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		prop := model.RevisionProposal{
			ProposalID:         propID,
			ProposalRevisionID: propRev,
			TargetKind:         model.ProposalTargetAtom,
			Operation:          model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs:     codec.NonNilSlice[string]{obs.String()},
			SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			Status:           model.ProposalStatusPending,
			WaitingOn:        codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:        model.ProposalCreatedByAgent,
			CreatedAtUS:      1250,
		}
		b.addObjectRow(legacyObjInsert{
			RowID:    "object:revision_proposal:revision_proposal_revision:" + propRev.String(),
			RowClass: "object", ObjectFamily: strPtr("revision_proposal"),
			ObjectKind: "revision_proposal_revision",
			ObjectID:   strPtr(propID.String()), CurrentRevID: strPtr(propRev.String()),
			PayloadJSON: wrapEnvelope("revision_proposal_recorded", prop),
			Seq:         b.nextSeq(), CodecTag: TagZstdDictV1,
		})

		artID := model.NewWorkArtifactID()
		artRev := model.NewRevisionID()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:work_artifact:" + artRev.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "work_artifact",
			ObjectID: strPtr(artID.String()), CurrentRevID: strPtr(artRev.String()),
			PayloadJSON: wrapEnvelope("work_artifact_recorded", map[string]any{
				"work_artifact_id": artID.String(),
				"revision": map[string]any{
					"revision_id":    artRev.String(),
					"logical_name":   tag + "_ARTIFACT_CANARY",
					"media_type":     "text/plain",
					"payload_status": "metadata_only",
					"scope":          map[string]any{"kind": "task", "task_id": tid.String()},
					"created_at_us":  1300,
				},
			}),
			Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
		})

		digID := model.NewSemanticDigestID()
		b.addObjectRow(legacyObjInsert{
			RowID: "object:work:semantic_digest:" + digID.String(), RowClass: "object",
			ObjectFamily: strPtr("work"), ObjectKind: "semantic_digest",
			ObjectID: strPtr(digID.String()),
			PayloadJSON: wrapEnvelope("semantic_digest_recorded", map[string]any{
				"semantic_digest_id": digID.String(),
				"task_id":            tid.String(),
				"from_watermark":     1, "to_watermark": 10,
				"trigger": "episode_finalization", "status": "llm_enriched",
				"created_at_us": 1350,
				"application":   map[string]any{"key_insight": tag + "_DIGEST_CANARY"},
			}),
			Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
		})
		return aid, arev
	}

	obsPurged1, _ := model.DeriveSourceObservationID("session-pi:p1", "rev1", "bytes:0..64")
	recPurged1, _ := model.DeriveSourceReceiptID("session-pi:p1", "rev1", "bytes:0..64")
	obsPurgedWT, _ := model.DeriveSourceObservationID("session-pi:pwt", "rev1", "bytes:0..64")
	obsPurgedWS, _ := model.DeriveSourceObservationID("session-pi:pws", "rev1", "bytes:0..64")
	obsLive, _ := model.DeriveSourceObservationID("session-pi:live", "rev1", "bytes:0..64")
	recLive, _ := model.DeriveSourceReceiptID("session-pi:live", "rev1", "bytes:0..64")

	_, atomPurgedRepoRev := addTaskScopedChildren(t1Repo, obsPurged1, "PURGED_T1_REPO")
	_, atomPurgedWTRev := addTaskScopedChildren(t1WT, obsPurgedWT, "PURGED_T1_WT")
	addTaskScopedChildren(t1WSOnly, obsPurgedWS, "PURGED_T1_WSONLY")
	_, atomLiveRev := addTaskScopedChildren(tMulti, obsLive, "LIVE_MULTI_REPO_TASK")

	// Additional purged-task-only work, recall, source, and relation rows (all repository_id=nil).
	epPurged := model.NewWorkEpisodeID()
	epPurgedRev := model.NewRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_episode:" + epPurgedRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "work_episode",
		ObjectID: strPtr(epPurged.String()), CurrentRevID: strPtr(epPurgedRev.String()),
		PayloadJSON: wrapEnvelope("work_episode_recorded", map[string]any{
			"episode_id": epPurged.String(), "revision_id": epPurgedRev.String(),
			"task_id": t1Repo.String(), "workstream_id": wsT1Repo.String(),
			"lifecycle_status": "closed", "boundary_status": "confirmed",
			"source_watermark": 5, "semantic_watermark": 5,
			"phase_contract": map[string]any{"local_goal": "PURGED_T1_REPO_EPISODE_CANARY"},
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_checkpoint:" + epPurgedRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "work_checkpoint",
		PayloadJSON: wrapEnvelope("work_checkpoint_recorded", map[string]any{
			"episode_id": epPurged.String(), "episode_revision_id": epPurgedRev.String(),
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})
	attPurged := model.NewAttemptID()
	attPurgedRev := model.NewRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:attempt:" + attPurgedRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "attempt",
		ObjectID: strPtr(attPurged.String()), CurrentRevID: strPtr(attPurgedRev.String()),
		PayloadJSON: wrapEnvelope("attempt_recorded", map[string]any{
			"attempt_id": attPurged.String(), "revision_id": attPurgedRev.String(),
			"task_id": t1Repo.String(), "workstream_id": wsT1Repo.String(),
			"lifecycle_status": "active",
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})
	resPurged := model.NewResultEvidenceID()
	resPurgedRev := model.NewRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:result_evidence:" + resPurgedRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "result_evidence",
		ObjectID: strPtr(resPurged.String()), CurrentRevID: strPtr(resPurgedRev.String()),
		PayloadJSON: wrapEnvelope("result_evidence_recorded", map[string]any{
			"result_evidence_id": resPurged.String(), "revision_id": resPurgedRev.String(),
			"attempt_id": attPurged.String(), "completeness": "complete", "created_at_us": 1400,
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})
	wbPurgedRev := model.NewWorkBindingRevisionID()
	b.addObjectRow(legacyObjInsert{
		RowID: "object:work:work_binding:" + wbPurgedRev.String(), RowClass: "object",
		ObjectFamily: strPtr("work"), ObjectKind: "work_binding",
		ObjectID: strPtr(wbPurgedRev.String()), CurrentRevID: strPtr(wbPurgedRev.String()),
		PayloadJSON: wrapEnvelope("work_binding_recorded", map[string]any{
			"work_binding_revision_id": wbPurgedRev.String(),
			"revision_generation":      1, "assignment_status": "resolved",
			"primary_binding": map[string]any{
				"task_id": t1Repo.String(), "workstream_id": wsT1Repo.String(),
			},
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})
	b.addObjectRow(legacyObjInsert{
		RowID: "projection:recall_trigger:rt-purged-task", RowClass: "projection",
		ObjectKind: "recall_trigger_index",
		PayloadJSON: wrapEnvelope("recall_trigger", map[string]any{
			"contract_id": "rt-purged-task", "source_revision_id": atomPurgedRepoRev.String(),
			"task_id": t1Repo.String(), "source_watermark": 5,
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})
	needPurged := model.NewRecallNeedID()
	b.addObjectRow(legacyObjInsert{
		RowID: "runtime:recall_need:" + needPurged.String(), RowClass: "runtime",
		ObjectKind: "recall_need",
		PayloadJSON: wrapEnvelope("recall_need", map[string]any{
			"recall_need_id": needPurged.String(), "revision_id": model.NewRevisionID().String(),
			"session_id": "sess-p1", "execution_lane_id": model.NewExecutionLaneID().String(),
			"task_id": t1Repo.String(), "workstream_id": wsT1Repo.String(),
			"episode_revision_id": epPurgedRev.String(),
			"obligation_state":    "active", "delivery_state": "detected",
			"agent_response": "not_retrieved",
		}),
		Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
	})

	addTaskSource := func(
		recID model.SourceReceiptID, obsID model.SourceObservationID,
		srcInst, sessRef string, tid model.TaskID, text string,
	) {
		b.addObjectRow(legacyObjInsert{
			RowID: "object:evidence:source_receipt:" + recID.String(), RowClass: "object",
			ObjectFamily: strPtr("evidence"), ObjectKind: "source_receipt",
			ObjectID: strPtr(recID.String()), SessionID: strPtr(sessRef),
			PayloadJSON: wrapEnvelope("source_receipt_recorded", map[string]any{
				"source_receipt_id": recID.String(), "source_observation_id": obsID.String(),
				"source_instance_id": srcInst, "source_revision": "rev1",
				"source_record_identity": "bytes:0..64", "source_session_ref": sessRef,
				"source_kind": "pi_session_jsonl", "identity_domain": "pi-session-jsonl-v1",
				"observation_role": "message", "archive_mode": "external_indexed",
				"source_sequence": 1, "cas_ref": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"protected_length": len(text), "original_length": len(text),
				"event_time_us": 1500, "recorded_at_us": 1500,
				"task_id": tid.String(),
			}),
			Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
		})
		b.addObjectRow(legacyObjInsert{
			RowID: "object:evidence:source_observation:" + obsID.String(), RowClass: "object",
			ObjectFamily: strPtr("evidence"), ObjectKind: "source_observation",
			ObjectID: strPtr(obsID.String()),
			PayloadJSON: wrapEnvelope("source_observation_recorded", map[string]any{
				"source_observation_id": obsID.String(), "source_receipt_ref": recID.String(),
			}),
			Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
		})
		spanHash, _ := model.DeriveEvidenceSpanHash(obsID, 1, text)
		b.addObjectRow(legacyObjInsert{
			RowID: "projection:evidence_surface:" + obsID.String(), RowClass: "projection",
			ObjectKind: "evidence_surface",
			PayloadJSON: wrapEnvelope("evidence_surface_recorded", map[string]any{
				"source_observation_revision_ref": obsID.String(),
				"protected_text":                  text,
				"span_hash":                       fmt.Sprintf("%x", spanHash),
				"canonicalization_version":        1,
			}),
			Seq: b.nextSeq(), CodecTag: TagZstdDictV1,
		})
	}
	addTaskSource(recPurged1, obsPurged1, "session-pi:p1", "sess-p1", t1Repo, "PURGED_T1_REPO_SRC_CANARY")
	addTaskSource(recLive, obsLive, "session-pi:live", "sess-live", tMulti, "LIVE_MULTI_REPO_SRC_CANARY")

	b.addRelation("atom_from_source_observation", atomPurgedRepoRev.String(), obsPurged1.String(), b.nextSeq())
	b.addRelation("atom_supports", atomPurgedWTRev.String(), atomLiveRev.String(), b.nextSeq())
	b.addRelation("atom_from_source_observation", atomLiveRev.String(), obsLive.String(), b.nextSeq())

	b.sealMeta(b.seq)
	b.checkpointAndClose()

	targetDir := filepath.Join(filepath.Dir(b.dataDir), "v2-r3-bug015")
	rep, err := Migrate(context.Background(), MigrateOptions{
		SourceDataDir:      b.dataDir,
		TargetDataDir:      targetDir,
		IncludeRawEvidence: includeRaw,
	})
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if !rep.Counts.FTSParityOK || rep.Counts.SearchDocs == 0 || rep.Counts.SearchDocs != rep.Counts.SearchFTSDocsize {
		t.Fatalf("FTS parity broken: %+v", rep.Counts)
	}

	st, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	purgedTaskIDs := []string{t1Repo.String(), t1WT.String(), t1WSOnly.String()}
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		countQ := func(q string, args ...any) int64 {
			stmt, _, err := rx.Conn().Prepare(q)
			if err != nil {
				t.Fatalf("prepare %q: %v", q, err)
			}
			defer stmt.Close()
			if err := sqliteutil.BindArgs(stmt, args...); err != nil {
				t.Fatalf("bind %q: %v", q, err)
			}
			if !stmt.Step() {
				if err := stmt.Err(); err != nil {
					t.Fatalf("step %q: %v", q, err)
				}
				return 0
			}
			return stmt.ColumnInt64(0)
		}

		// Exact 1 survivor (tMulti) in each task-scoped primary table, and 0 for all purged tasks.
		for _, tc := range []struct {
			tbl    string
			col    string
			wantOk int64
		}{
			{"tasks", "task_id", 1},
			{"atoms", "task_id", 1},
			{"proposals", "task_id", 1},
			{"work_artifacts", "task_id", 1},
			{"semantic_digests", "task_id", 1},
			{"source_records", "task_id", 1},
		} {
			total := countQ("SELECT COUNT(*) FROM " + tc.tbl)
			liveCnt := countQ("SELECT COUNT(*) FROM "+tc.tbl+" WHERE "+tc.col+" = ?", tMulti.String())
			if total != tc.wantOk || liveCnt != tc.wantOk {
				t.Fatalf("table %s: total=%d live(tMulti)=%d, want %d", tc.tbl, total, liveCnt, tc.wantOk)
			}
			for _, ptid := range purgedTaskIDs {
				if n := countQ("SELECT COUNT(*) FROM "+tc.tbl+" WHERE "+tc.col+" = ?", ptid); n != 0 {
					t.Fatalf("table %s leaked %d rows for purged task %s", tc.tbl, n, ptid)
				}
			}
		}

		// All purged-only auxiliary tables must have 0 rows.
		for _, tbl := range []string{
			"workstreams", "work_episodes", "work_checkpoints", "work_attempts",
			"result_evidence", "work_bindings", "recall_triggers", "recall_needs",
		} {
			if n := countQ("SELECT COUNT(*) FROM " + tbl); n != 0 {
				t.Fatalf("table %s leaked %d purged-task rows", tbl, n)
			}
		}

		// Only the single live relation edge (atomLiveRev -> obsLive) may survive.
		if n := countQ(`SELECT COUNT(*) FROM relations`); n != 1 {
			t.Fatalf("relations count = %d, want 1", n)
		}

		// ZERO search_docs or search_fts rows for any purged task or canary token.
		for _, ptid := range purgedTaskIDs {
			if n := countQ(`SELECT COUNT(*) FROM search_docs WHERE task_id = ?`, ptid); n != 0 {
				t.Fatalf("search_docs leaked %d rows for purged task %s", n, ptid)
			}
		}
		if n := countQ(`SELECT COUNT(*) FROM search_docs WHERE text LIKE '%PURGED_T1_%'`); n != 0 {
			t.Fatalf("search_docs leaked %d rows matching PURGED_T1_*", n)
		}
		for _, tok := range []string{
			"PURGED_T1_REPO_ATOM_CANARY",
			"PURGED_T1_REPO_PROP_CANARY",
			"PURGED_T1_REPO_ARTIFACT_CANARY",
			"PURGED_T1_REPO_DIGEST_CANARY",
			"PURGED_T1_REPO_SRC_CANARY",
			"PURGED_T1_WT_ATOM_CANARY",
			"PURGED_T1_WSONLY_ATOM_CANARY",
		} {
			if n := countQ(`SELECT COUNT(*) FROM search_fts WHERE search_fts MATCH ?`, tok); n != 0 {
				t.Fatalf("search_fts leaked %d rows for purged canary %q", n, tok)
			}
		}
		if n := countQ(
			`SELECT COUNT(*) FROM search_fts WHERE search_fts MATCH ?`,
			"LIVE_MULTI_REPO_TASK_ATOM_CANARY",
		); n != 1 {
			t.Fatalf("search_fts count for live multi-repo task atom = %d, want 1", n)
		}
		if docsCnt, ftsCnt, ok, err := rx.CheckFTSParity(); err != nil || !ok || docsCnt != ftsCnt {
			t.Fatalf("CheckFTSParity = (%d, %d, %v, %v)", docsCnt, ftsCnt, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
