package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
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
			n, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tbl)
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
			curCnt, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tc.table+` WHERE is_current = 1`)
			if err != nil {
				return err
			}
			histCnt, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tc.table+` WHERE is_current = 0`)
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
			curCnt, err := querySingleInt64(rx.Conn(),
				`SELECT COUNT(*) FROM search_docs WHERE object_kind = ? AND currentness = 'current'`, sc.objectKind)
			if err != nil {
				return err
			}
			histCnt, err := querySingleInt64(rx.Conn(),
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
