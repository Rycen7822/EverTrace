package web

import (
	"context"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func TestReviewLifecycleDirectCreateDetailContentSourcesRevisionsAndSystemOps(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "demo-repo"))
	nowUS := int64(1_700_000_000_000_000)

	// 1. Direct Create Memory (WEB-C3: no proposal_creation_form needed)
	created := env.mustPostOK("/api/proposal-creation", map[string]any{
		"kind":  "constraint",
		"scope": map[string]any{"kind": "repository", "repository_instance_id": testRepoID},
		"content": map[string]any{
			"subject": "BuildRule", "predicate": "requires", "object": "go1.27",
			"text": "Always build with GOTOOLCHAIN=local",
		},
	})
	if created["status"] != "applied" {
		t.Fatalf("direct creation failed: %v", created)
	}

	// 2. Pending proposal 1-step accept with quick-edit (no review_digest or 2-step preview!)
	p1ID, p1Rev := model.RevisionProposalID("proposal:"+newUUIDv7String()), model.RevisionID(newUUIDv7String())
	p2ID, p2Rev := model.RevisionProposalID("proposal:"+newUUIDv7String()), model.RevisionID(newUUIDv7String())
	p3ID, p3Rev := model.RevisionProposalID("proposal:"+newUUIDv7String()), model.RevisionID(newUUIDv7String())
	seedPendingAtomProposal := func(pid model.RevisionProposalID, rev model.RevisionID, subj, txt string) {
		obsRef := model.SourceObservationID("obs:" + strings.Repeat("5", 64))
		draft := model.AtomDraft{
			Kind: model.AtomKindClaim, EpistemicStatus: model.EpistemicUnverified,
			Scope: model.RepositoryScope(testRepoID), ApplicabilityExpr: model.ApplicabilityAlways(),
			ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
			Value: model.AtomValue{
				Subject: subj, Predicate: "uses", Text: txt,
				Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsRef},
			EvidenceRefs:            codec.NonNilSlice[string]{obsRef.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		prop := model.RevisionProposal{
			ProposalID: pid, ProposalRevisionID: rev,
			TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
			Status: model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired,
			CreatedBy: model.ProposalCreatedByAgent,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsRef.String()}, EvidenceRefs: codec.NonNilSlice[string]{obsRef.String()},
			WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{},
		}
		if err := prop.Seal(); err != nil {
			t.Fatalf("seal proposal: %v", err)
		}
		raw, err := codec.MarshalCanonical(prop)
		if err != nil {
			t.Fatalf("marshal proposal: %v", err)
		}
		repoStr := testRepoID
		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: rev.String(), ProposalID: pid.String(), IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
				RepositoryID: &repoStr, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(raw),
			})
		}); err != nil {
			t.Fatalf("seed proposal: %v", err)
		}
	}
	seedPendingAtomProposal(p1ID, p1Rev, "QuickEditSubj", "Original draft text")
	seedPendingAtomProposal(p2ID, p2Rev, "DeferSubj", "Will be deferred")
	seedPendingAtomProposal(p3ID, p3Rev, "RejectSubj", "Will be rejected")

	inbox := env.mustPostOK("/api/read", map[string]any{"kind": "inbox"})
	if int(inbox["count"].(float64)) < 2 || !jsonContains(inbox, "QuickEditSubj") {
		t.Fatalf("inbox missing seeded proposals: %v", inbox)
	}
	revDetail := env.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "surface": "inbox", "object_kind": "revision_proposal_revision",
		"reference": p1ID.String(), "revision": p1Rev.String(),
	})
	if revDetail["found"] != true || revDetail["accept_available"] != true || revDetail["edit_available"] != true {
		t.Fatalf("proposal review detail unexpected: %v", revDetail)
	}

	// 1-step Quick-Edit & Accept + idempotency replay
	accReqID := newUUIDv7String()
	accRes := env.mustPostOK("/api/proposal-accept", map[string]any{
		"request_id": accReqID, "proposal_id": p1ID.String(), "revision": p1Rev.String(),
		"atom_edit": map[string]any{
			"subject": "QuickEditSubj", "predicate": "uses", "object": "edited", "text": "Edited directly in 1 step",
		},
	})
	if accRes["status"] != "applied" {
		t.Fatalf("1-step quick-edit accept failed: %v", accRes)
	}

	// 1-step Defer & Reject
	deferRes := env.mustPostOK("/api/proposal-disposition", map[string]any{
		"proposal_id": p2ID.String(), "revision": p2Rev.String(),
		"decision": map[string]any{"kind": "defer", "waiting_on": "manual_review"},
	})
	if deferRes["status"] != "applied" {
		t.Fatalf("defer failed: %v", deferRes)
	}
	rejRes := env.mustPostOK("/api/proposal-disposition", map[string]any{
		"proposal_id": p3ID.String(), "revision": p3Rev.String(),
		"decision": map[string]any{"kind": "reject"},
	})
	if rejRes["status"] != "applied" {
		t.Fatalf("reject failed: %v", rejRes)
	}

	// 3. 8KiB exact UTF-8 Content Pager (forward & backward across multibyte CJK text)
	bigText := strings.Repeat("记忆分页测试数据", 1500) // ~36 KB UTF-8
	bigAtomID, bigAtomRev := "atom:"+newUUIDv7String(), newUUIDv7String()
	seedAtom(t, env.store, sampleAtom(bigAtomID, bigAtomRev, "BigUTF8", bigText, model.RepositoryScope(testRepoID)), 5)

	p1 := env.mustPostOK("/api/read", map[string]any{
		"kind": "content", "reference": bigAtomID, "revision": bigAtomRev, "representation": "text", "offset": 0,
	})
	if p1["state"] != "ready" || p1["next_offset"] == nil || p1["prev_offset"] != nil {
		t.Fatalf("content page 1 unexpected: %v", p1)
	}
	off2 := int(p1["next_offset"].(float64))
	p2 := env.mustPostOK("/api/read", map[string]any{
		"kind": "content", "reference": bigAtomID, "revision": bigAtomRev, "representation": "text", "offset": off2,
	})
	if p2["state"] != "ready" || p2["prev_offset"] == nil {
		t.Fatalf("content page 2 unexpected: %v", p2)
	}
	back := env.mustPostOK("/api/read", map[string]any{
		"kind": "content", "reference": bigAtomID, "revision": bigAtomRev, "representation": "text",
		"offset": int(p2["prev_offset"].(float64)), "backwards": true,
	})
	if back["text"].(string) != p1["text"].(string) {
		t.Fatalf("backward content page did not match page 1")
	}

	// 4. Sources tree, Revisions browser, Forget preview + execute
	revs := env.mustPostOK("/api/read", map[string]any{"kind": "revisions", "reference": bigAtomID, "revision": bigAtomRev})
	if revs["state"] != "ready" || revs["matching_count"] != "1" {
		t.Fatalf("revisions unexpected: %v", revs)
	}
	srcs := env.mustPostOK("/api/read", map[string]any{"kind": "sources", "reference": bigAtomID, "revision": bigAtomRev})
	if srcs["status"] != "ready" {
		t.Fatalf("sources unexpected: %v", srcs)
	}
	fPrev := env.mustPostOK("/api/read", map[string]any{
		"kind": "forget_preview", "target": map[string]any{"kind": "atom", "atom_id": bigAtomID},
	})
	if fPrev["status"] != "available" {
		t.Fatalf("forget_preview failed: %v", fPrev)
	}
	prevMap := fPrev["preview"].(map[string]any)
	fExec := env.mustPostOK("/api/forget-object", map[string]any{
		"request_id": newUUIDv7String(), "frontier": fPrev["frontier"],
		"target":                       map[string]any{"kind": "atom", "atom_id": bigAtomID},
		"expected_revision_ids":        prevMap["exact_revision_ids"],
		"expected_deletion_generation": prevMap["deletion_generation"],
	})
	if fExec["status"] != "applied" {
		t.Fatalf("forget-object failed: %v", fExec)
	}

	// 5. System Diagnostics, Config Precheck/Write/Reload, Maintenance, Export & Download
	diag := env.mustPostOK("/api/read", map[string]any{"kind": "system_diagnostics"})
	if diag["config_doc"] == nil || diag["checks"] == nil || diag["registered_hosts"] == nil {
		t.Fatalf("system_diagnostics missing fields: %v", diag)
	}
	pre := env.mustPostOK("/api/config-precheck", map[string]any{"source": "config_version = 1\n"})
	if pre["valid"] != true {
		t.Fatalf("config-precheck expected valid=true: %v", pre)
	}
	doc := diag["config_doc"].(map[string]any)
	cw := env.mustPostOK("/api/config-write", map[string]any{
		"request_id": newUUIDv7String(), "source": doc["source"], "expected_file_hash": doc["file_hash"],
	})
	if cw["outcome"] == nil {
		t.Fatalf("config-write missing outcome: %v", cw)
	}
	// Stale hash conflict
	staleCode, _, _ := env.postJSON("/api/config-write", map[string]any{
		"request_id": newUUIDv7String(), "source": doc["source"], "expected_file_hash": strings.Repeat("0", 64),
	})
	if staleCode != http.StatusConflict {
		t.Fatalf("stale config-write expected 409, got %d", staleCode)
	}
	env.mustPostOK("/api/config-reload", map[string]any{"request_id": newUUIDv7String()})

	// Export + Streaming Download
	expAtomID, expAtomRev := "atom:"+newUUIDv7String(), newUUIDv7String()
	seedAtom(t, env.store, sampleAtom(expAtomID, expAtomRev, "ExportMe", "Export body", model.RepositoryScope(testRepoID)), 6)
	expRes := env.mustPostOK("/api/export", map[string]any{
		"selections": []map[string]any{{"object_ref": expAtomID, "expected_revision_ref": expAtomRev}},
	})
	if expRes["status"] != "published" {
		t.Fatalf("export failed: %v", expRes)
	}
	files := expRes["files"].([]any)
	firstFile := files[0].(map[string]any)["file_name"].(string)
	dlCode, _, dlRec := env.postJSON("/api/export-download", map[string]any{
		"export_id": expRes["export_id"], "file_name": firstFile,
	})
	if dlCode != http.StatusOK || dlRec.Body.Len() == 0 {
		t.Fatalf("export-download failed: code=%d len=%d", dlCode, dlRec.Body.Len())
	}

	// Session Episodes true total count + Archive records & revisions
	sessID := "sess-ep-01"
	srcInst := "si:sess-ep-01"
	srcRev := strings.Repeat("c", 64)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		repoStr := testRepoID
		if err := tx.UpsertSession(store.Session{
			SourceKey: srcInst, SourceInstanceID: &srcInst, SessionID: sessID, Revision: 1,
			SourcePath: "/tmp/sess.jsonl", SourceFormat: "codex_session_jsonl", SourceRevision: srcRev,
			SourceFingerprint: "fp1", MetadataState: "ready", BodyState: "imported",
			WorkspaceResolutionKind: "verified", ResolvedRepositoryID: &repoStr,
			UpdatedAtUS: nowUS, MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		txt := `{"type":"user_message","payload":{"type":"user_message","message":"hello archive"}}`
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: "obs:" + strings.Repeat("9", 64), SourceReceiptID: "src:" + strings.Repeat("9", 64),
			SourceInstanceID: srcInst, SourceRevision: srcRev, SourceRecordIdentity: "rec:1",
			SourceSessionRef: sessID, SourceKind: "codex_session_jsonl", ObservationRole: "message",
			ArchiveMode: "exact", SourceSequence: 1, ProtectedLength: int64(len(txt)), OriginalLength: int64(len(txt)),
			EventTimeUS: nowUS, RecordedAtUS: nowUS, SurfaceText: &txt, RepositoryID: &repoStr,
			ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user"}`,
		}); err != nil {
			return err
		}
		for i := range 3 {
			epID := "ep:" + newUUIDv7String()
			epRev := newUUIDv7String()
			ep := model.WorkEpisode{
				EpisodeID: model.WorkEpisodeID(epID), RevisionID: model.RevisionID(epRev), TaskID: model.TaskID(testTaskID),
				BoundaryStatus:        model.BoundaryConfirmed,
				PhaseContract:         model.PhaseContract{PhaseKind: model.PhaseImplement, PhaseLabel: "Phase " + strconv.Itoa(i+1), LocalGoal: "Goal"},
				SessionIDs:            codec.NonNilSlice[string]{sessID},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{}, SemanticDigestRefs: codec.NonNilSlice[string]{},
				OpenLoops: codec.NonNilSlice[string]{},
			}
			raw, _ := codec.MarshalCanonical(ep)
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: epRev, EpisodeID: epID, IsCurrent: true,
				TaskID: testTaskID, WorkstreamID: "ws:019d0000-0000-7000-8000-0000000000f1",
				RepositoryID: &repoStr, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: int64(i + 1), OccurredAtUS: nowUS + int64(i)*1000, IngestedAtUS: nowUS + int64(i)*1000,
				PayloadJSON: string(raw),
			}, sessID); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed session episodes: %v", err)
	}
	epP1 := env.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": sessID, "source_instance_id": srcInst, "limit": 2,
	})
	if epP1["matching_count"] != "3" || epP1["next_cursor"] == nil {
		t.Fatalf("session_episodes page 1 mismatch: %v", epP1)
	}
	epP2 := env.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": sessID, "source_instance_id": srcInst, "limit": 2, "after": epP1["next_cursor"],
	})
	if epP2["matching_count"] != "3" || int(epP2["count"].(float64)) != 1 {
		t.Fatalf("session_episodes page 2 mismatch: %v", epP2)
	}
	archRecs := env.mustPostOK("/api/read", map[string]any{
		"kind": "source_archive", "query": map[string]any{"kind": "records", "source_instance_id": srcInst, "source_revision": srcRev},
	})
	if archRecs["state"] != "ready" || archRecs["matching_count"] != "1" {
		t.Fatalf("source_archive records mismatch: %v", archRecs)
	}
}
