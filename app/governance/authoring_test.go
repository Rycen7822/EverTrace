package governance

import (
	"context"
	"strings"
	"testing"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/store"
)

func TestReadCreationScope(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	for name, sc := range map[string]model.Scope{"repo": env.repoScope(), "worktree": env.wtScope(), "task": env.taskScope()} {
		if chk, err := env.svc.ReadCreationScope(ctx, sc); err != nil || !chk.Available {
			t.Fatalf("scope %s should be available: chk=%+v err=%v", name, chk, err)
		}
	}

	termTaskID := model.NewTaskID()
	env.seedTask(termTaskID, "completed", "Done task", `{}`)
	repos := env.seedBlockedRepos("creation", 50, false)

	for name, sc := range map[string]model.Scope{
		"global":         model.GlobalScope(),
		"completed_task": model.TaskScope(termTaskID),
		"disabled_repo":  model.RepositoryScope(repos.disabled),
	} {
		if chk, err := env.svc.ReadCreationScope(ctx, sc); err != nil || chk.Available {
			t.Fatalf("scope %s must not be authorable: chk=%+v err=%v", name, chk, err)
		}
	}
}

func TestDirectCreateAtomAndProcedureSeedAuthoring(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	req := CreateAtomReq{
		RequestID: model.NewRequestID(),
		Scope:     env.repoScope(),
		Kind:      HumanCreateConstraint,
		Content: model.WebAtomEdit{
			Text: "Never merge with squash unless explicitly requested.", Subject: "git", Predicate: "forbids",
		},
	}
	res, err := env.svc.CreateAtom(ctx, req)
	if err != nil || res.Status != ReviewStatusApplied || res.AuditEventRef == "" {
		t.Fatalf("CreateAtom failed: res=%+v err=%v", res, err)
	}
	if n := env.queryInt64(`SELECT COUNT(*) FROM proposals`); n != 0 {
		t.Fatalf("direct CreateAtom must NOT create self-proposals, got %d", n)
	}
	revID, err := model.ParseRevisionID(res.CurrentRevisionRef)
	if err != nil {
		t.Fatalf("expected atom RevisionID: %v", err)
	}
	atom := env.readAtomByRev(revID)
	if atom.Authority != model.AuthorityUserExplicit || atom.LifecycleStatus != model.AtomLifecycleActive || atom.Kind != model.AtomKindConstraint {
		t.Fatalf("unexpected direct authored atom: %+v", atom)
	}

	if replay, err := env.svc.CreateAtom(ctx, req); err != nil || replay.Status != ReviewStatusNoDelta ||
		replay.CurrentRevisionRef != res.CurrentRevisionRef || replay.AuditEventRef != res.AuditEventRef {
		t.Fatalf("expected idempotent NoDelta replay, got %+v err=%v", replay, err)
	}

	claimRes, err := env.svc.CreateAtom(ctx, CreateAtomReq{
		RequestID: model.NewRequestID(), Scope: env.wtScope(), Kind: HumanCreateClaim,
		Content: model.WebAtomEdit{Text: "Integration tests require CGO_ENABLED=1 for -race.", Subject: "tests", Predicate: "notes"},
	})
	if err != nil || claimRes.Status != ReviewStatusApplied {
		t.Fatalf("claim authoring failed: %+v err=%v", claimRes, err)
	}

	seedReq := CreateProcedureSeedReq{
		RequestID: model.NewRequestID(), RepositoryID: env.repoID, Kind: model.ProcedureKindWorkflow,
		Title: "Release verification runbook", Description: "Verify go vet and race tests before tagging.",
		Stage: "verify", Goals: []string{"Release verification"}, Stages: []string{"Run go vet", "Run go test -race"},
	}
	seedRes, err := env.svc.CreateProcedureSeed(ctx, seedReq)
	if err != nil || seedRes.Status != ReviewStatusApplied {
		t.Fatalf("CreateProcedureSeed failed: %+v err=%v", seedRes, err)
	}
	if n := env.queryInt64(`SELECT COUNT(*) FROM proposals`); n != 0 {
		t.Fatalf("direct CreateProcedureSeed must NOT create self-proposals, got %d", n)
	}
	if replay, err := env.svc.CreateProcedureSeed(ctx, seedReq); err != nil || replay.Status != ReviewStatusNoDelta ||
		replay.CurrentRevisionRef != seedRes.CurrentRevisionRef {
		t.Fatalf("CreateProcedureSeed replay failed: %+v err=%v", replay, err)
	}
}

func TestCorrectAtomAuthoringAndVitality(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	obs := revTestObs(0x41)
	atom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses WAL mode.", obs))

	corrReq := CorrectAtomReq{
		RequestID: model.NewRequestID(), AtomID: atom.AtomID, BaseRevisionID: atom.RevisionID,
		Content: model.WebAtomEdit{Text: "Uses SQLite WAL mode with busy_timeout=5000.", Subject: "db", Predicate: "uses"},
	}
	var syncedVitalities []store.MemoryVitality
	env.svc.SetVitalitySyncHook(func(v store.MemoryVitality) {
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			persisted, err := rx.GetMemoryVitality(v.ObjectKind, v.ObjectID)
			if err != nil {
				return err
			}
			if persisted.StrongUseCount != v.StrongUseCount {
				t.Errorf("hook saw uncommitted vitality: hook=%+v db=%+v", v, persisted)
			}
			return nil
		}); err != nil {
			t.Errorf("post-commit ReadTx inside VitalitySyncHook failed: %v", err)
		}
		syncedVitalities = append(syncedVitalities, v)
	})

	res, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", res, err)
	}
	curAtom := env.readAtom(atom.AtomID)
	if curAtom.RevisionID.String() != res.CurrentRevisionRef || curAtom.ParentRevisionID == nil || *curAtom.ParentRevisionID != atom.RevisionID {
		t.Fatalf("expected direct successor atom revision, got %+v", curAtom)
	}
	if len(syncedVitalities) != 1 || syncedVitalities[0].ObjectKind != "atom" ||
		syncedVitalities[0].ObjectID != atom.AtomID.String() || syncedVitalities[0].StrongUseCount != 1 {
		t.Fatalf("expected 1 post-commit vitality sync callback, got %+v", syncedVitalities)
	}
	q := `SELECT strong_use_count FROM atoms WHERE atom_id = ? AND is_current = 1 AND vitality_updated_at_us > 0`
	if strongUses := env.queryInt64(q, atom.AtomID.String()); strongUses < 1 {
		t.Fatalf("expected strong_use_count >= 1, got %d", strongUses)
	}

	if replay, err := env.svc.CorrectAtom(ctx, corrReq); err != nil ||
		replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != res.CurrentRevisionRef {
		t.Fatalf("expected CorrectAtom replay NoDelta, got %+v err=%v", replay, err)
	}
	if len(syncedVitalities) != 1 {
		t.Fatalf("expected VitalitySyncHook NOT called on replay, got %d", len(syncedVitalities))
	}

	globalDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "global_rule", "requires", "Global rule.", obs)
	globalDraft.SupportsRevisionRefs = []model.RevisionID{curAtom.RevisionID}
	globalAtom, _ := env.submitAndAcceptAtom(globalDraft)

	if badGlobal, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
		RequestID: model.NewRequestID(), AtomID: globalAtom.AtomID, BaseRevisionID: globalAtom.RevisionID,
		Content: model.WebAtomEdit{Text: "Edited global.", Subject: "global_rule", Predicate: "requires"},
	}); err != nil || badGlobal.Status != ReviewStatusConflict || badGlobal.Reason != "atom_not_correctable" {
		t.Fatalf("expected atom_not_correctable for Global atom, got %+v err=%v", badGlobal, err)
	}
	if len(syncedVitalities) != 1 {
		t.Fatalf("expected VitalitySyncHook NOT called on rejected CorrectAtom, got %d", len(syncedVitalities))
	}
}

func TestAuthoringSecretRedaction(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	canaries := []string{
		"S04_AUTH_CREATE_TEXT_11111111", "MIIEvQIBADANBgkqhkiG9w0S04AUTHPEM",
		"S04_AUTH_CREATE_SUBJ_22222222", "S04_AUTH_CREATE_PRED_33333333", "S04_AUTH_CREATE_OBJ_44444444",
		"S04_AUTH_CORR_TEXT_55555555", "S04_AUTH_CORR_SUBJ_66666666", "S04_AUTH_CORR_PRED_77777777", "S04_AUTH_CORR_OBJ_88888888",
		"S04_AUTH_PROC_TITLE_99999999", "S04_AUTH_PROC_DESC_12121212", "S04_AUTH_PROC_STAGE_34343434",
		"S04_AUTH_PROC_GOAL_56565656", "S04_AUTH_PROC_EXCL_78787878", "S04_AUTH_PROC_STEP_90909090",
	}

	pemText := "-----BEGIN PRIVATE KEY-----\n" + canaries[1] + "\n-----END PRIVATE KEY-----"
	createObj := `password="` + canaries[4] + `"`
	createReq := CreateAtomReq{
		RequestID: model.NewRequestID(), Scope: env.repoScope(), Kind: HumanCreateConstraint,
		Content: model.WebAtomEdit{
			Text:    `Never hardcode api_key = "` + canaries[0] + `" or ` + pemText,
			Subject: "Authorization: Bearer " + canaries[2], Predicate: "token=" + canaries[3], Object: &createObj,
		},
	}
	if res, err := env.svc.CreateAtom(ctx, createReq); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CreateAtom failed: %+v err=%v", res, err)
	}

	obs := revTestObs(0xd2)
	baseAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "auth", "records", "Original clean atom.", obs))
	corrObj := "secret_key=" + canaries[8]
	if res, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
		RequestID: model.NewRequestID(), AtomID: baseAtom.AtomID, BaseRevisionID: baseAtom.RevisionID,
		Content: model.WebAtomEdit{
			Text: `Corrected api_key = "` + canaries[5] + `"`, Subject: "Authorization: Bearer " + canaries[6],
			Predicate: "credential=" + canaries[7], Object: &corrObj,
		},
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", res, err)
	}

	if res, err := env.svc.CreateProcedureSeed(ctx, CreateProcedureSeedReq{
		RequestID: model.NewRequestID(), RepositoryID: env.repoID, Kind: model.ProcedureKindWorkflow,
		Title: `Deploy api_key = "` + canaries[9] + `"`, Description: "Use Authorization: Bearer " + canaries[10],
		Stage: "verify token=" + canaries[11], Goals: []string{"goal password=" + canaries[12]},
		Excludes: []string{"exclude secret_key=" + canaries[13]}, Stages: []string{"step credential=" + canaries[14]},
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CreateProcedureSeed failed: %+v err=%v", res, err)
	}

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ev, err := rx.GetGovernanceAuditByRequestID(createReq.RequestID.String())
		if err != nil {
			return err
		}
		if !strings.Contains(ev.PayloadJSON, security.RedactionToken) {
			t.Fatalf("expected [REDACTED] in create_atom audit payload: %s", ev.PayloadJSON)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertNoSecretLeaksInStore(t, ctx, env.store, canaries)
}

func TestAuthoringIdempotencyStrictPayloadComparison(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	objA, objB := "obj-a", "obj-b"

	assertConflict := func(label string, res *ReviewActionResult, err error) {
		t.Helper()
		if err != nil || res == nil || res.Status != ReviewStatusConflict || res.Reason != "idempotency_conflict" {
			t.Fatalf("%s: expected idempotency_conflict, got res=%+v err=%v", label, res, err)
		}
	}

	createReq := CreateAtomReq{
		RequestID: model.NewRequestID(), Scope: env.repoScope(), Kind: HumanCreateConstraint,
		Content: model.WebAtomEdit{Text: "Canonical constraint text.", Subject: "subj-x", Predicate: "requires", Object: &objA},
	}
	if res, err := env.svc.CreateAtom(ctx, createReq); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CreateAtom failed: res=%+v err=%v", res, err)
	}
	for name, mut := range map[string]func(*CreateAtomReq){
		"Subject":   func(r *CreateAtomReq) { r.Content.Subject = "different-subj" },
		"Predicate": func(r *CreateAtomReq) { r.Content.Predicate = "forbids" },
		"ObjectVal": func(r *CreateAtomReq) { r.Content.Object = &objB },
		"ObjectNil": func(r *CreateAtomReq) { r.Content.Object = nil },
	} {
		bad := createReq
		mut(&bad)
		r, err := env.svc.CreateAtom(ctx, bad)
		assertConflict("CreateAtom."+name, r, err)
	}

	baseAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses WAL.", revTestObs(0xf9)))
	corrReq := CorrectAtomReq{
		RequestID: model.NewRequestID(), AtomID: baseAtom.AtomID, BaseRevisionID: baseAtom.RevisionID,
		Content: model.WebAtomEdit{Text: "Uses SQLite WAL mode.", Subject: "db-orig", Predicate: "uses", Object: &objA},
	}
	if res, err := env.svc.CorrectAtom(ctx, corrReq); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", res, err)
	}
	for name, mut := range map[string]func(*CorrectAtomReq){
		"Subject":   func(r *CorrectAtomReq) { r.Content.Subject = "db-different" },
		"Predicate": func(r *CorrectAtomReq) { r.Content.Predicate = "requires" },
		"ObjectVal": func(r *CorrectAtomReq) { r.Content.Object = &objB },
		"ObjectNil": func(r *CorrectAtomReq) { r.Content.Object = nil },
	} {
		bad := corrReq
		mut(&bad)
		r, err := env.svc.CorrectAtom(ctx, bad)
		assertConflict("CorrectAtom."+name, r, err)
	}

	seedReq := CreateProcedureSeedReq{
		RequestID: model.NewRequestID(), RepositoryID: env.repoID, Kind: model.ProcedureKindWorkflow,
		Title: "Release runbook", Description: "Original description", Stage: "verify",
		Goals: []string{"Ship clean release"}, Excludes: []string{"Dirty tree"}, Stages: []string{"Run vet", "Run race tests"},
	}
	if res, err := env.svc.CreateProcedureSeed(ctx, seedReq); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CreateProcedureSeed failed: %+v err=%v", res, err)
	}
	for name, mut := range map[string]func(*CreateProcedureSeedReq){
		"Description": func(r *CreateProcedureSeedReq) { r.Description = "Mutated" },
		"Stage":       func(r *CreateProcedureSeedReq) { r.Stage = "implement" },
		"Goals":       func(r *CreateProcedureSeedReq) { r.Goals = []string{"Different"} },
		"Excludes":    func(r *CreateProcedureSeedReq) { r.Excludes = []string{"Different"} },
		"Stages":      func(r *CreateProcedureSeedReq) { r.Stages = []string{"Skip"} },
	} {
		bad := seedReq
		mut(&bad)
		r, err := env.svc.CreateProcedureSeed(ctx, bad)
		assertConflict("CreateProcedureSeed."+name, r, err)
	}
}
