//go:build linux

package memory_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/dream"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

type dreamStubClient struct {
	mu       sync.Mutex
	onActive func(context.Context, llm.DeepDreamActiveInput, llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error)
}

var _ llm.SemanticClient = (*dreamStubClient)(nil)

func (c *dreamStubClient) CleanupDeepDream(
	context.Context, llm.DeepDreamCleanupInput, llm.AdmissionFunc,
) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
	return llm.DeepDreamCleanupOutput{}, llm.Usage{InputTokens: 120, OutputTokens: 40, Calls: 1, WallTimeUS: 5_000}, nil
}

func (c *dreamStubClient) InspectDeepDreamActive(
	ctx context.Context, in llm.DeepDreamActiveInput, admit llm.AdmissionFunc,
) (llm.DeepDreamActiveOutput, llm.Usage, error) {
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.DeepDreamActiveOutput{}, llm.Usage{}, err
		}
	}
	c.mu.Lock()
	fn := c.onActive
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, in, admit)
	}
	return llm.DeepDreamActiveOutput{}, llm.Usage{InputTokens: 150, OutputTokens: 50, Calls: 1, WallTimeUS: 6_000}, nil
}

func (c *dreamStubClient) DetectSessionBoundaries(
	context.Context, llm.BoundaryInput, uint64, llm.AdmissionFunc,
) (llm.BoundaryDecision, llm.Usage, error) {
	panic("unexpected DetectSessionBoundaries")
}
func (c *dreamStubClient) CompressToolChunk(
	context.Context, []llm.ToolPreCompressItem, llm.AdmissionFunc,
) ([]llm.CompressedToolItem, llm.Usage, error) {
	panic("unexpected CompressToolChunk")
}
func (c *dreamStubClient) DeriveEpisodeSummary(
	context.Context, llm.EpisodeTrajectoryInput, llm.AdmissionFunc,
) (llm.EpisodeSummary, llm.Usage, error) {
	panic("unexpected DeriveEpisodeSummary")
}
func (c *dreamStubClient) ReconcileAssets(
	context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc,
) (llm.AssetReconcileOutput, llm.Usage, error) {
	panic("unexpected ReconcileAssets")
}
func (c *dreamStubClient) DistillProcedures(
	context.Context, llm.ProcedureDistillInput, uint64, llm.AdmissionFunc,
) (llm.ProcedureDistillOutput, llm.Usage, error) {
	panic("unexpected DistillProcedures")
}
func (c *dreamStubClient) EvaluateDeepSearch(
	context.Context, llm.DeepSearchRewriteInput, uint64, llm.AdmissionFunc,
) (llm.DeepSearchRewriteDecision, llm.Usage, error) {
	panic("unexpected EvaluateDeepSearch")
}
func (c *dreamStubClient) CooldownRemaining(string) time.Duration { return 0 }
func (c *dreamStubClient) ResetCircuitForReload(...string)        {}
func (c *dreamStubClient) SetMaxConcurrency(uint8)                {}

func seedActiveProcedure(t *testing.T, st *store.Store, draft model.ProcedureDraft, createdAtUS int64) model.ProcedureRevision {
	t.Helper()
	rev := model.ProcedureRevision{
		ProcedureID: model.NewProcedureID(), RevisionID: model.NewRevisionID(),
		RevisionGeneration: 1, Draft: draft, CreatedAtUS: createdAtUS,
	}
	raw, _ := json.Marshal(rev)
	var repoPtr *string
	if draft.Scope.RepositoryID != "" {
		s := draft.Scope.RepositoryID.String()
		repoPtr = &s
	}
	from := model.ProcedureActiveProbationary
	ev := model.ProcedureStateEvent{
		StateEventID: model.NewRevisionID(), ProcedureRevisionID: rev.RevisionID,
		FromState: &from, ToState: model.ProcedureActiveStable, Reason: model.ProcReasonManual,
		EvidenceRefs: codec.NonNilSlice[string]{"obs:seed"}, CreatedAtUS: createdAtUS,
	}
	evJSON, _ := json.Marshal(ev)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: rev.RevisionID.String(), ProcedureID: rev.ProcedureID.String(), IsCurrent: true,
			ScopeKind: string(draft.Scope.Kind), RepositoryID: repoPtr,
			PublicationState: string(model.ProcedureActiveStable), Title: draft.Title, Summary: draft.Summary,
			CreatedAtUS: createdAtUS, OccurredAtUS: createdAtUS, IngestedAtUS: createdAtUS, PayloadJSON: string(raw),
		}); err != nil {
			return err
		}
		return tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
			StateEventID: ev.StateEventID.String(), ProcedureRevisionID: rev.RevisionID.String(),
			FromState: memtest.StrPtr(string(from)), ToState: string(model.ProcedureActiveStable),
			Reason: string(model.ProcReasonManual), IsCurrent: true,
			CreatedAtUS: createdAtUS, PayloadJSON: string(evJSON),
		})
	}); err != nil {
		t.Fatalf("seedActiveProcedure: %v", err)
	}
	return rev
}

func seedDreamDigest(t *testing.T, st *store.Store, repoID model.RepositoryID, insight string, obsRef string, nowUS int64) model.SemanticDigest {
	t.Helper()
	digID, epID, epRev := model.NewSemanticDigestID(), model.NewWorkEpisodeID(), model.NewRevisionID()
	taskID, wsID := model.NewTaskID(), model.NewWorkstreamID()
	dig := model.SemanticDigest{
		SemanticDigestID: digID, EpisodeID: &epID, EpisodeRevisionID: &epRev,
		TaskID: &taskID, RepositoryID: &repoID, SchemaVersion: model.SingleHopSchemaVersion,
		Status: model.DigestStatusLLMEnriched, Trigger: model.DigestTriggerEpisodeFinal,
		FromWatermark: 0, ToWatermark: 10,
		SelectedDirectRefs: codec.NonNilSlice[string]{obsRef}, CreatedAtUS: nowUS,
		Application: model.SemanticDigestApplication{
			KeyInsight: memtest.StrPtr(insight), Approach: memtest.StrPtr("confirmed runbook"),
			HasExploration: memtest.BoolPtr(true), Candidates: codec.NonNilSlice[model.SemanticCandidate]{},
		},
	}
	ep := model.WorkEpisode{
		EpisodeID: epID, RevisionID: epRev, RevisionGeneration: 1,
		TaskID: taskID, WorkstreamID: wsID, RepositoryInstanceID: &repoID,
		PhaseContract: model.PhaseContract{
			LocalGoal: "runbook", PhaseKind: model.PhaseImplement, PhaseLabel: "impl",
			PrimaryTargets: codec.NonNilSlice[string]{}, EntryConditions: codec.NonNilSlice[string]{},
			AcceptanceBoundary: "done", ExpectedStateTransition: "done",
		},
		LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
		SourceWatermark: 10, SemanticWatermark: 10, ConfirmationWatermark: 10,
		SessionIDs: codec.NonNilSlice[string]{"s-m-3"}, SemanticDigestRefs: codec.NonNilSlice[string]{digID.String()},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsRef)},
	}
	dRaw, _ := codec.MarshalCanonical(dig)
	eRaw, _ := codec.MarshalCanonical(ep)
	rStr, epStr := repoID.String(), epID.String()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev.String(), EpisodeID: epStr, IsCurrent: true,
			TaskID: taskID.String(), WorkstreamID: wsID.String(), RepositoryID: &rStr,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed", SourceWatermark: 10, SemanticWatermark: 10,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(eRaw),
		}, "s-m-3"); err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digID.String(), EpisodeID: &epStr, Status: string(dig.Status),
			TriggerKind: string(dig.Trigger), FromWatermark: 0, ToWatermark: 10, RepositoryID: &rStr,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(dRaw),
		})
	}); err != nil {
		t.Fatalf("seedDreamDigest: %v", err)
	}
	return dig
}

func makeManualDreamJob(t *testing.T, st *store.Store, repoID model.RepositoryID, cfgHash [32]byte, nowUS int64) store.Job {
	t.Helper()
	jobID := model.NewJobID()
	leaseUntil := nowUS + int64(5*time.Minute/time.Microsecond)
	job := store.Job{
		JobID: jobID.String(), Kind: dream.Kind, TargetRevision: repoID.String(),
		IdempotencyKey: fmt.Sprintf("%s%s:%s", dream.ManualKeyPrefix, repoID.String(), jobID.String()),
		Priority:       dream.ManualPriority, AlgorithmRevision: dream.Kind, ConfigHash: cfgHash,
		State: "leased", Attempt: 1, LeaseUntilUS: &leaseUntil, OccurredAtUS: nowUS,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("UpsertJob: %v", err)
	}
	return job
}

func TestAutoDreamStage2ProcedureMergeAndGovernanceAcceptCascade(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	clk := testkit.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	st := memtest.OpenStore(t, env.DataDir, store.WithClock(clk.Now))
	quota, err := llm.NewQuotaLedger(env.DataDir, llm.WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("llm.NewQuotaLedger: %v", err)
	}

	ctx := context.Background()
	repoID := model.NewRepositoryID()
	memtest.SeedRepository(t, st, repoID, "/workspace/dream-merge", 101, clk.NowUS())
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: repoID}

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model-v1"
	cfg.Llm.DailyCallBudget = 20
	cfg.Dreaming.DeepEnabled = true
	cfg.Dreaming.DeepMaxClustersPerRun = 8
	cfg.Dreaming.DeepMinDelta = 1
	var cfgHash [32]byte
	cfgHash[0], cfgHash[31] = 0x55, 0xAA

	client := &dreamStubClient{}
	svc := dream.NewService(st, client, dream.Options{Clock: clk, Quota: quota})
	t0 := clk.NowUS() - int64(2*time.Hour/time.Microsecond)

	var obs1, obs2, obs3 model.SourceObservationID
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		obs1 = memtest.InsertCodexSourceRec(t, tx, "s-m-1", "si:m1", "r1", 1, t0, &repoID, nil,
			"Run migrate_v2.sh --dry-run --timeout=300", nil, "")
		obs2 = memtest.InsertCodexSourceRec(t, tx, "s-m-2", "si:m2", "r1", 2, t0+1000, &repoID, nil,
			"Verify schema via sqlite3_check.sh --strict after migrate_v2.sh", nil, "")
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	procA := seedActiveProcedure(t, st, memtest.MakeProcedureDraft(
		repoScope, "Database Migration Dry Run",
		"Runs migrate_v2.sh dry run with --timeout=300 before rollout",
		[]string{"database migration dry run"},
		[]string{"run migrate_v2.sh --dry-run --timeout=300", "inspect generated SQL plan"},
		[]string{"exit code 0"}, []string{obs1.String()},
	), t0+200)
	procB := seedActiveProcedure(t, st, memtest.MakeProcedureDraft(
		repoScope, "Database Migration Schema Verify",
		"Runs sqlite3_check.sh verification after migrate_v2.sh rollout",
		[]string{"database migration schema verify"},
		[]string{"run sqlite3_check.sh --strict", "check migration checksums"},
		[]string{"schema_version verified"}, []string{obs2.String()},
	), t0+300)

	client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action: llm.DreamActiveMerge, TargetID: procA.ProcedureID.String(),
				MergeTargetIDs: []string{procB.ProcedureID.String()},
				RefinedProcedure: &llm.ProviderProcedureContent{
					Title: "Database Migration", Summary: "Run migration and check database.",
					ProcedureKind: model.ProcedureKindWorkflow,
					When: model.ProcedureWhen{
						Goals: []string{"database migration"}, Targets: []string{"repo"},
						Signals: []string{"migration"}, Stage: "implement", Requires: []string{}, Excludes: []string{},
					},
					ApplicabilityExpr: model.ConstraintExists(model.FieldPhaseKind),
					AvoidExpr:         model.ConstraintExists(model.FieldPhase),
					CompletionExpr:    model.ConstraintExists(model.FieldVerifierState),
					Actions:           model.ProcedureActions{Stages: []string{"run migration"}, Branches: []model.ProcedureBranch{}, Avoid: []string{}},
					Done:              model.ProcedureDone{Success: []string{"done"}, Abort: []string{"abort"}, Verify: []string{"verify"}},
					Pitfalls:          []string{},
				},
			}},
		}, llm.Usage{InputTokens: 200, OutputTokens: 70, Calls: 1}, nil
	}

	out1, err := svc.Execute(ctx, makeManualDreamJob(t, st, repoID, cfgHash, clk.NowUS()), cfg)
	if err != nil {
		t.Fatalf("Execute lossy merge: %v", err)
	}
	var negCount int64
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		negCount = memtest.CountSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM deep_dream_negative_pairs`)
		return nil
	})
	if out1.Applied != 0 || negCount != 0 {
		t.Fatalf("lossy merge must apply 0 and write 0 negative pairs: applied=%d neg=%d", out1.Applied, negCount)
	}

	clk.Advance(time.Minute)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		obs3 = memtest.InsertCodexSourceRec(t, tx, "s-m-3", "si:m3", "r1", 3, clk.NowUS()-1000, &repoID, nil,
			"Confirmed combined migrate_v2.sh and sqlite3_check.sh workflow", nil, "")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d3 := seedDreamDigest(t, st, repoID, "Database migration migrate_v2.sh and sqlite3_check.sh", obs3.String(), clk.NowUS()-500)

	client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action: llm.DreamActiveMerge, TargetID: procA.ProcedureID.String(),
				MergeTargetIDs:    []string{procB.ProcedureID.String()},
				SupportingDigests: []string{d3.SemanticDigestID.String()},
				RefinedProcedure: &llm.ProviderProcedureContent{
					Title:         "Database Migration Dry Run and Schema Verify",
					Summary:       "Runs migrate_v2.sh --dry-run --timeout=300 and verifies with sqlite3_check.sh --strict",
					ProcedureKind: model.ProcedureKindWorkflow,
					When: model.ProcedureWhen{
						Goals:   []string{"database migration dry run", "database migration schema verify"},
						Targets: []string{"repo"}, Signals: []string{"database migration"}, Stage: "implement",
						Requires: []string{}, Excludes: []string{},
					},
					ApplicabilityExpr: model.ConstraintExists(model.FieldPhaseKind),
					AvoidExpr:         model.ConstraintExists(model.FieldPhase),
					CompletionExpr:    model.ConstraintExists(model.FieldVerifierState),
					Actions: model.ProcedureActions{
						Stages: []string{
							"run migrate_v2.sh --dry-run --timeout=300",
							"inspect generated SQL plan",
							"run sqlite3_check.sh --strict",
							"check migration checksums",
						},
						Branches: []model.ProcedureBranch{}, Avoid: []string{},
					},
					Done: model.ProcedureDone{
						Success: []string{"completed cleanly"}, Abort: []string{"abort on error"},
						Verify: []string{"exit code 0", "schema_version verified"},
					},
					Pitfalls: []string{},
				},
			}},
		}, llm.Usage{InputTokens: 220, OutputTokens: 90, Calls: 1}, nil
	}

	out2, err := svc.Execute(ctx, makeManualDreamJob(t, st, repoID, cfgHash, clk.NowUS()), cfg)
	if err != nil || out2.Applied != 1 {
		t.Fatalf("Execute faithful merge: applied=%d err=%v", out2.Applied, err)
	}

	var mergeProp model.RevisionProposal
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(
			`SELECT payload_json FROM proposals WHERE is_current = 1 AND target_kind = 'procedure' AND operation = 'merge'`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if !stmt.Step() {
			return errors.New("merge proposal not found")
		}
		return json.Unmarshal([]byte(stmt.ColumnText(0)), &mergeProp)
	}); err != nil {
		t.Fatalf("find merge proposal: %v", err)
	}

	revSvc := governance.NewReviewService(st, governance.WithReviewClock(clk.Now))
	compDraft := memtest.MakeProcedureDraft(
		repoScope, "Competing Edit On Absorbed ProcB", "Competing update targeting procB.",
		[]string{"verify schema"}, []string{"run sqlite3_check.sh --verbose"},
		[]string{"ok"}, []string{obs2.String()},
	)
	tidB := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: procB.ProcedureID}
	baseB := procB.RevisionID
	compSub, err := revSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
		TargetKind: model.ProposalTargetProcedure, TargetID: &tidB, BaseRevisionID: &baseB,
		Operation: model.ProposalOpReplace,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpReplace, Draft: &compDraft},
		},
		EvidenceRefs: []string{obs2.String()}, SourceCohortRefs: []string{obs2.String()},
		Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(competing): %v", err)
	}

	view, err := revSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID: mergeProp.ProposalID, ExpectedRevisionID: mergeProp.ProposalRevisionID,
	})
	if err != nil {
		t.Fatalf("ReadProposalReview: %v", err)
	}
	accRes, err := revSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID: model.NewRequestID(), ReviewedFrontier: view.Frontier,
		ProposalID: mergeProp.ProposalID, ExpectedRevisionID: mergeProp.ProposalRevisionID,
		ExpectedDigest: view.ConfirmationDigest,
	})
	if err != nil || accRes.Status != governance.ReviewStatusApplied {
		t.Fatalf("AcceptProposal(merge): res=%+v err=%v", accRes, err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, pair := range []struct {
			name string
			rev  model.RevisionID
		}{{"procA", procA.RevisionID}, {"procB", procB.RevisionID}} {
			if cnt := memtest.CountSQLRows(t, rx.Conn(),
				`SELECT COUNT(*) FROM procedures WHERE revision_id = ? AND publication_state = 'superseded'`,
				pair.rev.String()); cnt != 1 {
				t.Fatalf("%s must be superseded after merge accept", pair.name)
			}
		}
		if cnt := memtest.CountSQLRows(t, rx.Conn(),
			`SELECT COUNT(*) FROM proposals WHERE proposal_id = ? AND is_current = 1 AND status = 'superseded'`,
			compSub.Proposal.ProposalID.String()); cnt != 1 {
			t.Fatalf("competing open proposal on absorbed procB must be atomically superseded")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
