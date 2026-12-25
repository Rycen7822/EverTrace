package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/pipeline/segment"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
)

func seedRichSynthesisEpisode(
	t *testing.T,
	st *store.Store,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	tag string,
	nowUS int64,
) model.WorkEpisode {
	t.Helper()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	revID := model.NewRevisionID()
	repoStr := repoID.String()
	wtStr := wtID.String()
	taskStr := taskID.String()

	o1 := newTestObsID(tag + "-u1")
	o2 := newTestObsID(tag + "-t1")
	o3 := newTestObsID(tag + "-t2")

	insertRec := func(
		tx *store.Tx,
		obsID model.SourceObservationID,
		seq int64,
		role model.ObservationRole,
		surfText, rawReceipt string,
		atUS int64,
	) error {
		stCopy := surfText
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obsID.String()))).String(),
			SourceInstanceID:     "src-" + tag,
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "rec:" + obsID.String(),
			SourceSessionRef:     "sess-" + tag,
			SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
			ObservationRole:      string(role),
			ArchiveMode:          "exact",
			SourceSequence:       seq,
			EventTimeUS:          atUS,
			RecordedAtUS:         atUS,
			RepositoryID:         &repoStr,
			WorktreeID:           &wtStr,
			TaskID:               &taskStr,
			SurfaceText:          &stCopy,
			ReceiptJSON:          rawReceipt,
			ObservationJSON:      `{}`,
		})
	}

	delta := model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 10}
	ep := model.WorkEpisode{
		EpisodeID:             epID,
		RevisionID:            revID,
		TaskID:                taskID,
		WorkstreamID:          wsID,
		RepositoryInstanceID:  &repoID,
		WorktreeInstanceID:    &wtID,
		RevisionGeneration:    1,
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       10,
		ConfirmationWatermark: 10,
		SemanticWatermark:     0,
		PendingSemanticDelta:  &delta,
		PendingDeltaStats:     model.PendingDeltaStats{HighValueSignalCount: 2},
		PhaseContract: model.PhaseContract{
			LocalGoal:               "Verify LLM pool cancel and timeout lease handling",
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              "llm-pool-cancel-timeout",
			PrimaryTargets:          codec.NonNilSlice[string]{"internal/scheduler/llm_pool.go"},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "No stale_generation kill on cancel; no stuck leases on timeout",
			ExpectedStateTransition: "Verified",
		},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{o1, o2, o3},
		OpenLoops:             codec.NonNilSlice[string]{},
		CompletedOutcomeRefs:  codec.NonNilSlice[string]{},
		SelectedOutcomeRefs:   codec.NonNilSlice[string]{},
		FailureRefs:           codec.NonNilSlice[string]{},
		VerificationRefs:      codec.NonNilSlice[string]{},
		SemanticDigestRefs:    codec.NonNilSlice[string]{},
	}

	rawEp, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatalf("marshal episode: %v", err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		userMsg := `{"type":"event_msg","payload":{"type":"user_message",` +
			`"message":"Investigate and fix mid-HTTP cancellation and timeout lease handling in the scheduler LLM pool"}}`
		if err := insertRec(tx, o1, 1, model.ObservationRoleMessage,
			userMsg,
			`{"source_role":"user","content_trust":"observed"}`, nowUS-30_000_000); err != nil {
			return err
		}
		toolCallMsg := `{"type":"response_item","payload":{"type":"function_call",` +
			`"name":"run_command","arguments":"{\"command\":\"go test -race ./internal/scheduler/...\"}"}}`
		if err := insertRec(tx, o2, 2, model.ObservationRoleOther,
			toolCallMsg,
			`{"source_role":"tool","content_trust":"observed"}`, nowUS-20_000_000); err != nil {
			return err
		}
		if err := insertRec(tx, o3, 3, model.ObservationRoleOther,
			`{"type":"response_item","payload":{"type":"function_call_output","output":"ok evertrace/internal/scheduler"}}`,
			`{"source_role":"tool","content_trust":"observed"}`, nowUS-10_000_000); err != nil {
			return err
		}
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        revID.String(),
			EpisodeID:         epID.String(),
			IsCurrent:         true,
			TaskID:            taskStr,
			WorkstreamID:      wsID.String(),
			RepositoryID:      &repoStr,
			WorktreeID:        &wtStr,
			LifecycleStatus:   string(model.EpisodeClosed),
			BoundaryStatus:    string(model.BoundaryConfirmed),
			SourceWatermark:   10,
			SemanticWatermark: 0,
			OccurredAtUS:      nowUS - 10_000_000,
			IngestedAtUS:      nowUS - 10_000_000,
			PayloadJSON:       string(rawEp),
		})
	}); err != nil {
		t.Fatalf("seed rich synthesis episode: %v", err)
	}
	return ep
}

func seedExtractFixtureJob(t *testing.T, st *store.Store, svc *extract.Service, cfg config.Config, cfgHash [32]byte, nowUS int64) store.Job {
	t.Helper()
	repo := model.NewRepositoryID()
	wt := model.NewWorktreeID()
	obs1 := newTestObsID("ext-atom-1")
	obs2 := newTestObsID("ext-dig-2")
	epID := model.NewWorkEpisodeID()
	revID := model.NewRevisionID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	digID := model.NewSemanticDigestID()
	repoStr := repo.String()
	wtStr := wt.String()
	taskStr := taskID.String()
	epStr := epID.String()
	revStr := revID.String()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		// Seed one existing atom so ReconcileAssets is guaranteed to make an outbound HTTP call.
		atom := model.Atom{
			AtomID:                  model.NewAtomID(),
			RevisionID:              model.NewRevisionID(),
			Kind:                    model.AtomKindFact,
			EpistemicStatus:         model.EpistemicUnverified,
			LifecycleStatus:         model.AtomLifecycleActive,
			Authority:               model.AuthorityAgentInferred,
			Value: model.AtomValue{
				Subject:              "retry policy",
				Predicate:            "requires",
				Text:                 "Use bounded exponential retry backoff for timed out LLM workers",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   model.RepositoryScope(repo),
			ConditionIRVersion:      1,
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 20_000_000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs1},
			EvidenceRefs:            codec.NonNilSlice[string]{obs1.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			CreatedAtUS:             nowUS - 20_000_000,
		}
		rawAtom, err := codec.MarshalCanonical(atom)
		if err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atom.RevisionID.String(),
			AtomID:          atom.AtomID.String(),
			IsCurrent:       true,
			Kind:            string(atom.Kind),
			ScopeKind:       string(atom.Scope.Kind),
			RepositoryID:    &repoStr,
			LifecycleStatus: string(atom.LifecycleStatus),
			EpistemicStatus: string(atom.EpistemicStatus),
			Authority:       string(atom.Authority),
			Subject:         atom.Value.Subject,
			Predicate:       atom.Value.Predicate,
			Text:            atom.Value.Text,
			CreatedAtUS:     atom.CreatedAtUS,
			OccurredAtUS:    atom.CreatedAtUS,
			IngestedAtUS:    atom.CreatedAtUS,
			PayloadJSON:     string(rawAtom),
		}); err != nil {
			return err
		}

		ep := model.WorkEpisode{
			EpisodeID:             epID,
			RevisionID:            revID,
			TaskID:                taskID,
			WorkstreamID:          wsID,
			RepositoryInstanceID:  &repo,
			WorktreeInstanceID:    &wt,
			RevisionGeneration:    1,
			LifecycleStatus:       model.EpisodeClosed,
			BoundaryStatus:        model.BoundaryConfirmed,
			SourceWatermark:       5,
			ConfirmationWatermark: 5,
			SemanticWatermark:     5,
			PhaseContract: model.PhaseContract{
				LocalGoal:               "Implement bounded retry backoff",
				PhaseKind:               model.PhaseImplement,
				PhaseLabel:              "retry-policy",
				PrimaryTargets:          codec.NonNilSlice[string]{"internal/scheduler/llm_pool.go"},
				EntryConditions:         codec.NonNilSlice[string]{},
				AcceptanceBoundary:      "Verified",
				ExpectedStateTransition: "Done",
			},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs2},
			SemanticDigestRefs:    codec.NonNilSlice[string]{digID.String()},
			OpenLoops:             codec.NonNilSlice[string]{},
			CompletedOutcomeRefs:  codec.NonNilSlice[string]{},
			SelectedOutcomeRefs:   codec.NonNilSlice[string]{},
			FailureRefs:           codec.NonNilSlice[string]{},
			VerificationRefs:      codec.NonNilSlice[string]{},
		}
		rawEp, err := codec.MarshalCanonical(ep)
		if err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        revStr,
			EpisodeID:         epStr,
			IsCurrent:         true,
			TaskID:            taskStr,
			WorkstreamID:      wsID.String(),
			RepositoryID:      &repoStr,
			WorktreeID:        &wtStr,
			LifecycleStatus:   string(model.EpisodeClosed),
			BoundaryStatus:    string(model.BoundaryConfirmed),
			SourceWatermark:   5,
			SemanticWatermark: 5,
			OccurredAtUS:      nowUS - 10_000_000,
			IngestedAtUS:      nowUS - 10_000_000,
			PayloadJSON:       string(rawEp),
		}); err != nil {
			return err
		}

		score := uint8(88)
		hasExp := true
		hasCorr := false
		candDraft := model.AtomDraft{
			Kind:                    model.AtomKindFact,
			EpistemicStatus:         model.EpistemicUnverified,
			Value: model.AtomValue{
				Subject:              "retry policy",
				Predicate:            "requires",
				Text:                 "Use bounded exponential retry backoff for timed out LLM workers in llm_pool",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   model.RepositoryScope(repo),
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 5_000_000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs2},
			EvidenceRefs:            codec.NonNilSlice[string]{obs2.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		dig := model.SemanticDigest{
			SemanticDigestID:   digID,
			EpisodeID:          &epID,
			EpisodeRevisionID:  &revID,
			TaskID:             &taskID,
			RepositoryID:       &repo,
			WorktreeID:         &wt,
			FromWatermark:      0,
			ToWatermark:        5,
			Trigger:            model.DigestTriggerEpisodeFinal,
			SelectedDirectRefs: codec.NonNilSlice[string]{obs2.String()},
			Application: model.SemanticDigestApplication{
				ProgressDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
				DecisionDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
				FailedRoutes:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
				ResolvedItems:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
				OpenLoops:         codec.NonNilSlice[model.SemanticStructuredDelta]{},
				OutcomeDelta:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
				Omissions:         codec.NonNilSlice[model.SemanticOmission]{},
				OutcomeScore:      &score,
				HasExploration:    &hasExp,
				HasUserCorrection: &hasCorr,
				Candidates: codec.NonNilSlice[model.SemanticCandidate]{{
					Kind:        model.CandidateKindAtomProposal,
					AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &candDraft},
				}},
				Completeness: model.CompletenessComplete,
			},
			ModelID:             cfg.Llm.Model,
			SchemaVersion:       model.SingleHopSchemaVersion,
			AlgorithmRevision:   synthesis.JobKind,
			EffectiveConfigHash: cfgHash,
			Status:              model.DigestStatusLLMEnriched,
			CreatedAtUS:         nowUS - 5_000_000,
		}
		rawDig, err := codec.MarshalCanonical(dig)
		if err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digID.String(),
			EpisodeID:        &epStr,
			RepositoryID:     &repoStr,
			WorktreeID:       &wtStr,
			TaskID:           &taskStr,
			TriggerKind:      string(dig.Trigger),
			FromWatermark:    0,
			ToWatermark:      5,
			Status:           string(dig.Status),
			CreatedAtUS:      dig.CreatedAtUS,
			OccurredAtUS:     dig.CreatedAtUS,
			IngestedAtUS:     dig.CreatedAtUS,
			PayloadJSON:      string(rawDig),
		})
	}); err != nil {
		t.Fatalf("seed extract fixture: %v", err)
	}

	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, nowUS)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("extract.PlanJobs: len=%d err=%v", len(jobs), err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(jobs[0])
	}); err != nil {
		t.Fatal(err)
	}
	return jobs[0]
}

func seedDistillFixtureJob(t *testing.T, st *store.Store, svc *distill.Service, cfg config.Config, cfgHash [32]byte, nowUS int64) store.Job {
	t.Helper()
	repo := model.NewRepositoryID()
	wt := model.NewWorktreeID()
	repoStr := repo.String()
	wtStr := wt.String()

	entries := []struct {
		goal    string
		insight string
		step    string
		tag     string
		atUS    int64
	}{
		{"Release build staging", "Build release artifact in staging_dir with checksum", "1. Build in staging_dir", "d1", nowUS - 30_000_000},
		{"Release verify staging", "Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir", "d2", nowUS - 20_000_000},
		{"Release swap staging", "Swap verified staging_dir binary into place", "1. Swap staging_dir binary", "d3", nowUS - 10_000_000},
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for idx, e := range entries {
			obs := newTestObsID("dist-" + e.tag)
			epID := model.NewWorkEpisodeID()
			revID := model.NewRevisionID()
			taskID := model.NewTaskID()
			wsID := model.NewWorkstreamID()
			digID := model.NewSemanticDigestID()
			epStr := epID.String()
			revStr := revID.String()
			taskStr := taskID.String()

			ep := model.WorkEpisode{
				EpisodeID:             epID,
				RevisionID:            revID,
				TaskID:                taskID,
				WorkstreamID:          wsID,
				RepositoryInstanceID:  &repo,
				WorktreeInstanceID:    &wt,
				RevisionGeneration:    1,
				LifecycleStatus:       model.EpisodeClosed,
				BoundaryStatus:        model.BoundaryConfirmed,
				SourceWatermark:       uint64(idx + 1),
				ConfirmationWatermark: uint64(idx + 1),
				SemanticWatermark:     uint64(idx + 1),
				PhaseContract: model.PhaseContract{
					LocalGoal:               e.goal,
					PhaseKind:               model.PhaseImplement,
					PhaseLabel:              "staging-release",
					PrimaryTargets:          codec.NonNilSlice[string]{"deploy/staging.sh"},
					EntryConditions:         codec.NonNilSlice[string]{},
					AcceptanceBoundary:      "Verified",
					ExpectedStateTransition: "Done",
				},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs},
				SemanticDigestRefs:    codec.NonNilSlice[string]{digID.String()},
				OpenLoops:             codec.NonNilSlice[string]{},
				CompletedOutcomeRefs:  codec.NonNilSlice[string]{},
				SelectedOutcomeRefs:   codec.NonNilSlice[string]{},
				FailureRefs:           codec.NonNilSlice[string]{},
				VerificationRefs:      codec.NonNilSlice[string]{},
			}
			rawEp, err := codec.MarshalCanonical(ep)
			if err != nil {
				return err
			}
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID:        revStr,
				EpisodeID:         epStr,
				IsCurrent:         true,
				TaskID:            taskStr,
				WorkstreamID:      wsID.String(),
				RepositoryID:      &repoStr,
				WorktreeID:        &wtStr,
				LifecycleStatus:   string(model.EpisodeClosed),
				BoundaryStatus:    string(model.BoundaryConfirmed),
				SourceWatermark:   int64(idx + 1),
				SemanticWatermark: int64(idx + 1),
				OccurredAtUS:      e.atUS,
				IngestedAtUS:      e.atUS,
				PayloadJSON:       string(rawEp),
			}); err != nil {
				return err
			}

			score := uint8(88)
			hasExp := true
			hasCorr := false
			insight := e.insight
			approach := e.step
			dig := model.SemanticDigest{
				SemanticDigestID:   digID,
				EpisodeID:          &epID,
				EpisodeRevisionID:  &revID,
				TaskID:             &taskID,
				RepositoryID:       &repo,
				WorktreeID:         &wt,
				FromWatermark:      0,
				ToWatermark:        uint64(idx + 1),
				Trigger:            model.DigestTriggerEpisodeFinal,
				SelectedDirectRefs: codec.NonNilSlice[string]{obs.String()},
				Application: model.SemanticDigestApplication{
					ProgressDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
					DecisionDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
					FailedRoutes:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
					ResolvedItems:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
					OpenLoops:         codec.NonNilSlice[model.SemanticStructuredDelta]{},
					OutcomeDelta:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
					Omissions:         codec.NonNilSlice[model.SemanticOmission]{},
					Candidates:        codec.NonNilSlice[model.SemanticCandidate]{},
					OutcomeScore:      &score,
					KeyInsight:        &insight,
					Approach:          &approach,
					HasExploration:    &hasExp,
					HasUserCorrection: &hasCorr,
					Completeness:      model.CompletenessComplete,
				},
				ModelID:             cfg.Llm.Model,
				SchemaVersion:       model.SingleHopSchemaVersion,
				AlgorithmRevision:   synthesis.JobKind,
				EffectiveConfigHash: cfgHash,
				Status:              model.DigestStatusLLMEnriched,
				CreatedAtUS:         e.atUS,
			}
			rawDig, err := codec.MarshalCanonical(dig)
			if err != nil {
				return err
			}
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: digID.String(),
				EpisodeID:        &epStr,
				RepositoryID:     &repoStr,
				WorktreeID:       &wtStr,
				TaskID:           &taskStr,
				TriggerKind:      string(dig.Trigger),
				FromWatermark:    0,
				ToWatermark:      int64(idx + 1),
				Status:           string(dig.Status),
				CreatedAtUS:      e.atUS,
				OccurredAtUS:     e.atUS,
				IngestedAtUS:     e.atUS,
				PayloadJSON:      string(rawDig),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed distill fixture: %v", err)
	}

	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, nowUS)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("distill.PlanJobs: len=%d err=%v", len(jobs), err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(jobs[0])
	}); err != nil {
		t.Fatal(err)
	}
	return jobs[0]
}

func seedDreamFixtureJob(t *testing.T, st *store.Store, svc *dream.Service, cfg config.Config, cfgHash [32]byte, nowUS int64) store.Job {
	t.Helper()
	repo := model.NewRepositoryID()
	wt := model.NewWorktreeID()
	obs := newTestObsID("dream-obs-1")
	repoStr := repo.String()
	wtStr := wt.String()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       1,
			CurrentPath:        "/workspace/dream-test-repo",
			RecordedAtUS:       nowUS - 10_000_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		surf := "Observation grounding deep dream proposal"
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obs.String(),
			SourceReceiptID:      model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obs.String()))).String(),
			SourceInstanceID:     "src-dream",
			SourceRevision:       "r1",
			SourceRecordIdentity: "rec-dream-1",
			SourceSessionRef:     "sess-dream",
			SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
			ObservationRole:      string(model.ObservationRoleOther),
			ArchiveMode:          "exact",
			SourceSequence:       1,
			EventTimeUS:          nowUS - 20_000_000,
			RecordedAtUS:         nowUS - 20_000_000,
			RepositoryID:         &repoStr,
			WorktreeID:           &wtStr,
			SurfaceText:          &surf,
			ReceiptJSON:          `{"source_role":"tool","content_trust":"observed"}`,
			ObservationJSON:      `{"text":"Observation grounding deep dream proposal"}`,
		}); err != nil {
			return err
		}

		draft := model.AtomDraft{
			Kind:                    model.AtomKindClaim,
			EpistemicStatus:         model.EpistemicUnverified,
			Value: model.AtomValue{
				Subject:              "dream_cancel",
				Predicate:            "requires",
				Text:                 "Release leased deep_dream_v1 jobs back to queued on graceful cancel.",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   model.RepositoryScope(repo),
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 15_000_000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
			EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		prop := model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetAtom,
			Operation:          model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs:       codec.NonNilSlice[string]{obs.String()},
			SourceCohortRefs:   codec.NonNilSlice[string]{obs.String()},
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusPending,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        nowUS - 15_000_000,
		}
		if err := prop.Seal(); err != nil {
			return err
		}
		row, err := extract.StoreProposalFromModel(prop, nowUS-15_000_000)
		if err != nil {
			return err
		}
		return tx.UpsertProposal(row)
	}); err != nil {
		t.Fatalf("seed dream fixture: %v", err)
	}

	out, err := svc.TriggerManual(context.Background(), &repo, model.NewRequestID(), cfg, cfgHash)
	if err != nil || out.Status != dream.TriggerQueued || len(out.Jobs) != 1 {
		t.Fatalf("dream.TriggerManual: status=%s jobs=%d err=%v", out.Status, len(out.Jobs), err)
	}
	return out.Jobs[0]
}

func seedSegmentationFixtureJob(t *testing.T, st *store.Store, cfg config.Config, cfgHash [32]byte, nowUS int64) store.Job {
	t.Helper()
	repo := model.NewRepositoryID()
	wt := model.NewWorktreeID()
	repoStr := repo.String()
	wtStr := wt.String()
	closed := true

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertSession(store.Session{
			SourceKey: "src-seg-pool", SessionID: "sess-seg-pool", Revision: 1,
			SourcePath: "/p/seg-pool", SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp-seg-pool",
			MetadataState: "ready", BodyState: "partial", ProspectiveOriginClosed: &closed,
			WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		for i, msg := range []string{
			`{"type":"event_msg","payload":{"type":"user_message","message":"Implement lease cleanup on cancel"}}`,
			`{"type":"event_msg","payload":{"type":"agent_message","message":"Added lease release back to queued"}}`,
		} {
			obs := newTestObsID(fmt.Sprintf("seg-pool-%d", i))
			surf := msg
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  obs.String(),
				SourceReceiptID:      model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obs.String()))).String(),
				SourceInstanceID:     "inst-seg-pool",
				SourceRevision:       "r1",
				SourceRecordIdentity: fmt.Sprintf("rec-seg-pool-%d", i),
				SourceSessionRef:     "sess-seg-pool",
				SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
				ObservationRole:      string(model.ObservationRoleMessage),
				ArchiveMode:          "exact",
				SourceSequence:       int64(i + 1),
				EventTimeUS:          nowUS - int64(20-i)*1_000_000,
				RecordedAtUS:         nowUS - int64(20-i)*1_000_000,
				RepositoryID:         &repoStr,
				WorktreeID:           &wtStr,
				SurfaceText:          &surf,
				ReceiptJSON:          `{"source_role":"user","content_trust":"observed"}`,
				ObservationJSON:      `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed segmentation fixture: %v", err)
	}

	jobs, err := segment.PlanJobs(context.Background(), st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("segment.PlanJobs: len=%d err=%v", len(jobs), err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(jobs[0])
	}); err != nil {
		t.Fatal(err)
	}
	return jobs[0]
}

func TestLLMPool_MidHTTPCancelReleasesLeaseToQueued(t *testing.T) {
	kinds := []string{
		JobKindSemanticSynthesis,
		JobKindAssetExtraction,
		JobKindProcedureDistillation,
		JobKindDeepDream,
		JobKindSessionSegmentation,
	}

	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			var reqOnce sync.Once
			reqStarted := make(chan struct{})
			unblock := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqOnce.Do(func() { close(reqStarted) })
				select {
				case <-r.Context().Done():
				case <-unblock:
				}
			}))
			defer srv.Close()
			defer close(unblock)

			clk := newFakeClock(time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC))
			st := openTestStore(t, clk)

			effCfg := makeTestEffectiveConfig(t, srv.URL+"/v1", 2)
			cfg := effCfg.Config()
			cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
			cfg.Dreaming.DeepEnabled = true
			effCfg, err := config.NewEffectiveConfig(cfg)
			if err != nil {
				t.Fatalf("NewEffectiveConfig: %v", err)
			}
			cfg = effCfg.Config()
			cfgHash := effCfg.Hash()

			cb := llm.NewCircuitBreaker(clk)
			sem := llm.NewDynamicSemaphore(2)
			client, err := llm.NewSemanticClient(
				cfg.Llm,
				llm.WithClock(clk),
				llm.WithCircuitBreaker(cb),
				llm.WithSemaphore(sem),
				llm.WithEnvLookup(func(string) (string, bool) { return "sk-test", true }),
			)
			if err != nil {
				t.Fatalf("NewSemanticClient: %v", err)
			}

			extSvc := extract.NewService(st, client, nil, nil, clk)
			distSvc := distill.NewService(st, client, nil, clk)
			dreamSvc := dream.NewService(st, client, dream.Options{Clock: clk})

			var job store.Job
			switch kind {
			case JobKindSemanticSynthesis:
				repoID := model.NewRepositoryID()
				wtID := model.NewWorktreeID()
				_ = seedRichSynthesisEpisode(t, st, repoID, wtID, "cancel-syn", clk.NowUS())
				planned, err := synthesis.PlanJobs(context.Background(), st, cfg, cfgHash, time.Minute, clk.NowUS(), 4)
				if err != nil || len(planned) != 1 {
					t.Fatalf("synthesis.PlanJobs: len=%d err=%v", len(planned), err)
				}
				job = planned[0]
				if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
					t.Fatal(err)
				}
			case JobKindAssetExtraction:
				job = seedExtractFixtureJob(t, st, extSvc, cfg, cfgHash, clk.NowUS())
			case JobKindProcedureDistillation:
				job = seedDistillFixtureJob(t, st, distSvc, cfg, cfgHash, clk.NowUS())
			case JobKindDeepDream:
				job = seedDreamFixtureJob(t, st, dreamSvc, cfg, cfgHash, clk.NowUS())
			case JobKindSessionSegmentation:
				job = seedSegmentationFixtureJob(t, st, cfg, cfgHash, clk.NowUS())
			}

			sched, err := New(Options{
				Store:          st,
				Config:         effCfg,
				Clock:          clk,
				LLMClient:      client,
				CircuitBreaker: cb,
				Semaphore:      sem,
				Extract:        extSvc,
				Distill:        distSvc,
				Dream:          dreamSvc,
			})
			if err != nil {
				t.Fatalf("New scheduler: %v", err)
			}

			runCtx, cancel := context.WithCancel(context.Background())
			go func() {
				select {
				case <-reqStarted:
					cancel()
				case <-time.After(3 * time.Second):
					cancel()
				}
			}()

			_, err = sched.dispatchSynthesisJobs(runCtx, []store.Job{job}, cfg, cfgHash, nil, time.Minute)
			if err != nil {
				t.Fatalf("dispatchSynthesisJobs returned unexpected error: %v", err)
			}

			select {
			case <-reqStarted:
			default:
				t.Fatalf("expected outbound LLM HTTP request to start before cancellation")
			}

			var live *store.Job
			var hasLeased bool
			if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
				var gErr error
				live, gErr = rx.GetJob(job.JobID)
				if gErr != nil {
					return gErr
				}
				_, hasLeased, gErr = rx.ReadDailyLLMUsage(context.Background(), clk.NowUS(), "")
				return gErr
			}); err != nil {
				t.Fatal(err)
			}

			if live.State != "queued" {
				t.Fatalf("BUG-055 REGRESSION (%s): expected state=queued after mid-HTTP cancel, got state=%q terminal=%v",
					kind, live.State, live.TerminalJSON)
			}
			if live.LeaseUntilUS != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): expected lease_until_us=nil after cancel, got %d", kind, *live.LeaseUntilUS)
			}
			if live.TerminalJSON != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): canceled job must not record terminal failure, got %s", kind, *live.TerminalJSON)
			}
			if live.BackoffUntilUS != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): canceled job must not park backoff_until_us, got %d", kind, *live.BackoffUntilUS)
			}
			if hasLeased {
				t.Fatalf("BUG-055 REGRESSION (%s): canceled job still counted as in-flight leased", kind)
			}
		})
	}
}

func TestLLMPool_MidHTTPDeadlineExceededReleasesLeaseWithBackoff(t *testing.T) {
	kinds := []string{
		JobKindSemanticSynthesis,
		JobKindAssetExtraction,
		JobKindProcedureDistillation,
		JobKindDeepDream,
		JobKindSessionSegmentation,
	}

	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			var reqOnce sync.Once
			reqStarted := make(chan struct{})
			unblock := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqOnce.Do(func() { close(reqStarted) })
				select {
				case <-r.Context().Done():
				case <-unblock:
				}
			}))
			defer srv.Close()
			defer close(unblock)

			clk := newFakeClock(time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC))
			st := openTestStore(t, clk)

			effCfg := makeTestEffectiveConfig(t, srv.URL+"/v1", 2)
			cfg := effCfg.Config()
			cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
			cfg.Dreaming.DeepEnabled = true
			effCfg, err := config.NewEffectiveConfig(cfg)
			if err != nil {
				t.Fatalf("NewEffectiveConfig: %v", err)
			}
			cfg = effCfg.Config()
			cfgHash := effCfg.Hash()

			cb := llm.NewCircuitBreaker(clk)
			sem := llm.NewDynamicSemaphore(2)
			client, err := llm.NewSemanticClient(
				cfg.Llm,
				llm.WithClock(clk),
				llm.WithCircuitBreaker(cb),
				llm.WithSemaphore(sem),
				llm.WithEnvLookup(func(string) (string, bool) { return "sk-test", true }),
			)
			if err != nil {
				t.Fatalf("NewSemanticClient: %v", err)
			}

			extSvc := extract.NewService(st, client, nil, nil, clk)
			distSvc := distill.NewService(st, client, nil, clk)
			dreamSvc := dream.NewService(st, client, dream.Options{Clock: clk})

			var job store.Job
			switch kind {
			case JobKindSemanticSynthesis:
				repoID := model.NewRepositoryID()
				wtID := model.NewWorktreeID()
				_ = seedRichSynthesisEpisode(t, st, repoID, wtID, "timeout-syn", clk.NowUS())
				planned, err := synthesis.PlanJobs(context.Background(), st, cfg, cfgHash, time.Minute, clk.NowUS(), 4)
				if err != nil || len(planned) != 1 {
					t.Fatalf("synthesis.PlanJobs: len=%d err=%v", len(planned), err)
				}
				job = planned[0]
				if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
					t.Fatal(err)
				}
			case JobKindAssetExtraction:
				job = seedExtractFixtureJob(t, st, extSvc, cfg, cfgHash, clk.NowUS())
			case JobKindProcedureDistillation:
				job = seedDistillFixtureJob(t, st, distSvc, cfg, cfgHash, clk.NowUS())
			case JobKindDeepDream:
				job = seedDreamFixtureJob(t, st, dreamSvc, cfg, cfgHash, clk.NowUS())
			case JobKindSessionSegmentation:
				job = seedSegmentationFixtureJob(t, st, cfg, cfgHash, clk.NowUS())
			}

			sched, err := New(Options{
				Store:          st,
				Config:         effCfg,
				Clock:          clk,
				LLMClient:      client,
				CircuitBreaker: cb,
				Semaphore:      sem,
				Extract:        extSvc,
				Distill:        distSvc,
				Dream:          dreamSvc,
			})
			if err != nil {
				t.Fatalf("New scheduler: %v", err)
			}

			// Tight wall-time budget triggers jobCtx context.DeadlineExceeded mid-HTTP!
			prog, err := sched.dispatchSynthesisJobs(context.Background(), []store.Job{job}, cfg, cfgHash, nil, 300*time.Millisecond)
			if err != nil {
				t.Fatalf("dispatchSynthesisJobs returned unexpected error: %v", err)
			}
			if !prog.Retryable {
				t.Fatalf("expected Retryable=true on timed-out %s job", kind)
			}
			select {
			case <-reqStarted:
			default:
				t.Fatalf("expected outbound LLM HTTP request to start before deadline")
			}

			var live *store.Job
			var usage model.DerivationQuotaUsage
			var hasLeased bool
			if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
				var gErr error
				live, gErr = rx.GetJob(job.JobID)
				if gErr != nil {
					return gErr
				}
				usage, hasLeased, gErr = rx.ReadDailyLLMUsage(context.Background(), clk.NowUS(), "")
				return gErr
			}); err != nil {
				t.Fatal(err)
			}

			if live.State != "failed" {
				t.Fatalf("BUG-055 REGRESSION (%s): expected state=failed (not stuck leased!), got state=%q", kind, live.State)
			}
			if live.LeaseUntilUS != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): expected lease_until_us=nil after timeout, got %d", kind, *live.LeaseUntilUS)
			}
			audit, ok := DecodeTerminalAudit(live.TerminalJSON)
			if !ok || audit.Reason != "source_unavailable" {
				t.Fatalf("BUG-055 REGRESSION (%s): expected terminal reason=source_unavailable, got %v", kind, live.TerminalJSON)
			}
			if live.BackoffUntilUS == nil || *live.BackoffUntilUS <= clk.NowUS() {
				t.Fatalf("BUG-055 REGRESSION (%s): expected future exponential backoff_until_us, got %v (now=%d)", kind, live.BackoffUntilUS, clk.NowUS())
			}
			if hasLeased {
				t.Fatalf("BUG-055 REGRESSION (%s): timed-out job still counted as in-flight leased", kind)
			}

			if kind == JobKindSemanticSynthesis {
				if usage.InputTokens != 0 || usage.Calls != 0 {
					t.Fatalf("timed-out synthesis job must release 100k worst-case reservation, got usage=%+v", usage)
				}
				var retries []store.Job
				if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
					var rErr error
					retries, rErr = synthesis.RetryFailedJobs(rx, cfg.Llm, cfgHash, time.Minute, *live.BackoffUntilUS+1, 4)
					return rErr
				}); err != nil {
					t.Fatal(err)
				}
				if len(retries) != 1 || retries[0].JobID != job.JobID || retries[0].State != "queued" {
					t.Fatalf("expected timed-out synthesis job to be retryable via RetryFailedJobs after backoff, got %+v", retries)
				}
			}
		})
	}
}

func TestLLMPool_ReleaseCanceledLeaseFencesStaleAttempt(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfgHash := effCfg.Hash()
	m := effCfg.Config().Llm.Model

	jobA := makeQueuedJob(JobKindSemanticSynthesis, "syn:stale-cancel", "rev:1", 0, 1, 1, cfgHash, &m, `{"max_wall_time_ms":60000}`)
	jobA.State = "leased"
	jobA.Attempt = 2
	leaseA := clk.NowUS() + int64(time.Minute/time.Microsecond)
	jobA.LeaseUntilUS = &leaseA

	// Live DB row already reclaimed and re-leased by Worker B (attempt=4, newer lease).
	jobB := jobA
	jobB.Attempt = 4
	leaseB := clk.NowUS() + int64(2*time.Minute/time.Microsecond)
	jobB.LeaseUntilUS = &leaseB
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(jobB)
	}); err != nil {
		t.Fatal(err)
	}

	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	if err := sched.releaseCanceledLease(jobA, clk.NowUS()); err != nil {
		t.Fatalf("releaseCanceledLease: %v", err)
	}

	var got *store.Job
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var gErr error
		got, gErr = rx.GetJob(jobA.JobID)
		return gErr
	}); err != nil {
		t.Fatal(err)
	}
	if got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
		b, _ := json.Marshal(got)
		t.Fatalf("stale releaseCanceledLease clobbered live Worker B: %s", string(b))
	}
}
