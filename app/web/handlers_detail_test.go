package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

type detailTestTarget struct {
	name              string
	objectKind        string
	reference         string
	revision          string
	expectDigestLabel bool
}

type detailConcurrencyFixtures struct {
	repoName string
	epLabel  string
	sdigID   string
	targets  []detailTestTarget
}

func seedDetailConcurrencyFixtures(t *testing.T, env *testEnv) detailConcurrencyFixtures {
	t.Helper()
	repoName := "concurrent-detail-repo"
	epLabel := "ConcurrentPhaseLabel"
	sdigID := testDigest1
	epID := "ep:019d0000-0000-7000-8000-000000009001"
	epRevID := "019d0000-0000-7000-8000-000000009002"
	nowUS := int64(1_700_000_000_000_000)

	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, repoName))
	ctx := context.Background()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		repoStr := testRepoID
		ep := model.WorkEpisode{
			EpisodeID: model.WorkEpisodeID(epID), RevisionID: model.RevisionID(epRevID),
			TaskID: model.TaskID(testTaskID), WorkstreamID: "ws:019d0000-0000-7000-8000-0000000000f1",
			LifecycleStatus: model.EpisodeLifecycle("closed"), BoundaryStatus: model.BoundaryConfirmed,
			PhaseContract: model.PhaseContract{
				PhaseKind: model.PhaseImplement, PhaseLabel: epLabel, LocalGoal: "Goal",
				PrimaryTargets: codec.NonNilSlice[string]{},
			},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{}, SemanticDigestRefs: codec.NonNilSlice[string]{sdigID},
			OpenLoops: codec.NonNilSlice[string]{}, SessionIDs: codec.NonNilSlice[string]{},
		}
		epRaw, err := codec.MarshalCanonical(ep)
		if err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRevID, EpisodeID: epID, IsCurrent: true, TaskID: testTaskID,
			WorkstreamID: "ws:019d0000-0000-7000-8000-0000000000f1", RepositoryID: &repoStr,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed", SourceWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(epRaw),
		}); err != nil {
			return err
		}
		epIDObj := model.WorkEpisodeID(epID)
		epRevObj := model.RevisionID(epRevID)
		ki := "Concurrent insight"
		dig := model.SemanticDigest{
			SemanticDigestID: model.SemanticDigestID(sdigID), EpisodeID: &epIDObj, EpisodeRevisionID: &epRevObj,
			Status: model.DigestStatusLLMEnriched, ModelID: "test-model", Trigger: model.DigestTriggerEpisodeFinal,
			FromWatermark: 1, ToWatermark: 2, SelectedDirectRefs: codec.NonNilSlice[string]{}, CreatedAtUS: nowUS,
			Application: model.SemanticDigestApplication{KeyInsight: &ki, Completeness: model.CompletenessComplete},
		}
		digRaw, _ := codec.MarshalCanonical(dig)
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID, EpisodeID: &epID, RepositoryID: &repoStr,
			Status: string(dig.Status), CreatedAtUS: nowUS, PayloadJSON: string(digRaw),
		}); err != nil {
			return err
		}

		pr := model.ProcedureRevision{
			ProcedureID: model.ProcedureID(testProcID), RevisionID: model.RevisionID(testProcRevA),
			RevisionGeneration: 1, Draft: sampleProcedureDraft("Concurrent Proc"), SourceWatermark: 1, CreatedAtUS: nowUS,
		}
		prRaw, _ := codec.MarshalCanonical(pr)
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: testProcRevA, ProcedureID: testProcID, IsCurrent: true, ScopeKind: "repository",
			RepositoryID: &repoStr, PublicationState: "active_stable", Title: pr.Draft.Title, Summary: pr.Draft.Summary,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(prRaw),
		}); err != nil {
			return err
		}

		draft := model.AtomDraft{
			Kind: model.AtomKindConstraint, EpistemicStatus: model.EpistemicSupported,
			Scope: model.RepositoryScope(testRepoID), ApplicabilityExpr: model.ApplicabilityAlways(),
			ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
			Value: model.AtomValue{
				Subject: "PropSubj", Predicate: "uses", Text: "Prop text",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{}, EvidenceRefs: codec.NonNilSlice[string]{sdigID},
			SupersedesRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, SupportsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		prop := model.RevisionProposal{
			ProposalID: model.RevisionProposalID(testPropID), ProposalRevisionID: model.RevisionID(testPropRevID),
			TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
			Status: model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{}, EvidenceRefs: codec.NonNilSlice[string]{sdigID},
			WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{},
		}
		propRaw, _ := codec.MarshalCanonical(prop)
		return tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: testPropRevID, ProposalID: testPropID, IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
			RepositoryID: &repoStr, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(propRaw),
		})
	}); err != nil {
		t.Fatalf("seed detail concurrency fixtures: %v", err)
	}

	atomObj := sampleAtom(testAtomID, testAtomRevID, "ConcurrentAtom", "Atom body", model.RepositoryScope(testRepoID))
	atomObj.EvidenceRefs = codec.NonNilSlice[string]{sdigID}
	seedAtom(t, env.store, atomObj, 0)

	return detailConcurrencyFixtures{
		repoName: repoName, epLabel: epLabel, sdigID: sdigID,
		targets: []detailTestTarget{
			{name: "atom", objectKind: "atom_revision", reference: testAtomID, revision: testAtomRevID, expectDigestLabel: true},
			{name: "procedure", objectKind: "procedure_revision", reference: testProcID, revision: testProcRevA, expectDigestLabel: true},
			{name: "proposal", objectKind: "revision_proposal_revision", reference: testPropID, revision: testPropRevID, expectDigestLabel: true},
		},
	}
}

func sendDetailHTTPRequest(ctx context.Context, srv *Server, tgt detailTestTarget) (int, map[string]any, string) {
	b, _ := json.Marshal(map[string]any{
		"kind": "detail", "surface": "explorer", "object_kind": tgt.objectKind,
		"reference": tgt.reference, "revision": tgt.revision,
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/read", bytes.NewReader(b)).WithContext(ctx)
	req.Host = "127.0.0.1:8765"
	req.Header.Set("Origin", "http://127.0.0.1:8765")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var decoded map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
	}
	return rec.Code, decoded, rec.Body.String()
}

func TestHandleReadObjectDetailConcurrentNoNestedReadTxDeadlock(t *testing.T) {
	env := newTestEnv(t, nil)
	fx := seedDetailConcurrencyFixtures(t, env)

	t.Run("burst_exceeds_reader_pool_cap", func(t *testing.T) {
		const concurrency = 12
		for round := range 3 {
			type result struct {
				idx    int
				target detailTestTarget
				code   int
				resp   map[string]any
				raw    string
			}
			results := make([]result, concurrency)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range concurrency {
				target := fx.targets[i%len(fx.targets)]
				wg.Add(1)
				go func(idx int, tgt detailTestTarget) {
					defer wg.Done()
					<-start
					reqCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					code, decoded, raw := sendDetailHTTPRequest(reqCtx, env.srv, tgt)
					results[idx] = result{idx: idx, target: tgt, code: code, resp: decoded, raw: raw}
				}(i, target)
			}
			close(start)
			wg.Wait()
			for _, r := range results {
				if r.code != http.StatusOK || r.resp["scope_display"] != "仓库："+fx.repoName || !jsonContains(r.resp, fx.sdigID) {
					t.Fatalf("round %d req %d (%s): unexpected code=%d body=%s", round, r.idx, r.target.name, r.code, r.raw)
				}
				if r.target.expectDigestLabel && !jsonContains(r.resp, fx.epLabel) {
					t.Fatalf("round %d req %d (%s): missing digest label %q in %s", round, r.idx, r.target.name, fx.epLabel, r.raw)
				}
			}
		}
	})

	t.Run("single_free_reader_permit_deterministic", func(t *testing.T) {
		const heldPermits = 3
		entered := make(chan struct{}, heldPermits)
		release := make(chan struct{})
		var holders sync.WaitGroup
		for range heldPermits {
			holders.Add(1)
			go func() {
				defer holders.Done()
				_ = env.store.WithReadTx(context.Background(), func(_ *store.ReadTx) error {
					entered <- struct{}{}
					<-release
					return nil
				})
			}()
		}
		for range heldPermits {
			<-entered
		}
		defer func() { close(release); holders.Wait() }()

		for _, target := range fx.targets {
			reqCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			code, decoded, raw := sendDetailHTTPRequest(reqCtx, env.srv, target)
			cancel()
			if code != http.StatusOK || decoded["scope_display"] != "仓库："+fx.repoName || !jsonContains(decoded, fx.sdigID) {
				t.Fatalf("target %s failed under 1 free reader permit: code=%d raw=%s", target.name, code, raw)
			}
		}
	})
}

func TestHandleReadObjectDetailConcurrentStoreCloseAndFenceContention(t *testing.T) {
	t.Run("concurrent_store_close_never_deadlocks", func(t *testing.T) {
		for round := range 4 {
			env := newTestEnv(t, nil)
			fx := seedDetailConcurrencyFixtures(t, env)
			const workers = 8
			start := make(chan struct{})
			firstHit := make(chan struct{}, workers)
			var wg sync.WaitGroup
			codes := make([]int, workers)
			for i := range workers {
				target := fx.targets[i%len(fx.targets)]
				wg.Add(1)
				go func(idx int, tgt detailTestTarget) {
					defer wg.Done()
					<-start
					firstHit <- struct{}{}
					for range 4 {
						reqCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
						code, _, _ := sendDetailHTTPRequest(reqCtx, env.srv, tgt)
						cancel()
						codes[idx] = code
						if code != http.StatusOK {
							return
						}
					}
				}(i, target)
			}
			closeErrCh := make(chan error, 1)
			go func() {
				<-firstHit
				closeErrCh <- env.store.Close()
			}()
			close(start)
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("round %d: deadlock between detail reads and store.Close()", round)
			}
			select {
			case err := <-closeErrCh:
				if err != nil {
					t.Fatalf("round %d: store.Close() error: %v", round, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("round %d: store.Close() deadlocked", round)
			}
		}
	})

	t.Run("concurrent_write_fence_quiesce_never_deadlocks", func(t *testing.T) {
		env := newTestEnv(t, nil)
		fx := seedDetailConcurrencyFixtures(t, env)
		const workers = 8
		start := make(chan struct{})
		var reqWG sync.WaitGroup
		failCh := make(chan string, workers*10)
		for i := range workers {
			reqWG.Add(1)
			go func(w int) {
				defer reqWG.Done()
				<-start
				for iter := range 10 {
					tgt := fx.targets[(w+iter)%len(fx.targets)]
					reqCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					code, _, raw := sendDetailHTTPRequest(reqCtx, env.srv, tgt)
					cancel()
					if code != http.StatusOK {
						failCh <- raw
					}
				}
			}(i)
		}
		fenceDone := make(chan struct{})
		go func() {
			defer close(fenceDone)
			<-start
			for range 3 {
				qCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, _ = env.store.CreateBackup(qCtx, store.BackupOptions{})
				cancel()
			}
		}()
		close(start)
		allDone := make(chan struct{})
		go func() { reqWG.Wait(); <-fenceDone; close(allDone) }()
		select {
		case <-allDone:
		case <-time.After(10 * time.Second):
			t.Fatalf("deadlock under write-fence contention")
		}
		close(failCh)
		for f := range failCh {
			t.Fatalf("request failed under write-fence contention: %s", f)
		}
	})
}
