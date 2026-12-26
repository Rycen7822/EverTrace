package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

type detailTestTarget struct {
	name              string
	objKind           string
	ref               string
	rev               string
	expectDigestLabel bool
}

type detailTestFixtures struct {
	frontier   string
	sdigID     string
	epLabel    string
	repoName   string
	targets    []detailTestTarget
}

func seedDetailConcurrencyFixtures(t *testing.T, env *testEnv) detailTestFixtures {
	t.Helper()
	const repoName = "demo-repo"
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, repoName))

	ctx := context.Background()
	nowUS := int64(1_700_000_000_000_000)
	repoStr := testRepoID

	obsID := "obs:" + strings.Repeat("d", 64)
	epID := "ep:019d0000-0000-7000-8000-00000000d001"
	epRev := "019d0000-0000-7000-8000-00000000d002"
	sdigID := "sdig:019d0000-0000-7000-8000-00000000d003"
	epLabel := "嵌套事务回归验证"

	atomID := model.AtomID("atom:019d0000-0000-7000-8000-00000000d010")
	atomRev := model.RevisionID("019d0000-0000-7000-8000-00000000d011")

	procID := model.ProcedureID("proc:019d0000-0000-7000-8000-00000000d020")
	procRev := model.RevisionID("019d0000-0000-7000-8000-00000000d021")

	atomPropID := model.RevisionProposalID("proposal:019d0000-0000-7000-8000-00000000d030")
	atomPropRev := model.RevisionID("019d0000-0000-7000-8000-00000000d031")

	procPropID := model.RevisionProposalID("proposal:019d0000-0000-7000-8000-00000000d040")
	procPropRev := model.RevisionID("019d0000-0000-7000-8000-00000000d041")

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		ep := model.WorkEpisode{
			EpisodeID:       model.WorkEpisodeID(epID),
			RevisionID:      model.RevisionID(epRev),
			TaskID:          testTaskID,
			WorkstreamID:    model.WorkstreamID("ws:019d0000-0000-7000-8000-00000000d009"),
			LifecycleStatus: model.EpisodeClosed,
			BoundaryStatus:  model.BoundaryConfirmed,
			SourceWatermark: 10,
			PhaseContract: model.PhaseContract{
				PhaseKind:  model.PhaseVerify,
				PhaseLabel: epLabel,
				LocalGoal:  "验证详情接口不嵌套 WithReadTx",
			},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsID)},
		}
		rawEp, err := codec.MarshalCanonical(ep)
		if err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev, EpisodeID: epID, IsCurrent: true, TaskID: testTaskID,
			WorkstreamID: ep.WorkstreamID.String(), RepositoryID: &repoStr,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 10, SemanticWatermark: 10,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawEp),
		}, "sess-detail-conc"); err != nil {
			return err
		}

		epIDObj := model.WorkEpisodeID(epID)
		epRevObj := model.RevisionID(epRev)
		ki := "Never nest WithReadTx inside an outer ReadTx"
		dig := model.SemanticDigest{
			SemanticDigestID:   model.SemanticDigestID(sdigID),
			EpisodeID:          &epIDObj,
			EpisodeRevisionID:  &epRevObj,
			Status:             model.DigestStatusLLMEnriched,
			Trigger:            model.DigestTriggerEpisodeFinal,
			FromWatermark:      1,
			ToWatermark:        10,
			CreatedAtUS:        nowUS,
			SelectedDirectRefs: codec.NonNilSlice[string]{obsID},
			Application: model.SemanticDigestApplication{
				Completeness: model.CompletenessComplete,
				KeyInsight:   &ki,
			},
		}
		rawDig, err := codec.MarshalCanonical(dig)
		if err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID, EpisodeID: &epID,
			Status: "llm_enriched", TriggerKind: "episode_final",
			FromWatermark: 1, ToWatermark: 10, RepositoryID: &repoStr,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawDig),
		}); err != nil {
			return err
		}

		atomObj := model.Atom{
			AtomID:             atomID,
			RevisionID:         atomRev,
			Kind:               model.AtomKindConstraint,
			EpistemicStatus:    model.EpistemicNotApplicable,
			LifecycleStatus:    model.AtomLifecycleActive,
			Authority:          model.AuthorityUserExplicit,
			Scope:              model.RepositoryScope(testRepoID),
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ApplicabilityAlways(),
			ValidityInterval:   model.ValidityInterval{ValidFromUS: nowUS},
			Provenance:         codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			EvidenceRefs:       codec.NonNilSlice[string]{sdigID},
			CreatedAtUS:        nowUS,
			Value: model.AtomValue{
				Subject:              "store_read_tx",
				Predicate:            "forbids",
				Text:                 "Do not call nested WithReadTx inside an open ReadTx",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
		}
		rawAtom, err := codec.MarshalCanonical(atomObj)
		if err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomRev.String(), AtomID: atomID.String(), IsCurrent: true,
			Kind: string(atomObj.Kind), ScopeKind: "repository", RepositoryID: &repoStr,
			LifecycleStatus: string(atomObj.LifecycleStatus),
			EpistemicStatus: string(atomObj.EpistemicStatus),
			Authority:       string(atomObj.Authority),
			Subject:         atomObj.Value.Subject,
			Predicate:       atomObj.Value.Predicate,
			Text:            atomObj.Value.Text,
			CreatedAtUS:     nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(rawAtom),
		}); err != nil {
			return err
		}

		procDraft := sampleProcedureDraft("Concurrent Detail Procedure")
		procDraft.Scope = model.RepositoryScope(testRepoID)
		procDraft.EvidenceRefs = codec.NonNilSlice[string]{sdigID}
		procObj := model.ProcedureRevision{
			ProcedureID: procID,
			RevisionID:  procRev,
			Draft:       procDraft,
			CreatedAtUS: nowUS,
		}
		rawProc, err := codec.MarshalCanonical(procObj)
		if err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procRev.String(), ProcedureID: procID.String(), IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &repoStr,
			PublicationState: "active_stable", Title: procDraft.Title, Summary: procDraft.Summary,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(rawProc),
		}); err != nil {
			return err
		}

		atomDraft := model.AtomDraft{
			Kind:              model.AtomKindConstraint,
			EpistemicStatus:   model.EpistemicNotApplicable,
			Scope:             model.RepositoryScope(testRepoID),
			ApplicabilityExpr: model.ApplicabilityAlways(),
			ValidityInterval:  model.ValidityInterval{ValidFromUS: nowUS},
			Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			EvidenceRefs:      codec.NonNilSlice[string]{sdigID},
			Value: model.AtomValue{
				Subject:              "detail_proposal_atom",
				Predicate:            "requires",
				Text:                 "Reuse outer rx transaction for scope and digest lookup",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
		}
		atomProp := model.RevisionProposal{
			ProposalID:         atomPropID,
			ProposalRevisionID: atomPropRev,
			Operation:          model.ProposalOpCreate,
			TargetKind:         model.ProposalTargetAtom,
			Status:             model.ProposalStatusPending,
			Eligibility:        model.EligibilityManualRequired,
			CreatedAtUS:        nowUS,
			EvidenceRefs:       codec.NonNilSlice[string]{sdigID},
			SourceCohortRefs:   codec.NonNilSlice[string]{obsID},
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &atomDraft},
			},
		}
		atomProp.SourceCohortHash, _ = atomProp.RecomputeSourceCohortHash()
		atomProp.Fingerprint, _ = atomProp.RecomputeFingerprint()
		rawAtomProp, err := codec.MarshalCanonical(atomProp)
		if err != nil {
			return err
		}
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: atomPropRev.String(), ProposalID: atomPropID.String(), IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
			RepositoryID: &repoStr, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(rawAtomProp),
		}); err != nil {
			return err
		}

		procProp := model.RevisionProposal{
			ProposalID:         procPropID,
			ProposalRevisionID: procPropRev,
			Operation:          model.ProposalOpCreate,
			TargetKind:         model.ProposalTargetProcedure,
			Status:             model.ProposalStatusPending,
			Eligibility:        model.EligibilityManualRequired,
			CreatedAtUS:        nowUS,
			EvidenceRefs:       codec.NonNilSlice[string]{sdigID},
			SourceCohortRefs:   codec.NonNilSlice[string]{obsID},
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &procDraft},
			},
		}
		procProp.SourceCohortHash, _ = procProp.RecomputeSourceCohortHash()
		procProp.Fingerprint, _ = procProp.RecomputeFingerprint()
		rawProcProp, err := codec.MarshalCanonical(procProp)
		if err != nil {
			return err
		}
		return tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: procPropRev.String(), ProposalID: procPropID.String(), IsCurrent: true,
			TargetKind: "procedure", Operation: "create", Status: "pending", CreatedBy: "agent",
			RepositoryID: &repoStr, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(rawProcProp),
		})
	}); err != nil {
		t.Fatalf("seed detail concurrency fixtures: %v", err)
	}

	var frontier uint64
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		return nil
	}); err != nil {
		t.Fatalf("read frontier: %v", err)
	}

	return detailTestFixtures{
		frontier: strconv.FormatUint(frontier, 10),
		sdigID:   sdigID,
		epLabel:  epLabel,
		repoName: repoName,
		targets: []detailTestTarget{
			{name: "atom_revision", objKind: "atom_revision", ref: atomID.String(), rev: atomRev.String(), expectDigestLabel: true},
			{name: "procedure_revision", objKind: "procedure_revision", ref: procID.String(), rev: procRev.String(), expectDigestLabel: false},
			{name: "proposal_atom", objKind: "revision_proposal_revision", ref: atomPropID.String(), rev: atomPropRev.String(), expectDigestLabel: true},
			{name: "proposal_procedure", objKind: "revision_proposal_revision", ref: procPropID.String(), rev: procPropRev.String(), expectDigestLabel: false},
		},
	}
}

func sendDetailHTTPRequest(
	ctx context.Context,
	srv *Server,
	cookie *http.Cookie,
	csrf string,
	target detailTestTarget,
	frontier string,
) (int, map[string]any, string) {
	body := map[string]any{
		"kind":        "detail",
		"reference":   target.ref,
		"revision":    target.rev,
		"frontier":    frontier,
		"surface":     "explorer",
		"object_kind": target.objKind,
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/read", bytes.NewReader(raw)).WithContext(ctx)
	req.Host = "127.0.0.1:8765"
	req.Header.Set("Origin", "http://127.0.0.1:8765")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-EverTrace-Web", "1")
	req.Header.Set("X-EverTrace-CSRF", csrf)
	req.AddCookie(cookie)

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
	cookie, csrf := env.login()

	t.Run("burst_exceeds_reader_pool_cap", func(t *testing.T) {
		// Launch 12 concurrent requests (>= 6, exceeding the 4-reader pool cap) across
		// atom, procedure, and atom/procedure proposal detail objects.
		const concurrency = 12
		const rounds = 3
		for round := range rounds {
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
					code, decoded, raw := sendDetailHTTPRequest(reqCtx, env.srv, cookie, csrf, tgt, fx.frontier)
					results[idx] = result{idx: idx, target: tgt, code: code, resp: decoded, raw: raw}
				}(i, target)
			}
			close(start)
			wg.Wait()

			for _, r := range results {
				if r.code != http.StatusOK {
					t.Fatalf("round %d req %d (%s): expected HTTP 200, got %d body=%s",
						round, r.idx, r.target.name, r.code, r.raw)
				}
				htmlStr, _ := r.resp["html"].(string)
				assertNoTemplateMissingValue(t, r.target.name, htmlStr)
				if !strings.Contains(htmlStr, "仓库："+fx.repoName) {
					t.Fatalf("round %d req %d (%s): expected resolved repo scope %q in detail HTML",
						round, r.idx, r.target.name, "仓库："+fx.repoName)
				}
				if r.target.expectDigestLabel && !strings.Contains(htmlStr, fx.epLabel) {
					t.Fatalf("round %d req %d (%s): expected enriched source digest episode label %q in detail HTML",
						round, r.idx, r.target.name, fx.epLabel)
				}
				if !strings.Contains(htmlStr, fx.sdigID) {
					t.Fatalf("round %d req %d (%s): expected source digest ref %q in detail HTML",
						round, r.idx, r.target.name, fx.sdigID)
				}
			}
		}
	})

	t.Run("single_free_reader_permit_deterministic", func(t *testing.T) {
		// Hold 3 of the 4 reader pool permits so only 1 permit remains free.
		// Any nested WithReadTx inside handleReadObjectDetail deterministically
		// deadlocks waiting for a 5th permit until the request deadline (504).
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
		defer func() {
			close(release)
			holders.Wait()
		}()

		for _, target := range fx.targets {
			reqCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			code, decoded, raw := sendDetailHTTPRequest(reqCtx, env.srv, cookie, csrf, target, fx.frontier)
			cancel()
			if code != http.StatusOK {
				t.Fatalf("target %s with 1 free reader permit: expected HTTP 200 (no nested WithReadTx), got %d body=%s",
					target.name, code, raw)
			}
			htmlStr, _ := decoded["html"].(string)
			if !strings.Contains(htmlStr, "仓库："+fx.repoName) || !strings.Contains(htmlStr, fx.sdigID) ||
				(target.expectDigestLabel && !strings.Contains(htmlStr, fx.epLabel)) {
				t.Fatalf("target %s: missing resolved scope or enriched digest in HTML", target.name)
			}
		}
	})
}

func TestHandleReadObjectDetailConcurrentStoreCloseAndFenceContention(t *testing.T) {
	t.Run("concurrent_store_close_never_deadlocks", func(t *testing.T) {
		for round := range 4 {
			env := newTestEnv(t, nil)
			fx := seedDetailConcurrencyFixtures(t, env)
			cookie, csrf := env.login()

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
						code, _, _ := sendDetailHTTPRequest(reqCtx, env.srv, cookie, csrf, tgt, fx.frontier)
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
			go func() {
				wg.Wait()
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("round %d: deadlock between concurrent handleReadObjectDetail and store.Close()", round)
			}

			select {
			case err := <-closeErrCh:
				if err != nil {
					t.Fatalf("round %d: store.Close() error: %v", round, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("round %d: store.Close() deadlocked waiting on fence.Lock()", round)
			}

			for i, code := range codes {
				if code == 0 {
					t.Fatalf("round %d worker %d produced no HTTP response", round, i)
				}
			}
		}
	})

	t.Run("concurrent_write_fence_quiesce_never_deadlocks", func(t *testing.T) {
		env := newTestEnv(t, nil)
		fx := seedDetailConcurrencyFixtures(t, env)
		cookie, csrf := env.login()

		const workers = 8
		const reqsPerWorker = 10
		start := make(chan struct{})
		var reqWG sync.WaitGroup
		type failInfo struct {
			worker int
			iter   int
			target string
			code   int
			raw    string
		}
		failCh := make(chan failInfo, workers*reqsPerWorker)

		for i := range workers {
			reqWG.Add(1)
			go func(w int) {
				defer reqWG.Done()
				<-start
				for iter := range reqsPerWorker {
					tgt := fx.targets[(w+iter)%len(fx.targets)]
					reqCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					code, _, raw := sendDetailHTTPRequest(reqCtx, env.srv, cookie, csrf, tgt, fx.frontier)
					cancel()
					if code != http.StatusOK {
						failCh <- failInfo{worker: w, iter: iter, target: tgt.name, code: code, raw: raw}
					}
				}
			}(i)
		}

		// Contender acquires store.fence.Lock() repeatedly via QuiesceForBackup
		// while detail handlers run concurrently.
		fenceDone := make(chan struct{})
		go func() {
			defer close(fenceDone)
			<-start
			for range 3 {
				qCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, _ = env.store.QuiesceForBackup(qCtx, store.BackupOptions{SpaceReserveBytes: 1})
				cancel()
			}
		}()

		close(start)

		allDone := make(chan struct{})
		go func() {
			reqWG.Wait()
			<-fenceDone
			close(allDone)
		}()

		select {
		case <-allDone:
		case <-time.After(10 * time.Second):
			t.Fatalf("deadlock between concurrent handleReadObjectDetail and write-fence contender (QuiesceForBackup)")
		}

		close(failCh)
		for f := range failCh {
			t.Fatalf("worker %d iter %d (%s): expected HTTP 200 under write-fence contention, got %d body=%s",
				f.worker, f.iter, f.target, f.code, f.raw)
		}
	})
}
