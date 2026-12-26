package dream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newTestObsID(seed string) model.SourceObservationID {
	return model.SourceObservationID("obs:" + sha256Hex("obs:"+seed))
}

func newTestReceiptID(seed string) model.SourceReceiptID {
	return model.SourceReceiptID("src:" + sha256Hex("src:"+seed))
}

func strRef(s string) *string { return &s }

func refinedAtom(kind model.AtomKind, subject, predicate, text string) *llm.DeepDreamRefinedAtom {
	return &llm.DeepDreamRefinedAtom{
		AtomKind: kind,
		Value:    llm.ProviderAtomValue{Subject: subject, Predicate: predicate, Text: text},
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t.UTC()} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) NowUS() int64 { return c.Now().UnixMicro() }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}
func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	c.mu.Unlock()
}

type fakeForgettingBridge struct {
	mu           sync.Mutex
	dormant      map[string]struct{}
	commitCalls  int
	lastOutcome  ExecOutcome
	lastCommitUS int64
}

func (b *fakeForgettingBridge) DormantIDs(_ context.Context) (map[string]struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make(map[string]struct{}, len(b.dormant))
	for k := range b.dormant {
		cp[k] = struct{}{}
	}
	return cp, nil
}

func (b *fakeForgettingBridge) OnDreamCommitted(_ context.Context, outcome ExecOutcome, nowUS int64) error {
	b.mu.Lock()
	b.commitCalls++
	b.lastOutcome = outcome
	b.lastCommitUS = nowUS
	b.mu.Unlock()
	return nil
}

type fakeSemanticClient struct {
	llm.SemanticClient
	mu            sync.Mutex
	cleanupInputs []llm.DeepDreamCleanupInput
	activeInputs  []llm.DeepDreamActiveInput
	onCleanup     func(context.Context, llm.DeepDreamCleanupInput, llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error)
	onActive      func(context.Context, llm.DeepDreamActiveInput, llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error)
}

var _ llm.SemanticClient = (*fakeSemanticClient)(nil)

func (f *fakeSemanticClient) CleanupDeepDream(
	ctx context.Context, in llm.DeepDreamCleanupInput, admit llm.AdmissionFunc,
) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.DeepDreamCleanupOutput{}, llm.Usage{}, err
		}
	}
	f.mu.Lock()
	f.cleanupInputs = append(f.cleanupInputs, in)
	fn := f.onCleanup
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, in, admit)
	}
	return llm.DeepDreamCleanupOutput{}, llm.Usage{InputTokens: 200, OutputTokens: 60, Calls: 1, WallTimeUS: 10_000}, nil
}

func (f *fakeSemanticClient) InspectDeepDreamActive(
	ctx context.Context, in llm.DeepDreamActiveInput, admit llm.AdmissionFunc,
) (llm.DeepDreamActiveOutput, llm.Usage, error) {
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.DeepDreamActiveOutput{}, llm.Usage{}, err
		}
	}
	f.mu.Lock()
	f.activeInputs = append(f.activeInputs, in)
	fn := f.onActive
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, in, admit)
	}
	return llm.DeepDreamActiveOutput{}, llm.Usage{InputTokens: 250, OutputTokens: 80, Calls: 1, WallTimeUS: 12_000}, nil
}

func (f *fakeSemanticClient) CleanupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cleanupInputs)
}
func (f *fakeSemanticClient) ActiveCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.activeInputs)
}
func (f *fakeSemanticClient) LastCleanupInput() llm.DeepDreamCleanupInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cleanupInputs[len(f.cleanupInputs)-1]
}
func (f *fakeSemanticClient) LastActiveInput() llm.DeepDreamActiveInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.activeInputs[len(f.activeInputs)-1]
}
func (f *fakeSemanticClient) CooldownRemaining(string) time.Duration { return 0 }
func (f *fakeSemanticClient) ResetCircuitForReload(...string)        {}
func (f *fakeSemanticClient) SetMaxConcurrency(uint8)                {}

type dreamHarness struct {
	t       *testing.T
	dataDir string
	st      *store.Store
	clk     *fakeClock
	quota   *llm.FileQuotaLedger
	client  *fakeSemanticClient
	svc     *Service
	cfg     config.Config
	cfgHash [32]byte
	repoID  model.RepositoryID
	wtID    model.WorktreeID
	seqGen  int64
}

func newDreamHarness(t *testing.T, opts ...func(*Options)) *dreamHarness {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	clk := newFakeClock(time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC))
	st, err := store.Open(dataDir, store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	quota, err := llm.NewQuotaLedger(dataDir, llm.WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("llm.NewQuotaLedger: %v", err)
	}

	client := &fakeSemanticClient{}
	svcOpts := Options{Clock: clk, Quota: quota}
	for _, fn := range opts {
		fn(&svcOpts)
	}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled, cfg.Llm.Model = true, "test-model-v1"
	cfg.Llm.DailyCallBudget, cfg.Llm.DailyInputTokenBudget, cfg.Llm.DailyOutputTokenBudget = 20, 500_000, 100_000
	cfg.Dreaming.DeepEnabled, cfg.Dreaming.DeepAutoAcceptDescriptive = true, true
	cfg.Dreaming.DeepMaxClustersPerRun, cfg.Dreaming.DeepMinDelta = 8, 1

	var cfgHash [32]byte
	cfgHash[0], cfgHash[31] = 0x42, 0x99
	h := &dreamHarness{
		t: t, dataDir: dataDir, st: st, clk: clk, quota: quota, client: client,
		svc: NewService(st, client, svcOpts), cfg: cfg, cfgHash: cfgHash,
		repoID: model.NewRepositoryID(), wtID: model.NewWorktreeID(),
	}
	h.seedRepository(h.repoID, "/workspace/evertrace-demo", false, false)
	return h
}

func (h *dreamHarness) repoScope() model.Scope { return model.RepositoryScope(h.repoID) }

func (h *dreamHarness) seedRepository(repoID model.RepositoryID, repoPath string, userDisabled, trustRevoked bool) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID: repoID.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 100, CurrentPath: repoPath,
			UserDisabled: userDisabled, TrustRevoked: trustRevoked, RecordedAtUS: h.clk.NowUS(), PayloadJSON: "{}",
		})
	}); err != nil {
		h.t.Fatalf("seedRepository: %v", err)
	}
}

func (h *dreamHarness) seedWorktreeRow(wtID model.WorktreeID, repoID model.RepositoryID) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtID.String(), WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoID.String(), Kind: "main", Lifecycle: "active", RecordedAtUS: h.clk.NowUS(), PayloadJSON: "{}",
		})
	}); err != nil {
		h.t.Fatalf("seedWorktreeRow: %v", err)
	}
}

func (h *dreamHarness) seedScopePurge(repoID model.RepositoryID, gen int64) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return sqlite.Exec(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, ?, 0, ?, 100, 1, '{}')`,
			repoID.String(), gen, fmt.Sprintf("purge-%d", gen),
		)
	}); err != nil {
		h.t.Fatalf("seedScopePurge: %v", err)
	}
}

func (h *dreamHarness) seedSuppressionHash(refHash, targetKind, targetID string) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return sqlite.Exec(tx.Conn(),
			`INSERT OR IGNORE INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, ?, ?)`,
			refHash, targetKind, targetID,
		)
	}); err != nil {
		h.t.Fatalf("seedSuppressionHash: %v", err)
	}
}

func (h *dreamHarness) seedPendingObjectDeletion(targetKind, targetID, revID string, gen int64) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return sqlite.Exec(tx.Conn(), `
			INSERT INTO object_deletions (
				target_kind, target_id, phase, deletion_generation, purge_job_id,
				semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
				source_derivation_guard_hash, exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
			) VALUES (?, ?, 'pending', ?, ?, 'sk', 'cp', 'sc', 'sd', ?, 100, 1, '{}')`,
			targetKind, targetID, gen, fmt.Sprintf("pj-%d", gen), fmt.Sprintf(`[%q]`, revID),
		)
	}); err != nil {
		h.t.Fatalf("seedPendingObjectDeletion: %v", err)
	}
}

func (h *dreamHarness) forgetAtom(atom model.Atom, draft model.AtomDraft, cohort, supHashes []string, at int64) {
	h.t.Helper()
	guards, err := model.DeriveAtomDeletionGuards(atom.AtomID, draft.Kind, draft.Value, draft.Scope, cohort)
	if err != nil {
		h.t.Fatalf("DeriveAtomDeletionGuards: %v", err)
	}
	if _, err := h.st.ForgetObject(context.Background(), store.ForgetObjectRequest{
		TargetKind: "atom", TargetID: atom.AtomID.String(), Guards: guards,
		ExactRevisionIDs: []string{atom.RevisionID.String()}, CandidateSuppressionRefHashes: supHashes, RecordedAtUS: at,
	}); err != nil {
		h.t.Fatalf("ForgetObject: %v", err)
	}
}

func (h *dreamHarness) seedSessionState(
	sourceKey, sessionID, sourceInstID, bodyState string, accessDecision *string, resRepo *model.RepositoryID,
) {
	h.t.Helper()
	var instPtr, repoPtr *string
	if sourceInstID != "" {
		instPtr = &sourceInstID
	}
	if resRepo != nil {
		s := resRepo.String()
		repoPtr = &s
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSession(store.Session{
			SourceKey: sourceKey, SessionID: sessionID, SourceInstanceID: instPtr, Revision: 1,
			SourcePath: "/tmp/" + sessionID + ".jsonl", SourceFormat: "codex", SourceRevision: "rev-1",
			SourceFingerprint: "fp-" + sourceKey, MetadataState: "indexed", BodyState: bodyState,
			AccessDecision: accessDecision, WorkspaceResolutionKind: "resolved", ResolvedRepositoryID: repoPtr,
			UpdatedAtUS: h.clk.NowUS(), MetadataJSON: "{}",
		})
	}); err != nil {
		h.t.Fatalf("seedSessionState: %v", err)
	}
}

type seededObs struct {
	ObsID              model.SourceObservationID
	ReceiptID          model.SourceReceiptID
	SessionRef         string
	SuppressionRefHash string
}

func (h *dreamHarness) seedObservationFull(
	repoID *model.RepositoryID, wtID *model.WorktreeID, sessionRef, instID string,
	text *string, eventTimeUS int64, role model.SourceRole, trust model.ContentTrust, suppressionHash string,
) seededObs {
	h.t.Helper()
	h.seqGen++
	tag := fmt.Sprintf("%s:%s:%d", sessionRef, instID, h.seqGen)
	if text != nil {
		tag += ":" + *text
	}
	obsID, recID := newTestObsID(tag), newTestReceiptID(tag)
	var repoStr, wtStr, supPtr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
	}
	if suppressionHash != "" {
		supPtr = &suppressionHash
	}
	obsPayload, _ := json.Marshal(map[string]any{"source_role": role, "content_trust": trust})
	var protLen int64
	if text != nil {
		protLen = int64(len(*text))
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsID.String(), SourceReceiptID: recID.String(), SourceInstanceID: instID,
			SourceRevision: "rev-1", SourceRecordIdentity: fmt.Sprintf("rec-%d", h.seqGen), SourceSessionRef: sessionRef,
			SourceKind: "session_message", ObservationRole: string(role), ArchiveMode: "exact",
			SourceSequence: h.seqGen, CasRef: fmt.Sprintf("cas-%d", h.seqGen), ProtectedLength: protLen, OriginalLength: protLen,
			EventTimeUS: eventTimeUS, RecordedAtUS: eventTimeUS, RepositoryID: repoStr, WorktreeID: wtStr,
			SurfaceText: text, SuppressionRefHash: supPtr, ReceiptJSON: "{}", ObservationJSON: string(obsPayload),
		})
	}); err != nil {
		h.t.Fatalf("seedObservationFull: %v", err)
	}
	return seededObs{ObsID: obsID, ReceiptID: recID, SessionRef: sessionRef, SuppressionRefHash: suppressionHash}
}

func (h *dreamHarness) seedObservation(
	repoID model.RepositoryID, sessionRef, text string, eventTimeUS int64,
	role model.SourceRole, trust model.ContentTrust, suppressionHash string,
) seededObs {
	h.t.Helper()
	return h.seedObservationFull(&repoID, nil, sessionRef, "inst-"+sessionRef, &text, eventTimeUS, role, trust, suppressionHash)
}

func (h *dreamHarness) seedObservationOpts(
	repoID *model.RepositoryID, wtID *model.WorktreeID, sessionRef, instID string,
	text *string, eventTimeUS int64, suppressionHash string,
) seededObs {
	h.t.Helper()
	return h.seedObservationFull(repoID, wtID, sessionRef, instID, text, eventTimeUS, model.SourceRoleTool, model.ContentTrustObserved, suppressionHash)
}

func (h *dreamHarness) seedDigest(
	repoID model.RepositoryID, keyInsight, approach string, directRefs []string,
	createdAtUS int64, status model.SemanticDigestStatus,
) model.SemanticDigest {
	h.t.Helper()
	score, toWM := uint8(80), uint64(10)
	epID, epRev, taskID := model.NewWorkEpisodeID(), model.NewRevisionID(), model.NewTaskID()
	d := model.SemanticDigest{
		SemanticDigestID: model.NewSemanticDigestID(), EpisodeID: &epID, EpisodeRevisionID: &epRev,
		TaskID: &taskID, RepositoryID: &repoID, FromWatermark: 1, ToWatermark: toWM,
		EpisodeSourceWatermark: &toWM, EpisodeConfirmationWatermark: &toWM,
		Trigger: model.DigestTriggerEpisodeFinal, SelectedDirectRefs: sortedUniqueStrings(directRefs),
		Application: model.SemanticDigestApplication{
			ProgressDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			FailedRoutes:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:     codec.NonNilSlice[model.SemanticOmission]{},
			Candidates:    codec.NonNilSlice[model.SemanticCandidate]{},
			Completeness:  model.CompletenessComplete, Approach: &approach, KeyInsight: &keyInsight, OutcomeScore: &score,
		},
		ModelID: "test-model-v1", SchemaVersion: model.SingleHopSchemaVersion,
		AlgorithmRevision: "semantic_synthesis_v1", EffectiveConfigHash: h.cfgHash, Status: status, CreatedAtUS: createdAtUS,
	}
	fp, err := d.RecomputeJobFingerprint()
	if err != nil {
		h.t.Fatalf("digest fingerprint: %v", err)
	}
	d.JobFingerprint = fp
	if err := d.Validate(); err != nil {
		h.t.Fatalf("digest validate: %v", err)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		h.t.Fatalf("digest marshal: %v", err)
	}
	epIDStr, ridStr, taskStr := epID.String(), repoID.String(), taskID.String()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: d.SemanticDigestID.String(), EpisodeID: &epIDStr, Status: string(d.Status),
			TriggerKind: string(d.Trigger), FromWatermark: int64(d.FromWatermark), ToWatermark: int64(d.ToWatermark),
			RepositoryID: &ridStr, TaskID: &taskStr, CreatedAtUS: createdAtUS,
			OccurredAtUS: createdAtUS, IngestedAtUS: createdAtUS, PayloadJSON: string(raw),
		})
	}); err != nil {
		h.t.Fatalf("seedDigest: %v", err)
	}
	return d
}

func makeAtomDraft(
	kind model.AtomKind, epistemic model.EpistemicStatus, scope model.Scope,
	subject, predicate, text string, obsRefs []model.SourceObservationID, evidenceRefs []string,
) model.AtomDraft {
	obs := slices.Clone(obsRefs)
	slices.Sort(obs)
	obs = slices.Compact(obs)
	if obs == nil {
		obs = []model.SourceObservationID{}
	}
	return model.AtomDraft{
		Kind: kind, EpistemicStatus: epistemic,
		Value: model.AtomValue{Subject: subject, Predicate: predicate, Text: text}, Scope: scope,
		ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: 0},
		Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID](obs), EvidenceRefs: sortedUniqueStrings(evidenceRefs),
		SupersedesRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, SupportsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func makeProcedureDraft(
	scope model.Scope, title, summary string, triggers, steps, verify, evidenceRefs []string,
) model.ProcedureDraft {
	return model.ProcedureDraft{
		Scope: scope, Title: title, Summary: summary, Kind: model.ProcedureKindWorkflow, ConditionIRVersion: 1,
		When: model.ProcedureWhen{
			Goals: codec.NonNilSlice[string](triggers), Targets: codec.NonNilSlice[string]{"repo"},
			Signals: codec.NonNilSlice[string](triggers), Stage: "implement",
			Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		ApplicabilityExpr: model.ConstraintExists(model.FieldPhaseKind),
		AvoidExpr:         model.ConstraintExists(model.FieldPhase),
		CompletionExpr:    model.ConstraintExists(model.FieldVerifierState),
		Actions: model.ProcedureActions{
			Stages: codec.NonNilSlice[string](steps), Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"completed cleanly"}, Abort: codec.NonNilSlice[string]{"abort on error"},
			Verify: codec.NonNilSlice[string](verify),
		},
		Pitfalls: codec.NonNilSlice[string]{}, EvidenceRefs: sortedUniqueStrings(evidenceRefs),
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func (h *dreamHarness) sealAndUpsertProposal(p model.RevisionProposal) model.RevisionProposal {
	h.t.Helper()
	if err := p.Seal(); err != nil {
		h.t.Fatalf("proposal Seal: %v", err)
	}
	if err := p.Validate(); err != nil {
		h.t.Fatalf("proposal Validate: %v", err)
	}
	h.upsertProposal(p)
	return p
}

func (h *dreamHarness) seedAtomProposal(
	draft model.AtomDraft, createdBy model.ProposalCreatedBy, status model.ProposalStatus,
	evidenceRefs, cohortRefs []string, createdAtUS int64,
) model.RevisionProposal {
	h.t.Helper()
	d := draft
	p := h.sealAndUpsertProposal(model.RevisionProposal{
		ProposalID: model.NewRevisionProposalID(), ProposalRevisionID: model.NewRevisionID(),
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
		},
		EvidenceRefs: sortedUniqueStrings(evidenceRefs), SourceCohortRefs: sortedUniqueStrings(cohortRefs),
		Eligibility: model.EligibilityManualRequired, Status: model.ProposalStatusPending,
		WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{}, CreatedBy: createdBy, CreatedAtUS: createdAtUS,
	})
	if status == model.ProposalStatusDeferred {
		parent, revAt := p.ProposalRevisionID, createdAtUS+100
		def := p
		def.ProposalRevisionID, def.ParentProposalRevisionID = model.NewRevisionID(), &parent
		def.Status = model.ProposalStatusDeferred
		def.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
		r := "deep_dream_v1:wait for recurrence"
		if createdBy == model.ProposalCreatedByUser {
			r = "manual_review:wait for confirmation"
		}
		def.ReviewReason, def.ReviewedAtUS, def.CreatedAtUS = &r, &revAt, revAt
		if err := p.ValidateSuccessor(def); err != nil {
			h.t.Fatalf("deferred successor validate: %v", err)
		}
		h.upsertProposal(def)
		return def
	}
	return p
}

func (h *dreamHarness) seedProcedureProposal(
	draft model.ProcedureDraft, createdBy model.ProposalCreatedBy, evidenceRefs, cohortRefs []string, createdAtUS int64,
) model.RevisionProposal {
	h.t.Helper()
	d := draft
	return h.sealAndUpsertProposal(model.RevisionProposal{
		ProposalID: model.NewRevisionProposalID(), ProposalRevisionID: model.NewRevisionID(),
		TargetKind: model.ProposalTargetProcedure, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
		},
		EvidenceRefs: sortedUniqueStrings(evidenceRefs), SourceCohortRefs: sortedUniqueStrings(cohortRefs),
		Eligibility: model.EligibilityManualRequired, Status: model.ProposalStatusPending,
		WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{}, CreatedBy: createdBy, CreatedAtUS: createdAtUS,
	})
}

func (h *dreamHarness) seedAtomReplaceProposal(
	target model.Atom, draft model.AtomDraft, evidenceRefs, cohortRefs []string, createdAtUS int64,
) model.RevisionProposal {
	h.t.Helper()
	d := draft
	tid := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: target.AtomID}
	baseRev := target.RevisionID
	return h.sealAndUpsertProposal(model.RevisionProposal{
		ProposalID: model.NewRevisionProposalID(), ProposalRevisionID: model.NewRevisionID(),
		TargetKind: model.ProposalTargetAtom, TargetID: &tid, BaseRevisionID: &baseRev, Operation: model.ProposalOpReplace,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpReplace, Draft: &d},
		},
		EvidenceRefs: sortedUniqueStrings(evidenceRefs), SourceCohortRefs: sortedUniqueStrings(cohortRefs),
		Eligibility: model.EligibilityManualRequired, Status: model.ProposalStatusPending,
		WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{}, CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: createdAtUS,
	})
}

func (h *dreamHarness) upsertProposal(p model.RevisionProposal) {
	h.t.Helper()
	row, err := store.ProposalRowFromModel(p, nil, true, p.CreatedAtUS)
	if err != nil {
		h.t.Fatalf("ProposalRowFromModel: %v", err)
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertProposal(row) }); err != nil {
		h.t.Fatalf("UpsertProposal: %v", err)
	}
}

func (h *dreamHarness) seedActiveAtom(draft model.AtomDraft, authority model.AtomAuthority, createdAtUS int64) model.Atom {
	h.t.Helper()
	atom := model.Atom{
		AtomID: model.NewAtomID(), RevisionID: model.NewRevisionID(), Kind: draft.Kind,
		EpistemicStatus: draft.EpistemicStatus, LifecycleStatus: model.AtomLifecycleActive, Authority: authority,
		Value: draft.Value, Scope: draft.Scope, ConditionIRVersion: 1, ApplicabilityExpr: draft.ApplicabilityExpr,
		ValidityInterval: draft.ValidityInterval, Provenance: draft.Provenance,
		SourceObservationRefs: draft.SourceObservationRefs, EvidenceRefs: draft.EvidenceRefs,
		SupersedesRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, SupportsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, CreatedAtUS: createdAtUS,
	}
	row, err := store.AtomRowFromModel(atom, true, createdAtUS)
	if err != nil {
		h.t.Fatalf("AtomRowFromModel: %v", err)
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertAtom(row) }); err != nil {
		h.t.Fatalf("UpsertAtom: %v", err)
	}
	return atom
}

func (h *dreamHarness) seedActiveProcedure(
	draft model.ProcedureDraft, pub model.ProcedurePublicationState, createdAtUS int64,
) model.ProcedureRevision {
	h.t.Helper()
	proc := model.ProcedureRevision{
		ProcedureID: model.NewProcedureID(), RevisionID: model.NewRevisionID(),
		RevisionGeneration: 1, Draft: draft, CreatedAtUS: createdAtUS,
	}
	raw, err := json.Marshal(proc)
	if err != nil {
		h.t.Fatalf("marshal proc: %v", err)
	}
	var repoID, wtID *string
	if rid, wid, ok := scopeRepoAndWorktree(draft.Scope); ok {
		r := rid.String()
		repoID = &r
		if wid != nil {
			w := wid.String()
			wtID = &w
		}
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: proc.RevisionID.String(), ProcedureID: proc.ProcedureID.String(), IsCurrent: true,
			ScopeKind: string(draft.Scope.Kind), RepositoryID: repoID, WorktreeID: wtID, PublicationState: string(pub),
			Title: draft.Title, Summary: draft.Summary, CreatedAtUS: createdAtUS,
			OccurredAtUS: createdAtUS, IngestedAtUS: createdAtUS, PayloadJSON: string(raw),
		})
	}); err != nil {
		h.t.Fatalf("UpsertProcedure: %v", err)
	}
	return proc
}

func (h *dreamHarness) leaseJob(job store.Job) store.Job {
	h.t.Helper()
	leaseUntil := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
	job.State, job.LeaseUntilUS, job.OccurredAtUS = "leased", &leaseUntil, h.clk.NowUS()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		h.t.Fatalf("leaseJob: %v", err)
	}
	return job
}

func (h *dreamHarness) makeManualLeasedJob(repoID model.RepositoryID) store.Job {
	h.t.Helper()
	outcome, err := h.svc.TriggerManual(context.Background(), &repoID, model.NewRequestID(), h.cfg, h.cfgHash)
	if err != nil || outcome.Status != TriggerQueued || len(outcome.Jobs) != 1 {
		h.t.Fatalf("TriggerManual: status=%s jobs=%d err=%v", outcome.Status, len(outcome.Jobs), err)
	}
	return h.leaseJob(outcome.Jobs[0])
}

func (h *dreamHarness) loadSnap() *repoSnapshot {
	h.t.Helper()
	var snap *repoSnapshot
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		snap, err = loadRepoSnapshot(context.Background(), rx, h.repoID, nil)
		return err
	}); err != nil {
		h.t.Fatalf("loadRepoSnapshot: %v", err)
	}
	return snap
}

func (h *dreamHarness) keepAllCleanup(autoAccept bool) {
	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		decs := make([]llm.DeepDreamCleanupDecision, len(in.Proposals))
		for i, p := range in.Proposals {
			decs[i] = llm.DeepDreamCleanupDecision{
				ProposalID: p.ProposalID, Action: llm.DreamCleanupKeep, AutoAcceptRecommended: autoAccept,
			}
		}
		return llm.DeepDreamCleanupOutput{Decisions: decs}, llm.Usage{InputTokens: 120, OutputTokens: 40, Calls: 1}, nil
	}
}

func (h *dreamHarness) currentProposal(propID model.RevisionProposalID) model.RevisionProposal {
	h.t.Helper()
	var out model.RevisionProposal
	var found bool
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, propID.String())
		if stmt.Step() {
			found = true
			return json.Unmarshal([]byte(stmt.ColumnText(0)), &out)
		}
		return stmt.Err()
	}); err != nil || !found {
		h.t.Fatalf("currentProposal(%s): found=%v err=%v", propID, found, err)
	}
	return out
}

func (h *dreamHarness) allCurrentProposals() []model.RevisionProposal {
	h.t.Helper()
	var out []model.RevisionProposal
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM proposals WHERE is_current = 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for stmt.Step() {
			var p model.RevisionProposal
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return stmt.Err()
	}); err != nil {
		h.t.Fatalf("allCurrentProposals: %v", err)
	}
	return out
}

func (h *dreamHarness) allCurrentAtoms() []model.Atom {
	h.t.Helper()
	var out []model.Atom
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM atoms WHERE is_current = 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for stmt.Step() {
			var a model.Atom
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &a); err != nil {
				return err
			}
			out = append(out, a)
		}
		return stmt.Err()
	}); err != nil {
		h.t.Fatalf("allCurrentAtoms: %v", err)
	}
	return out
}

func (h *dreamHarness) countNegativePairs() int {
	h.t.Helper()
	var cnt int
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM deep_dream_negative_pairs`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if stmt.Step() {
			cnt = int(stmt.ColumnInt64(0))
		}
		return stmt.Err()
	}); err != nil {
		h.t.Fatalf("countNegativePairs: %v", err)
	}
	return cnt
}

func (h *dreamHarness) proposalAudit(propID model.RevisionProposalID) (store.ProposalAudit, bool) {
	h.t.Helper()
	var out store.ProposalAudit
	var ok bool
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		a, err := rx.GetProposalAudit(propID.String())
		if err == store.ErrNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		out, ok = *a, true
		return nil
	}); err != nil {
		h.t.Fatalf("proposalAudit: %v", err)
	}
	return out, ok
}
