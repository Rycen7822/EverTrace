package extract

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"evertrace/internal/vector"
	"github.com/ncruces/go-sqlite3"
)

const (
	// Kind is the canonical durable job kind for Stage 3 atom extraction & reconciliation.
	Kind = llm.JobKindAssetExtraction

	// Priority is the scheduler priority for asset_extraction_v1 jobs (lower = higher priority).
	Priority int64 = 2

	MaxJobBytes              uint64 = 128 * 1024
	MaxInputTokens           uint64 = 16_384
	MaxOutputTokens          uint64 = 4_096
	ReconcileMaxOutputTokens uint64 = 1_536
	MaxCalls                 uint32 = 2
	MaxAtomsPerEpisode              = 2
	MaxPrimaryTargets               = 16
	AdmissionChunkSize              = 64
	SemanticSearchTopK              = 16
	SemanticSearchTimeoutCap        = 6 * time.Second
)

var (
	// ErrBaseConflict signals a retryable failure (stale target, concurrency conflict,
	// or retryable LLM/admission error) that MUST abort proposal writes to prevent duplicates.
	ErrBaseConflict = errors.New("extract: base conflict or retryable failure")

	// ErrInvalidInput signals a non-retryable schema, validation, or configuration failure.
	ErrInvalidInput = errors.New("extract: invalid input or schema failure")

	errDecodeJSON = errors.New("extract: decode payload_json")
)

// RefsAdmissionFunc validates a bounded chunk (<= 64) of source refs prior to/after LLM calls.
type RefsAdmissionFunc func(ctx context.Context, refs []string) error

// CorroboratedProposal identifies a pending proposal revised in-place by reconciliation.
type CorroboratedProposal struct {
	ProposalID model.RevisionProposalID
	RevisionID model.RevisionID
}

// Outcome summarizes a completed asset_extraction_v1 or procedure_distillation_v1 execution.
type Outcome struct {
	Usage                 llm.Usage
	CreatedProposals      int
	CorroboratedAtoms     []model.AtomID
	CorroboratedProposals []CorroboratedProposal
	ResultRef             string
}

type jobTerminalAudit struct {
	Outcome   string  `json:"outcome"`
	Reason    string  `json:"reason"`
	ResultRef *string `json:"result_ref,omitempty"`
}

// DigestBaseEligible checks the shared baseline eligibility for both Stage 3 (extract)
// and Stage 4 (distill): an LlmEnriched non-source digest on a Closed repository-scoped
// WorkEpisode with at least one selected direct reference.
func DigestBaseEligible(digest model.SemanticDigest, episode model.WorkEpisode) bool {
	return digest.Status == model.DigestStatusLLMEnriched &&
		digest.SourceTarget == nil &&
		episode.LifecycleStatus == model.EpisodeClosed &&
		episode.RepositoryInstanceID != nil &&
		len(digest.SelectedDirectRefs) > 0
}

// DigestHasDistillationSignal is the decoupled signal-and-content gate used by
// procedure_distillation_v1 (and legacy v1 asset extraction).
//
// CRITICAL (Commit 24281f95): This predicate MUST remain strictly decoupled from
// DigestEligibleForAtomReconcile so v2+ single-hop digests that emitted zero Atom
// candidates still feed cross-episode procedure distillation whenever they carry
// exploration, user-correction, or structured decision/failed-route signals.
func DigestHasDistillationSignal(digest model.SemanticDigest, episode model.WorkEpisode) bool {
	if !DigestBaseEligible(digest, episode) {
		return false
	}
	app := digest.Application
	var hasSignal bool
	switch {
	case app.HasExploration != nil && app.HasUserCorrection != nil:
		hasSignal = *app.HasExploration || *app.HasUserCorrection
	case app.HasExploration != nil:
		hasSignal = *app.HasExploration
	case app.HasUserCorrection != nil:
		hasSignal = *app.HasUserCorrection
	default:
		hasSignal = len(app.FailedRoutes) > 0 || len(app.DecisionDelta) > 0
	}
	if !hasSignal {
		return false
	}
	return nonEmptyPtr(app.Approach) ||
		nonEmptyPtr(app.KeyInsight) ||
		len(app.DecisionDelta) > 0 ||
		len(app.FailedRoutes) > 0 ||
		len(app.ResolvedItems) > 0
}

func isAtomCreateCandidate(cand model.SemanticCandidate) bool {
	return cand.Kind == model.CandidateKindAtomProposal &&
		cand.AtomPayload != nil &&
		cand.AtomPayload.Operation == model.ProposalOpCreate &&
		cand.AtomPayload.Draft != nil
}

// DigestEligibleForAtomReconcile gates asset_extraction_v1.
// For single-hop v2+ digests, requires emitted AtomProposal::Create candidates
// (skipping extraction LLM calls completely and feeding reconciliation directly).
// Legacy v1 digests fall back to DigestHasDistillationSignal.
func DigestEligibleForAtomReconcile(digest model.SemanticDigest, episode model.WorkEpisode) bool {
	if digest.SchemaVersion >= model.SingleHopSchemaVersion {
		if !DigestBaseEligible(digest, episode) {
			return false
		}
		return slices.ContainsFunc(digest.Application.Candidates, isAtomCreateCandidate)
	}
	return DigestHasDistillationSignal(digest, episode)
}

func nonEmptyPtr(s *string) bool {
	return s != nil && strings.TrimSpace(*s) != ""
}

// CappedWallTimeMs computes the positive millisecond wall-time budget bounded by
// llm.timeout, caller maxWallTime, and llm.daily_wall_time_budget.
func CappedWallTimeMs(cfg config.LlmConfig, maxWallTime time.Duration) (uint64, error) {
	timeoutMs := satMulU64(cfg.Timeout.Seconds(), 1_000)
	dailyMs := satMulU64(cfg.DailyWallTimeBudget.Seconds(), 1_000)
	var maxWallMs uint64
	if maxWallTime > 0 {
		maxWallMs = uint64(maxWallTime / time.Millisecond)
	}
	ms := min(timeoutMs, min(maxWallMs, dailyMs))
	if ms == 0 {
		return 0, ErrInvalidInput
	}
	return ms, nil
}

// JobBudget builds the durable job budget for asset_extraction_v1.
func JobBudget(cfg config.LlmConfig, maxWallTime time.Duration) (llm.JobBudget, error) {
	maxWallMs, err := CappedWallTimeMs(cfg, maxWallTime)
	if err != nil {
		return llm.JobBudget{}, err
	}
	maxItems := uint32(1)
	maxBytes := MaxJobBytes
	maxIn := clampU64(cfg.DailyInputTokenBudget, 1, MaxInputTokens)
	maxOut := clampU64(cfg.DailyOutputTokenBudget, 1, MaxOutputTokens)
	maxCalls := MaxCalls
	return llm.JobBudget{
		MaxItems:        &maxItems,
		MaxBytes:        &maxBytes,
		MaxInputTokens:  &maxIn,
		MaxOutputTokens: &maxOut,
		MaxCalls:        &maxCalls,
		MaxWallTimeMs:   maxWallMs,
	}, nil
}

// IdempotencyKey builds the canonical asset_extraction_v1 idempotency key.
func IdempotencyKey(digestID model.SemanticDigestID) string {
	return Kind + ":" + digestID.String()
}

// ParseDigestID extracts the target SemanticDigestID from an asset_extraction_v1 job.
func ParseDigestID(job store.Job) (model.SemanticDigestID, bool) {
	tail, ok := strings.CutPrefix(job.IdempotencyKey, Kind+":")
	if !ok {
		return "", false
	}
	id, err := model.ParseSemanticDigestID(tail)
	if err != nil {
		return "", false
	}
	return id, true
}

// CheckRefsChunked runs admit over refs in chunks of AdmissionChunkSize (64).
func CheckRefsChunked(ctx context.Context, refs []string, admit RefsAdmissionFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if admit == nil || len(refs) == 0 {
		return nil
	}
	for start := 0; start < len(refs); start += AdmissionChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(start+AdmissionChunkSize, len(refs))
		chunk := slices.Clone(refs[start:end])
		if err := admit(ctx, chunk); err != nil {
			return err
		}
	}
	return nil
}

// SanitizeSingleLine replaces control runes with spaces, collapses whitespace,
// and truncates UTF-8 safely to <= maxBytes.
func SanitizeSingleLine(raw string, maxBytes int) string {
	if maxBytes <= 0 || raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if unicode.IsControl(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	compact := strings.Join(strings.Fields(b.String()), " ")
	if len(compact) <= maxBytes {
		return compact
	}
	end := floorUTF8Boundary(compact, maxBytes)
	return strings.TrimRightFunc(compact[:end], unicode.IsSpace)
}

func floorUTF8Boundary(s string, maxBytes int) int {
	if maxBytes >= len(s) {
		return len(s)
	}
	if maxBytes <= 0 {
		return 0
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}

// NormalizeAtomValue sanitizes single-line fields and sorts/dedups qualifiers.
func NormalizeAtomValue(v *model.AtomValue) {
	v.Text = SanitizeSingleLine(v.Text, model.MaxAtomValueTextBytes)
	v.Subject = SanitizeSingleLine(v.Subject, model.MaxAtomShortTextBytes)
	v.Predicate = SanitizeSingleLine(v.Predicate, model.MaxAtomShortTextBytes)
	if v.Object != nil {
		clean := SanitizeSingleLine(*v.Object, model.MaxAtomShortTextBytes)
		if clean == "" {
			v.Object = nil
		} else {
			v.Object = &clean
		}
	}
	quals := make(codec.NonNilSlice[model.SemanticQualifier], 0, len(v.Qualifiers))
	for _, q := range v.Qualifiers {
		name := SanitizeSingleLine(q.Name, model.MaxAtomShortTextBytes)
		val := SanitizeSingleLine(q.Value, model.MaxAtomShortTextBytes)
		if name != "" && val != "" {
			quals = append(quals, model.SemanticQualifier{Name: name, Value: val})
		}
	}
	slices.SortFunc(quals, func(a, b model.SemanticQualifier) int { return a.Compare(b) })
	quals = slices.Compact(quals)
	if len(quals) > model.MaxAtomQualifiers {
		quals = quals[:model.MaxAtomQualifiers]
	}
	v.Qualifiers = quals
	if v.CriticalRevisionRefs == nil {
		v.CriticalRevisionRefs = codec.NonNilSlice[model.RevisionID]{}
	}
}

func normalizeTextList(items []string, maxBytes int) codec.NonNilSlice[string] {
	out := make(codec.NonNilSlice[string], 0, len(items))
	for _, item := range items {
		clean := SanitizeSingleLine(item, maxBytes)
		if clean != "" {
			out = append(out, clean)
		}
		if len(out) >= model.MaxProcedureItems {
			break
		}
	}
	return out
}

// NormalizeProcedureDraft sanitizes all procedure text fields, branches, and
// enforces the closed LLM constraint IR whitelist ({phase_kind, verifier_state, revision_active}).
func NormalizeProcedureDraft(draft *model.ProcedureDraft) {
	draft.Title = SanitizeSingleLine(draft.Title, model.MaxProcedureTextBytes)
	draft.Summary = SanitizeSingleLine(draft.Summary, model.MaxProcedureTextBytes)
	draft.When.Stage = SanitizeSingleLine(draft.When.Stage, model.MaxProcedureTextBytes)
	draft.When.Goals = normalizeTextList(draft.When.Goals, model.MaxProcedureTextBytes)
	draft.When.Targets = normalizeTextList(draft.When.Targets, model.MaxProcedureTextBytes)
	draft.When.Signals = normalizeTextList(draft.When.Signals, model.MaxProcedureTextBytes)
	draft.When.Requires = normalizeTextList(draft.When.Requires, model.MaxProcedureTextBytes)
	draft.When.Excludes = normalizeTextList(draft.When.Excludes, model.MaxProcedureTextBytes)
	draft.Actions.Stages = normalizeTextList(draft.Actions.Stages, model.MaxProcedureTextBytes)
	draft.Actions.Avoid = normalizeTextList(draft.Actions.Avoid, model.MaxProcedureTextBytes)

	branches := make(codec.NonNilSlice[model.ProcedureBranch], 0, len(draft.Actions.Branches))
	for _, b := range draft.Actions.Branches {
		label := SanitizeSingleLine(b.Label, model.MaxProcedureTextBytes)
		stages := normalizeTextList(b.Stages, model.MaxProcedureTextBytes)
		if label == "" || len(stages) == 0 {
			continue
		}
		branches = append(branches, model.ProcedureBranch{
			Label:     label,
			Condition: model.SanitizeLLMProcedureConstraint(b.Condition, true),
			Stages:    stages,
		})
		if len(branches) >= model.MaxProcedureItems {
			break
		}
	}
	draft.Actions.Branches = branches

	draft.Done.Success = normalizeTextList(draft.Done.Success, model.MaxProcedureTextBytes)
	draft.Done.Abort = normalizeTextList(draft.Done.Abort, model.MaxProcedureTextBytes)
	draft.Done.Verify = normalizeTextList(draft.Done.Verify, model.MaxProcedureTextBytes)
	draft.Pitfalls = normalizeTextList(draft.Pitfalls, model.MaxProcedureTextBytes)

	draft.ApplicabilityExpr = model.SanitizeLLMProcedureConstraint(draft.ApplicabilityExpr, true)
	draft.AvoidExpr = model.SanitizeLLMProcedureConstraint(draft.AvoidExpr, false)
	draft.CompletionExpr = model.SanitizeLLMProcedureConstraint(draft.CompletionExpr, false)

	if draft.EvidenceRefs == nil {
		draft.EvidenceRefs = codec.NonNilSlice[string]{}
	}
	if draft.SupportRevisionRefs == nil {
		draft.SupportRevisionRefs = codec.NonNilSlice[model.RevisionID]{}
	}
}

// BuildExtractedAtomDraft normalizes, sanitizes applicability IR, and validates an LLM atom draft.
func BuildExtractedAtomDraft(
	atom llm.ProviderExtractedAtom,
	scope model.Scope,
	itemRefs []string,
	occurredAtUS int64,
) (model.AtomDraft, bool) {
	val := atom.Value.ToModelAtomValue()
	NormalizeAtomValue(&val)
	appExpr := model.SanitizeLLMApplicability(atom.ApplicabilityExpr)

	epistemic := model.EpistemicUnverified
	if atom.AtomKind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	}
	refs := sortedUniqueStrings(itemRefs)
	draft := model.AtomDraft{
		Kind:              atom.AtomKind,
		EpistemicStatus:   epistemic,
		Value:             val,
		Scope:             scope,
		ApplicabilityExpr: appExpr,
		ValidityInterval: model.ValidityInterval{
			ValidFromUS: occurredAtUS,
		},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string](refs),
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := draft.ValidateUnprivileged(); err != nil {
		return model.AtomDraft{}, false
	}
	return draft, true
}

// PrepareExtractedDrafts converts legacy v1 ExtractAssets output into bounded PreparedDrafts.
func PrepareExtractedDrafts(
	out llm.AssetExtractionOutput,
	episode model.WorkEpisode,
	digest model.SemanticDigest,
	occurredAtUS int64,
) []PreparedDraft {
	scope := model.TaskScope(episode.TaskID)
	if episode.RepositoryInstanceID != nil {
		scope = model.RepositoryScope(*episode.RepositoryInstanceID)
	}
	limit := min(len(out.Atoms), MaxAtomsPerEpisode)
	prepared := make([]PreparedDraft, 0, limit)
	for _, atom := range out.Atoms[:limit] {
		itemRefs := SelectSupportingRefs(digest, atom.SupportingRefs)
		draft, ok := BuildExtractedAtomDraft(atom, scope, itemRefs, occurredAtUS)
		if !ok {
			slog.Warn("asset extraction dropped invalid atom draft", "digest", digest.SemanticDigestID)
			continue
		}
		prepared = append(prepared, PreparedDraft{
			Draft:      draft,
			SourceRefs: itemRefs,
		})
	}
	return prepared
}

// PrepareSingleHopDrafts extracts up to MaxAtomsPerEpisode validated AtomProposal::Create
// drafts directly from a v2+ single-hop SemanticDigest (zero extraction LLM calls).
func PrepareSingleHopDrafts(digest model.SemanticDigest) []PreparedDraft {
	prepared := make([]PreparedDraft, 0, MaxAtomsPerEpisode)
	for _, cand := range digest.Application.Candidates {
		if len(prepared) >= MaxAtomsPerEpisode {
			break
		}
		if !isAtomCreateCandidate(cand) {
			continue
		}
		if err := cand.AtomPayload.Draft.ValidateUnprivileged(); err != nil {
			continue
		}
		sourceRefs := SelectSupportingRefs(digest, cand.AtomPayload.Draft.EvidenceRefs)
		normalized := CloneAtomDraft(*cand.AtomPayload.Draft)
		normalized.EvidenceRefs = codec.NonNilSlice[string](slices.Clone(sourceRefs))
		if err := normalized.ValidateUnprivileged(); err != nil {
			continue
		}
		prepared = append(prepared, PreparedDraft{
			Draft:      normalized,
			SourceRefs: sourceRefs,
		})
	}
	return prepared
}

// RepositoryDisplayName resolves a sanitized single-line display name (path basename)
// for repoID from the repositories table.
func RepositoryDisplayName(r store.Reader, repoID model.RepositoryID) *string {
	rawPath, err := sqliteutil.QueryOne(r.Conn(),
		`SELECT current_path FROM repositories
		 WHERE repository_id = ?
		   AND user_disabled = 0
		   AND trust_revoked = 0
		   AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = repositories.repository_id)`,
		func(stmt *sqlite3.Stmt) (string, error) { return stmt.ColumnText(0), nil },
		repoID.String(),
	)
	if err != nil {
		return nil
	}
	trimmed := strings.TrimRight(rawPath, `/\`)
	if trimmed == "" {
		return nil
	}
	// Normalize Windows separators for basename extraction too.
	norm := strings.ReplaceAll(trimmed, `\`, `/`)
	base := path.Base(norm)
	if base == "." || base == "/" {
		base = trimmed
	}
	clean := SanitizeSingleLine(base, 128)
	if clean == "" {
		return nil
	}
	return &clean
}

// EpisodeEventTimeUS returns the maximum source_records.event_time_us across obs: refs
// in digest.SelectedDirectRefs, falling back to min(digest.CreatedAtUS, occurredAtUS).
func EpisodeEventTimeUS(r store.Reader, digest model.SemanticDigest, occurredAtUS int64) int64 {
	var obsIDs []string
	for _, ref := range digest.SelectedDirectRefs {
		if _, err := model.ParseSourceObservationID(ref); err == nil {
			obsIDs = append(obsIDs, ref)
		}
	}
	var maxTime int64
	found := false
	for start := 0; start < len(obsIDs); start += 64 {
		chunk := obsIDs[start:min(start+64, len(obsIDs))]
		args := stringsToAny(chunk)
		val, err := sqliteutil.QueryOne(r.Conn(),
			`SELECT MAX(event_time_us) FROM source_records WHERE source_observation_id IN (`+sqliteutil.Placeholders(len(chunk))+`)`,
			func(stmt *sqlite3.Stmt) (*int64, error) { return sqliteutil.ScanNullInt64(stmt, 0), nil },
			args...,
		)
		if err == nil && val != nil && (!found || *val > maxTime) {
			maxTime = *val
			found = true
		}
	}
	if found {
		return maxTime
	}
	return min(digest.CreatedAtUS, occurredAtUS)
}

// Service orchestrates Stage 3 asset extraction and reconciliation directly against internal/store.
type Service struct {
	store     *store.Store
	client    llm.SemanticClient
	embClient llm.EmbeddingClient
	vecIdx    vector.Index
	clock     llm.Clock
}

// NewService constructs an extraction Service. vecIdx defaults to st.VectorIndex() and clock to SystemClock.
func NewService(
	st *store.Store,
	client llm.SemanticClient,
	embClient llm.EmbeddingClient,
	vecIdx vector.Index,
	clock llm.Clock,
) *Service {
	if vecIdx == nil && st != nil {
		if idx := st.VectorIndex(); idx != nil {
			vecIdx = idx
		}
	}
	if clock == nil {
		clock = llm.SystemClock{}
	}
	return &Service{
		store:     st,
		client:    client,
		embClient: embClient,
		vecIdx:    vecIdx,
		clock:     clock,
	}
}

// PlanJobs scans current closed episodes and plans up to limit asset_extraction_v1 jobs.
func (s *Service) PlanJobs(
	ctx context.Context,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	limit int,
	nowUS int64,
) ([]store.Job, error) {
	if limit <= 0 || !cfg.Llm.Enabled || s.client == nil {
		return nil, nil
	}
	var planned []store.Job
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		planned, txErr = PlanJobsTx(rx, cfg, effectiveConfigHash, maxWallTime, limit, nowUS)
		return txErr
	})
	return planned, err
}

// PlanJobsTx plans up to limit asset_extraction_v1 jobs inside an existing read transaction.
func PlanJobsTx(
	r store.Reader,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	limit int,
	nowUS int64,
) ([]store.Job, error) {
	if limit <= 0 || !cfg.Llm.Enabled {
		return nil, nil
	}
	budget, err := JobBudget(cfg.Llm, maxWallTime)
	if err != nil {
		return nil, nil
	}
	budgetBytes, err := json.Marshal(budget)
	if err != nil {
		return nil, err
	}
	budgetJSON := string(budgetBytes)

	episodes, err := loadCurrentClosedEpisodes(r)
	if err != nil {
		return nil, err
	}
	if len(episodes) == 0 {
		return nil, nil
	}
	digests, err := loadSemanticDigestsMap(r)
	if err != nil {
		return nil, err
	}
	covered, err := loadCoveredJobKeys(r, Kind, effectiveConfigHash)
	if err != nil {
		return nil, err
	}

	modelID := cfg.Llm.Model
	planned := make([]store.Job, 0, min(limit, len(episodes)))
	for _, ep := range episodes {
		if len(ep.SemanticDigestRefs) == 0 {
			continue
		}
		for _, digestRef := range ep.SemanticDigestRefs {
			digestID, err := model.ParseSemanticDigestID(digestRef)
			if err != nil {
				continue
			}
			digest, ok := digests[digestID]
			if !ok {
				continue
			}
			if !DigestEligibleForAtomReconcile(digest, ep) {
				continue
			}
			blocked, err := DigestBlockedInDB(r, ep, digest)
			if err != nil {
				return nil, err
			}
			if blocked {
				continue
			}
			key := IdempotencyKey(digestID)
			if _, exists := covered[key]; exists {
				continue
			}
			covered[key] = struct{}{}
			wm := ep.SourceWatermark
			if wm == 0 {
				wm = 1
			}
			mCopy := modelID
			planned = append(planned, store.Job{
				JobID:             model.NewJobID().String(),
				IdempotencyKey:    key,
				Kind:              Kind,
				TargetRevision:    ep.RevisionID.String(),
				TargetWatermark:   int64(wm),
				TargetGeneration:  int64(ep.RevisionGeneration),
				AlgorithmRevision: Kind,
				ModelID:           &mCopy,
				Priority:          Priority,
				State:             "queued",
				Attempt:           1,
				ConfigHash:        effectiveConfigHash,
				BudgetJSON:        budgetJSON,
				OccurredAtUS:      nowUS,
			})
			if len(planned) >= limit {
				return planned, nil
			}
		}
	}
	return planned, nil
}

// IsCurrent reports whether job still points to the current eligible episode revision and digest.
func (s *Service) IsCurrent(ctx context.Context, job store.Job) (bool, error) {
	var cur bool
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		cur, txErr = IsCurrentTx(rx, job)
		return txErr
	})
	return cur, err
}

// IsCurrentTx reports whether job is still current inside an existing reader/tx.
func IsCurrentTx(r store.Reader, job store.Job) (bool, error) {
	if job.Kind != Kind || job.AlgorithmRevision != Kind {
		return false, nil
	}
	_, _, _, ok, err := resolveTargetTx(r, job)
	return ok, err
}

// Execute runs asset_extraction_v1 for job:
//   - Releases DB read handles before any HTTP call (zero snapshot held across network I/O).
//   - For v2+ single-hop digests, consumes emitted Atom candidates directly (0 extraction LLM calls).
//   - Builds hybrid lexical+vector top-8 candidate groups with 2x320B grounded snippets.
//   - Aborts writes on any retryable provider error (ErrBaseConflict) to prevent duplicate proposals.
//   - Commits all proposals + terminal Succeeded job state atomically in one store.WithWriteTx.
func (s *Service) Execute(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	occurredAtUS int64,
	admit RefsAdmissionFunc,
) (Outcome, error) {
	if s.client == nil {
		return Outcome{}, ErrInvalidInput
	}
	if occurredAtUS == 0 {
		occurredAtUS = s.clock.NowUS()
	}

	// Phase 1: Short ReadTx to resolve target episode, digest, event time, and repo display name.
	var (
		digestID       model.SemanticDigestID
		episode        model.WorkEpisode
		digest         model.SemanticDigest
		episodeTimeUS  int64
		repositoryName *string
		found          bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		digestID, episode, digest, found, err = resolveTargetTx(rx, job)
		if err != nil || !found {
			return err
		}
		episodeTimeUS = EpisodeEventTimeUS(rx, digest, occurredAtUS)
		if episode.RepositoryInstanceID != nil {
			repositoryName = RepositoryDisplayName(rx, *episode.RepositoryInstanceID)
		}
		return nil
	}); err != nil {
		return Outcome{}, err
	}
	if !found {
		return Outcome{}, ErrBaseConflict
	}

	baseAccess := DigestAccessInput(episode, digest)
	checkAll := func(callCtx context.Context) error {
		return CheckAccess(callCtx, s.store, baseAccess, admit)
	}
	maxOut := resolveJobMaxOutputTokens(job.BudgetJSON, MaxOutputTokens)

	// Phase 2: Obtain prepared drafts (single-hop v2+ reuses digest candidates; legacy v1
	// fallback is retained for migrated legacy ~/.evertrace v1 digests where schema_version=1).
	var (
		totalUsage     llm.Usage
		preparedDrafts []PreparedDraft
	)
	if digest.SchemaVersion >= model.SingleHopSchemaVersion {
		preparedDrafts = PrepareSingleHopDrafts(digest)
	} else {
		if err := checkAll(ctx); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return Outcome{Usage: totalUsage}, err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Outcome{Usage: totalUsage}, ctxErr
			}
			return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
		}
		targets := episode.PhaseContract.PrimaryTargets
		if len(targets) > MaxPrimaryTargets {
			targets = targets[:MaxPrimaryTargets]
		}
		input := llm.AssetExtractionInput{
			RepositoryName: repositoryName,
			EpisodeLabel:   episode.PhaseContract.PhaseLabel,
			EpisodeGoal:    episode.PhaseContract.LocalGoal,
			PrimaryTargets: slices.Clone(targets),
			OutcomeScore:   digest.Application.OutcomeScore,
			KeyInsight:     digest.Application.KeyInsight,
			Approach:       digest.Application.Approach,
			DecisionDelta:  slices.Clone(digest.Application.DecisionDelta),
			FailedRoutes:   slices.Clone(digest.Application.FailedRoutes),
			OutcomeDelta:   slices.Clone(digest.Application.OutcomeDelta),
			ResolvedItems:  slices.Clone(digest.Application.ResolvedItems),
		}
		out, usage, err := s.client.ExtractAssets(ctx, input, maxOut, checkAll)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return Outcome{Usage: totalUsage}, err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Outcome{Usage: totalUsage}, ctxErr
			}
			slog.Warn("asset extraction provider call failed", "digest", digestID, "error", err)
			if errors.Is(err, llm.ErrSchema) {
				return Outcome{Usage: totalUsage}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
			}
			return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
		}
		totalUsage = llm.AddUsage(totalUsage, usage)
		preparedDrafts = PrepareExtractedDrafts(out, episode, digest, occurredAtUS)
	}

	// Phase 3: Candidate pool + hybrid lexical/vector ranking + LLM reconciliation.
	var (
		offered         [][]RankedCandidate
		reconcileOps    []llm.AssetReconcileOp
		reconcileFailed bool
	)
	if len(preparedDrafts) > 0 && episode.RepositoryInstanceID != nil {
		repoID := *episode.RepositoryInstanceID

		// 3a: Short ReadTx to verify access + collect candidate pool with 2x320B grounded snippets.
		var pool []CandidateEntry
		var blocked bool
		if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			blocked, err = AccessBlockedInDB(rx, baseAccess)
			if err != nil || blocked {
				return err
			}
			pool, err = CollectRepoCandidates(rx, repoID)
			return err
		}); err != nil {
			return Outcome{Usage: totalUsage}, err
		}
		if blocked {
			return Outcome{Usage: totalUsage}, ErrBaseConflict
		}

		// 3b: Optional semantic vector recall (pre-HTTP gate, embed outside DB tx, short ReadTx search).
		semanticRankMaps, err := s.semanticCandidateRanks(ctx, cfg.Embedding, repoID, preparedDrafts, pool, checkAll)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return Outcome{Usage: totalUsage}, err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Outcome{Usage: totalUsage}, ctxErr
			}
			return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
		}
		if err := ctx.Err(); err != nil {
			return Outcome{Usage: totalUsage}, err
		}

		groups := make([]llm.AssetReconcileDraftGroup, 0, len(preparedDrafts))
		offered = make([][]RankedCandidate, len(preparedDrafts))
		for idx, draft := range preparedDrafts {
			ranked := RankCandidates(draft, pool, semanticRankMaps[idx])
			offered[idx] = ranked
			if len(ranked) > 0 {
				cands := make([]llm.AssetReconcileCandidate, len(ranked))
				for i, rc := range ranked {
					cands[i] = rc.Entry.ToReconcileCandidate(episodeTimeUS)
				}
				groups = append(groups, llm.AssetReconcileDraftGroup{
					Draft:      draft.ToReconcileDraft(idx, episodeTimeUS),
					Candidates: cands,
				})
			}
		}

		// 3c: LLM ReconcileAssets call (pre-HTTP direct SQLite gate + outside DB tx).
		if len(groups) > 0 {
			reconcileAccess := extendAccessWithCandidates(baseAccess, offered)
			checkReconcile := func(callCtx context.Context) error {
				return CheckAccess(callCtx, s.store, reconcileAccess, admit)
			}
			if err := checkReconcile(ctx); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return Outcome{Usage: totalUsage}, err
				}
				if ctxErr := ctx.Err(); ctxErr != nil {
					return Outcome{Usage: totalUsage}, ctxErr
				}
				return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
			}
			recMaxOut := min(maxOut, ReconcileMaxOutputTokens)
			recOut, recUsage, err := s.client.ReconcileAssets(ctx, llm.AssetReconcileInput{
				RepositoryName: repositoryName,
				Groups:         groups,
			}, recMaxOut, checkReconcile)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return Outcome{Usage: totalUsage}, err
				}
				if ctxErr := ctx.Err(); ctxErr != nil {
					return Outcome{Usage: totalUsage}, ctxErr
				}
				if !errors.Is(err, llm.ErrSchema) {
					slog.Warn("asset reconcile failed with retryable error; aborting write to prevent duplicates",
						"digest", digestID, "error", err)
					return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
				}
				reconcileFailed = true
				slog.Warn("asset reconcile returned invalid schema; using conservative fallback",
					"digest", digestID, "error", err)
			} else {
				totalUsage = llm.AddUsage(totalUsage, recUsage)
				reconcileOps = recOut.Ops
			}
		}
	}

	// Phase 4: Post-HTTP direct SQLite + optional callback admission check before committing.
	if err := ctx.Err(); err != nil {
		return Outcome{Usage: totalUsage}, err
	}
	if err := checkAll(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{Usage: totalUsage}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{Usage: totalUsage}, ctxErr
		}
		return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
	}

	// Phase 5: Single atomic write transaction for all proposals + terminal job state.
	var (
		createdProposals      int
		corroboratedAtoms     []model.AtomID
		corroboratedProposals []CorroboratedProposal
		resultRef             string
	)
	if err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
			return ErrBaseConflict
		}
		// Re-check target currency and access/suppression/deletion gates under the write lock.
		stillCurrent, err := IsCurrentTx(tx, job)
		if err != nil {
			return err
		}
		if !stillCurrent {
			return ErrBaseConflict
		}
		blocked, err := AccessBlockedInDB(tx, baseAccess)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBaseConflict
		}

		if len(preparedDrafts) > 0 {
			candRefSet := make(map[string]struct{})
			for _, d := range preparedDrafts {
				for _, r := range d.SourceRefs {
					candRefSet[r] = struct{}{}
				}
			}
			candRefs := sortedKeys(candRefSet)
			delAdmission, err := LoadDeletionAdmission(tx, candRefs)
			if err != nil {
				return err
			}
			emitter := NewProposalEmitter(tx, delAdmission, occurredAtUS, Kind, []string{digestID.String()})
			planRes, err := ApplyReconcilePlan(emitter, preparedDrafts, offered, reconcileOps, reconcileFailed, episodeTimeUS)
			if err != nil {
				return err
			}
			createdProposals = planRes.AppliedCount
			corroboratedAtoms = planRes.CorroboratedAtoms
			corroboratedProposals = planRes.CorroboratedProposals
		}

		resultRef = fmt.Sprintf("%s:%d", digestID, createdProposals)
		termBytes, err := json.Marshal(jobTerminalAudit{
			Outcome:   "succeeded",
			Reason:    "completed",
			ResultRef: &resultRef,
		})
		if err != nil {
			return err
		}
		termStr := string(termBytes)
		terminal := job
		terminal.State = "succeeded"
		terminal.LeaseUntilUS = nil
		terminal.TerminalJSON = &termStr
		terminal.OccurredAtUS = occurredAtUS
		terminal.UpdatedSeq = 0
		return tx.UpsertJob(terminal)
	}); err != nil {
		return Outcome{Usage: totalUsage}, err
	}

	return Outcome{
		Usage:                 totalUsage,
		CreatedProposals:      createdProposals,
		CorroboratedAtoms:     corroboratedAtoms,
		CorroboratedProposals: corroboratedProposals,
		ResultRef:             resultRef,
	}, nil
}

func extendAccessWithCandidates(base AccessCheckInput, offered [][]RankedCandidate) AccessCheckInput {
	refs := slices.Clone(base.DBRefs)
	for _, group := range offered {
		for _, rc := range group {
			refs = append(refs, CollectCandidateRefs(rc.Entry)...)
		}
	}
	return AccessCheckInput{
		RepoIDs:     base.RepoIDs,
		WorktreeIDs: base.WorktreeIDs,
		DBRefs:      sortedUniqueStrings(refs),
		AdmitRefs:   base.AdmitRefs,
	}
}

func wrapBaseConflict(err error) error {
	if errors.Is(err, ErrBaseConflict) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrBaseConflict, err)
}

func (s *Service) semanticCandidateRanks(
	ctx context.Context,
	embCfg config.EmbeddingConfig,
	repoID model.RepositoryID,
	drafts []PreparedDraft,
	pool []CandidateEntry,
	checkAdmit func(context.Context) error,
) ([]map[string]int, error) {
	out := make([]map[string]int, len(drafts))
	if !embCfg.Enabled || s.embClient == nil || len(drafts) == 0 || len(pool) == 0 {
		return out, nil
	}
	if checkAdmit != nil {
		if err := checkAdmit(ctx); err != nil {
			return nil, err
		}
	}
	batchCap := max(int(s.embClient.BatchSize()), 1)
	queryCount := min(len(drafts), batchCap)
	queries := make([]string, queryCount)
	for i := 0; i < queryCount; i++ {
		queries[i] = drafts[i].SearchText()
	}

	budget := embCfg.Timeout.Duration()
	if budget <= 0 || budget > SemanticSearchTimeoutCap {
		budget = SemanticSearchTimeoutCap
	}
	embedCtx, cancel := context.WithTimeout(ctx, budget)
	vectors, err := s.embClient.EmbedBatch(embedCtx, queries)
	cancel()
	if err != nil || len(vectors) != queryCount {
		return out, nil
	}

	poolIDs := make(map[string]struct{}, len(pool))
	for _, c := range pool {
		poolIDs[c.CandidateID] = struct{}{}
	}

	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docToCandidate, err := loadRepoCandidateDocMap(rx, repoID)
		if err != nil {
			return err
		}
		filter := vector.ScopeFilter{RepoID: repoID.String()}
		embModel := s.embClient.Model()
		for idx, vec := range vectors {
			var hits []vector.Hit
			if s.vecIdx != nil {
				hits, err = s.vecIdx.Search(ctx, rx.Conn(), embModel, vec, filter, SemanticSearchTopK)
			} else {
				hits, err = rx.SearchVectors(ctx, embModel, vec, filter, SemanticSearchTopK)
			}
			if err != nil {
				continue
			}
			ranks := make(map[string]int)
			for rank, hit := range hits {
				if hit.Score <= 0 {
					break
				}
				cid, ok := docToCandidate[hit.DocID]
				if !ok {
					if _, direct := poolIDs[hit.DocID]; direct {
						cid = hit.DocID
						ok = true
					}
				}
				if !ok {
					continue
				}
				if _, exists := ranks[cid]; !exists {
					ranks[cid] = rank
				}
			}
			if len(ranks) > 0 {
				out[idx] = ranks
			}
		}
		return nil
	})
	return out, nil
}

func loadRepoCandidateDocMap(r store.Reader, repoID model.RepositoryID) (map[string]string, error) {
	out := make(map[string]string)
	err := sqliteutil.ForEach(r.Conn(), `
		SELECT doc_id, source_ref, candidate_id
		FROM search_docs
		WHERE repository_id = ?
		  AND object_kind IN ('atom_revision', 'revision_proposal_revision')
	`, func(stmt *sqlite3.Stmt) error {
		docID := stmt.ColumnText(0)
		var cid string
		if s := sqliteutil.ScanNullText(stmt, 1); s != nil {
			cid = *s
		} else if c := sqliteutil.ScanNullText(stmt, 2); c != nil {
			cid = *c
		}
		if cid != "" {
			out[docID] = cid
		}
		return nil
	}, repoID.String())
	return out, err
}

func resolveTargetTx(r store.Reader, job store.Job) (model.SemanticDigestID, model.WorkEpisode, model.SemanticDigest, bool, error) {
	digestID, ok := ParseDigestID(job)
	if !ok {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}
	if _, err := model.ParseRevisionID(job.TargetRevision); err != nil {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}

	ep, err := loadJSONOne[model.WorkEpisode](r, `
		SELECT e.payload_json
		FROM work_episodes e
		WHERE e.revision_id = ? AND e.is_current = 1
		  AND (e.repository_id IS NULL OR (
		    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id)
		    AND NOT EXISTS (
		      SELECT 1 FROM repositories r
		      WHERE r.repository_id = e.repository_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
	`, job.TargetRevision)
	if err != nil {
		if errors.Is(err, errDecodeJSON) {
			return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
		}
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, err
	}
	if ep == nil || int64(ep.RevisionGeneration) != job.TargetGeneration {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}

	digest, err := loadJSONOne[model.SemanticDigest](r, `
		SELECT d.payload_json
		FROM semantic_digests d
		WHERE d.semantic_digest_id = ?
		  AND (d.repository_id IS NULL OR (
		    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = d.repository_id)
		    AND NOT EXISTS (
		      SELECT 1 FROM repositories r
		      WHERE r.repository_id = d.repository_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
	`, digestID.String())
	if err != nil {
		if errors.Is(err, errDecodeJSON) {
			return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
		}
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, err
	}
	if digest == nil || !DigestEligibleForAtomReconcile(*digest, *ep) {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}
	blocked, err := DigestBlockedInDB(r, *ep, *digest)
	if err != nil {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, err
	}
	if blocked {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}
	return digestID, *ep, *digest, true, nil
}

func loadCurrentClosedEpisodes(r store.Reader) ([]model.WorkEpisode, error) {
	return loadJSONRows[model.WorkEpisode](r, `
		SELECT e.payload_json
		FROM work_episodes e
		WHERE e.is_current = 1
		  AND e.lifecycle_status = 'closed'
		  AND e.repository_id IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id)
		  AND NOT EXISTS (
		    SELECT 1 FROM repositories r
		    WHERE r.repository_id = e.repository_id
		      AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		  )
		  AND (e.worktree_id IS NULL OR (
		    NOT EXISTS (
		      SELECT 1 FROM worktrees w
		      JOIN scope_purges sp ON sp.repository_id = w.repository_id
		      WHERE w.worktree_id = e.worktree_id
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM worktrees w
		      JOIN repositories r ON r.repository_id = w.repository_id
		      WHERE w.worktree_id = e.worktree_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
		ORDER BY e.episode_id ASC
	`)
}

func loadSemanticDigestsMap(r store.Reader) (map[model.SemanticDigestID]model.SemanticDigest, error) {
	rows, err := loadJSONRows[model.SemanticDigest](r, `
		SELECT d.payload_json
		FROM semantic_digests d
		WHERE d.repository_id IS NULL
		   OR (
		     NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = d.repository_id)
		     AND NOT EXISTS (
		       SELECT 1 FROM repositories r
		       WHERE r.repository_id = d.repository_id
		         AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		     )
		   )
	`)
	if err != nil {
		return nil, err
	}
	out := make(map[model.SemanticDigestID]model.SemanticDigest, len(rows))
	for _, d := range rows {
		out[d.SemanticDigestID] = d
	}
	return out, nil
}

func loadCoveredJobKeys(r store.Reader, kind string, cfgHash [32]byte) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	err := sqliteutil.ForEach(r.Conn(),
		`SELECT idempotency_key FROM jobs WHERE kind = ? AND config_hash = ?`,
		func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = struct{}{}
			return nil
		},
		kind, cfgHash[:],
	)
	return out, err
}

func loadJSONOne[T any](r store.Reader, query string, args ...any) (*T, error) {
	raw, err := sqliteutil.QueryOne(r.Conn(), query, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, args...)
	if err != nil {
		if errors.Is(err, sqliteutil.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("%w: %v", errDecodeJSON, err)
	}
	return &out, nil
}

func loadJSONRows[T any](r store.Reader, query string, args ...any) ([]T, error) {
	out := make([]T, 0)
	err := sqliteutil.ForEach(r.Conn(), query, func(stmt *sqlite3.Stmt) error {
		var item T
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &item) == nil {
			out = append(out, item)
		}
		return nil
	}, args...)
	return out, err
}

func resolveJobMaxOutputTokens(budgetJSON string, fallback uint64) uint64 {
	if budgetJSON == "" {
		return fallback
	}
	var b llm.JobBudget
	if err := json.Unmarshal([]byte(budgetJSON), &b); err == nil && b.MaxOutputTokens != nil && *b.MaxOutputTokens > 0 {
		return *b.MaxOutputTokens
	}
	return fallback
}

func clampU64(v, lo, hi uint64) uint64 { return min(max(v, lo), hi) }

func satMulU64(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func stringsToAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func liveJobLeaseMatches(tx *store.Tx, job store.Job) (bool, error) {
	live, err := tx.GetJob(job.JobID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return true, nil
		}
		return false, err
	}
	if live.State != "leased" {
		return false, nil
	}
	if job.Attempt > 0 && live.Attempt != job.Attempt {
		return false, nil
	}
	if job.LeaseUntilUS != nil && (live.LeaseUntilUS == nil || *live.LeaseUntilUS != *job.LeaseUntilUS) {
		return false, nil
	}
	return true, nil
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
