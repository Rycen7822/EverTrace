package distill

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/store"
	"evertrace/internal/textguard"
)

const (
	// Kind is the canonical durable job kind for Stage 4 cross-episode procedure distillation.
	Kind = llm.JobKindProcedureDistillation

	// Priority is the scheduler priority for procedure_distillation_v1 jobs.
	Priority int64 = 3

	MaxJobBytes                uint64  = 256 * 1024
	MaxInputTokens             uint64  = 24_576
	MaxOutputTokens            uint64  = 4_096
	MaxCalls                   uint32  = 1
	MinSuccessOutcomeScore     uint8   = 60
	MinNewDigestsInitial               = 3
	MinSuccessDigestsInitial           = 2
	MinNewDigestsIncremental           = 2
	MinCorroboratingDigestsAdd         = 2
	MaxBatchDigests                    = 8
	MaxSupportingDigests               = 6
	MaxExistingProcedures              = 10
	FallbackRefsPerDigest              = 4
	TopicLexicalThreshold      float64 = 0.22
	TopicHybridThreshold       float64 = 0.42
	MaxClusterHistoryDigests           = 24
	MaxOpsPerCall                      = 3
	MaxDomainRefs                      = extract.MaxDomainRefs
	EmbeddingTimeoutCap                = 6 * time.Second
)

var (
	// ErrBaseConflict signals a retryable failure (stale target, retryable LLM/admission error).
	ErrBaseConflict = extract.ErrBaseConflict
	// ErrInvalidInput signals a non-retryable schema, validation, or configuration error.
	ErrInvalidInput = extract.ErrInvalidInput
)

type jobTerminalAudit struct {
	Outcome   string  `json:"outcome"`
	Reason    string  `json:"reason"`
	ResultRef *string `json:"result_ref,omitempty"`
}

// RepoDigestEntry pairs a distillation-eligible digest with its parent episode,
// monotonic store sequence, failure-only classification, and lexical feature set.
type RepoDigestEntry struct {
	DigestID      model.SemanticDigestID
	Seq           uint64
	Episode       model.WorkEpisode
	Digest        model.SemanticDigest
	IsFailureOnly bool
	Features      map[string]struct{}
}

func (e RepoDigestEntry) ToPromptDigest() llm.ProcedureDistillationDigest {
	app := e.Digest.Application
	refs := sortedUniqueStrings(e.Digest.SelectedDirectRefs)
	if len(refs) > extract.MaxProposalSourceRefs {
		refs = refs[:extract.MaxProposalSourceRefs]
	}
	decisions := make([]string, 0, len(app.DecisionDelta))
	for _, d := range app.DecisionDelta {
		decisions = append(decisions, d.Label+": "+d.Value)
	}
	failed := make([]string, 0, len(app.FailedRoutes))
	for _, d := range app.FailedRoutes {
		failed = append(failed, d.Label+": "+d.Value)
	}
	return llm.ProcedureDistillationDigest{
		DigestID:           e.DigestID.String(),
		EpisodeLabel:       e.Episode.PhaseContract.PhaseLabel,
		EpisodeGoal:        e.Episode.PhaseContract.LocalGoal,
		OutcomeScore:       app.OutcomeScore,
		IsFailureOnly:      e.IsFailureOnly,
		KeyInsight:         app.KeyInsight,
		Approach:           app.Approach,
		DecisionHighlights: decisions,
		FailedRoutes:       failed,
		DirectRefs:         refs,
	}
}

// ExistingProcedureTargetKind distinguishes active procedures from open pending proposals.
type ExistingProcedureTargetKind uint8

const (
	ExistingTargetActive ExistingProcedureTargetKind = iota + 1
	ExistingTargetPending
)

// ExistingProcedureEntry represents an active procedure or open procedure proposal
// in the repository, carrying optional real usage telemetry for LLM prompt injection.
type ExistingProcedureEntry struct {
	CandidateID  string
	Source       string // "active_procedure" | "pending_proposal"
	Draft        model.ProcedureDraft
	EvidenceRefs []string
	CreatedAtUS  int64
	Features     map[string]struct{}
	Usage        *llm.ProcedureUsageFeedback
	TargetKind   ExistingProcedureTargetKind
	ActiveProc   *model.ProcedureRevision
	PendingProp  *model.RevisionProposal
}

func (e ExistingProcedureEntry) ToPromptExisting(latestEpisodeTimeUS int64) llm.ProcedureDistillationExisting {
	evCount := len(e.EvidenceRefs)
	if evCount < 1 {
		evCount = 1
	}
	var usageCopy *llm.ProcedureUsageFeedback
	if e.Usage != nil {
		u := *e.Usage
		if e.Usage.PublicationState != nil {
			ps := *e.Usage.PublicationState
			u.PublicationState = &ps
		}
		usageCopy = &u
	}
	return llm.ProcedureDistillationExisting{
		CandidateID:      e.CandidateID,
		Source:           e.Source,
		Kind:             strings.ToLower(string(e.Draft.Kind)),
		Title:            e.Draft.Title,
		Summary:          e.Draft.Summary,
		Stages:           slices.Clone(e.Draft.Actions.Stages),
		Pitfalls:         slices.Clone(e.Draft.Pitfalls),
		EvidenceCount:    evCount,
		CreatedAtUS:      e.CreatedAtUS,
		IsNewerThanBatch: e.CreatedAtUS > latestEpisodeTimeUS,
		Usage:            usageCopy,
	}
}

// FocusedCluster is the pre-LLM topic cluster selected for distillation.
type FocusedCluster struct {
	NewDigests         []RepoDigestEntry
	SupportingDigests  []RepoDigestEntry
	ExistingProcedures []ExistingProcedureEntry
}

// Outcome summarizes a completed procedure_distillation_v1 execution.
type Outcome struct {
	Usage                 llm.Usage
	AppliedCount          int
	ZeroLLMAdvance        bool
	CorroboratedProposals []extract.CorroboratedProposal
	ResultRef             string
}

// IsFailureOnlyDigest reports whether digest recorded an outcome_score < 60.
func IsFailureOnlyDigest(digest model.SemanticDigest) bool {
	return digest.Application.OutcomeScore != nil && *digest.Application.OutcomeScore < MinSuccessOutcomeScore
}

// DigestSearchText builds the topic clustering text for an episode + digest pair.
func DigestSearchText(ep model.WorkEpisode, digest model.SemanticDigest) string {
	parts := make([]string, 0, 16)
	parts = append(parts, ep.PhaseContract.PhaseLabel, ep.PhaseContract.LocalGoal)
	targetCap := min(len(ep.PhaseContract.PrimaryTargets), 12)
	for i := 0; i < targetCap; i++ {
		parts = append(parts, ep.PhaseContract.PrimaryTargets[i])
	}
	if digest.Application.KeyInsight != nil {
		parts = append(parts, *digest.Application.KeyInsight)
	}
	if digest.Application.Approach != nil {
		parts = append(parts, *digest.Application.Approach)
	}
	for _, d := range digest.Application.DecisionDelta {
		parts = append(parts, d.Label, d.Value)
	}
	for _, d := range digest.Application.FailedRoutes {
		parts = append(parts, d.Label, d.Value)
	}
	return strings.Join(parts, " ")
}

// ProcedureFeatures extracts lexical features for a ProcedureDraft.
func ProcedureFeatures(draft model.ProcedureDraft) map[string]struct{} {
	return extract.FeatureSet(
		draft.Title + " " + draft.Summary + " " +
			strings.Join(draft.Actions.Stages, " ") + " " +
			strings.Join(draft.Pitfalls, " "),
	)
}

// CollectRepoDigests groups all distillation-signal digests by repository,
// strictly using extract.DigestHasDistillationSignal (Commit 24281f95 decoupling!).
func CollectRepoDigests(r store.Reader) (map[model.RepositoryID][]RepoDigestEntry, error) {
	epStmt, _, err := r.Conn().Prepare(`
		SELECT e.payload_json
		FROM work_episodes e
		WHERE e.is_current = 1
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
	`)
	if err != nil {
		return nil, err
	}
	var episodes []model.WorkEpisode
	for epStmt.Step() {
		var ep model.WorkEpisode
		if err := json.Unmarshal([]byte(epStmt.ColumnText(0)), &ep); err != nil {
			continue
		}
		episodes = append(episodes, ep)
	}
	if err := epStmt.Err(); err != nil {
		epStmt.Close()
		return nil, err
	}
	epStmt.Close()

	type digestWithSeq struct {
		digest model.SemanticDigest
		seq    uint64
	}
	digStmt, _, err := r.Conn().Prepare(`
		SELECT d.updated_seq, d.payload_json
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
	digests := make(map[model.SemanticDigestID]digestWithSeq)
	for digStmt.Step() {
		seq := uint64(max(digStmt.ColumnInt64(0), 0))
		var d model.SemanticDigest
		if err := json.Unmarshal([]byte(digStmt.ColumnText(1)), &d); err != nil {
			continue
		}
		digests[d.SemanticDigestID] = digestWithSeq{digest: d, seq: seq}
	}
	if err := digStmt.Err(); err != nil {
		digStmt.Close()
		return nil, err
	}
	digStmt.Close()

	repoBlockedCache := make(map[model.RepositoryID]bool)
	byRepo := make(map[model.RepositoryID][]RepoDigestEntry)
	for _, ep := range episodes {
		if ep.RepositoryInstanceID == nil {
			continue
		}
		repoID := *ep.RepositoryInstanceID
		isBlocked, cached := repoBlockedCache[repoID]
		if !cached {
			var bErr error
			isBlocked, bErr = extract.IsRepositoryBlocked(r, repoID)
			if bErr != nil {
				return nil, bErr
			}
			repoBlockedCache[repoID] = isBlocked
		}
		if isBlocked {
			continue
		}
		for _, digestRef := range ep.SemanticDigestRefs {
			digestID, err := model.ParseSemanticDigestID(digestRef)
			if err != nil {
				continue
			}
			ds, ok := digests[digestID]
			if !ok {
				continue
			}
			// CRITICAL (24281f95): Use DigestHasDistillationSignal, NEVER DigestEligibleForAtomReconcile!
			if !extract.DigestHasDistillationSignal(ds.digest, ep) {
				continue
			}
			blocked, err := extract.DigestBlockedInDB(r, ep, ds.digest)
			if err != nil {
				return nil, err
			}
			if blocked {
				continue
			}
			byRepo[repoID] = append(byRepo[repoID], RepoDigestEntry{
				DigestID:      digestID,
				Seq:           ds.seq,
				Episode:       ep,
				Digest:        ds.digest,
				IsFailureOnly: IsFailureOnlyDigest(ds.digest),
				Features:      extract.FeatureSet(DigestSearchText(ep, ds.digest)),
			})
		}
	}

	for repoID, entries := range byRepo {
		slices.SortFunc(entries, func(a, b RepoDigestEntry) int {
			if c := cmp.Compare(a.Seq, b.Seq); c != 0 {
				return c
			}
			return strings.Compare(a.DigestID.String(), b.DigestID.String())
		})
		byRepo[repoID] = entries
	}
	return byRepo, nil
}

// CollectExistingProcedures gathers current active/existing repo procedures (optionally
// enriched with real usage & negative-evidence telemetry) plus open Pending|Validating|Deferred
// procedure proposals in repoID.
func CollectExistingProcedures(
	r store.Reader,
	repoID model.RepositoryID,
	withUsage bool,
) ([]ExistingProcedureEntry, error) {
	blocked, err := extract.IsRepositoryBlocked(r, repoID)
	if err != nil || blocked {
		return nil, err
	}
	out := make([]ExistingProcedureEntry, 0)

	// 1. Current repository procedures.
	procStmt, _, err := r.Conn().Prepare(`
		SELECT p.publication_state, p.payload_json
		FROM procedures p
		WHERE p.is_current = 1
		  AND p.repository_id = ?
		  AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = p.repository_id)
		  AND NOT EXISTS (
		    SELECT 1 FROM repositories r
		    WHERE r.repository_id = p.repository_id
		      AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		  )
		  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'procedure' AND od.target_id = p.procedure_id)
		ORDER BY p.procedure_id ASC
	`)
	if err != nil {
		return nil, err
	}
	procStmt.BindText(1, repoID.String())
	type procRow struct {
		pubState string
		rev      model.ProcedureRevision
	}
	var procs []procRow
	for procStmt.Step() {
		pubState := procStmt.ColumnText(0)
		var rev model.ProcedureRevision
		if err := json.Unmarshal([]byte(procStmt.ColumnText(1)), &rev); err != nil {
			continue
		}
		if rID, ok := extract.ProcedureScopeRepo(rev.Draft.Scope); !ok || rID != repoID {
			continue
		}
		procs = append(procs, procRow{pubState: pubState, rev: rev})
	}
	if err := procStmt.Err(); err != nil {
		procStmt.Close()
		return nil, err
	}
	procStmt.Close()

	for i := range procs {
		pr := procs[i]
		procBlocked, err := extract.RefsBlockedInDB(r, nil, extract.CollectProcedureRefs(pr.rev))
		if err != nil {
			return nil, err
		}
		if procBlocked {
			continue
		}
		var usage *llm.ProcedureUsageFeedback
		if withUsage {
			var uErr error
			usage, uErr = loadProcedureUsageFeedback(r, pr.rev.RevisionID, pr.pubState)
			if uErr != nil {
				return nil, uErr
			}
		}
		revCopy := pr.rev
		out = append(out, ExistingProcedureEntry{
			CandidateID:  pr.rev.ProcedureID.String(),
			Source:       "active_procedure",
			Draft:        extract.CloneProcedureDraft(pr.rev.Draft),
			EvidenceRefs: slices.Clone(pr.rev.Draft.EvidenceRefs),
			CreatedAtUS:  pr.rev.CreatedAtUS,
			Features:     ProcedureFeatures(pr.rev.Draft),
			Usage:        usage,
			TargetKind:   ExistingTargetActive,
			ActiveProc:   &revCopy,
		})
	}

	// 2. Open/deferred procedure proposals in repoID.
	propStmt, _, err := r.Conn().Prepare(`
		SELECT p.payload_json
		FROM proposals p
		WHERE p.is_current = 1
		  AND p.target_kind = 'procedure'
		  AND p.status IN ('pending', 'validating', 'deferred')
		  AND (p.repository_id = ? OR p.repository_id IS NULL)
		  AND (p.repository_id IS NULL OR (
		    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = p.repository_id)
		    AND NOT EXISTS (
		      SELECT 1 FROM repositories r
		      WHERE r.repository_id = p.repository_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
		  AND (p.target_id IS NULL OR NOT EXISTS (
		    SELECT 1 FROM object_deletions od
		    WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id
		  ))
		ORDER BY p.proposal_id ASC
	`)
	if err != nil {
		return nil, err
	}
	propStmt.BindText(1, repoID.String())
	var props []model.RevisionProposal
	for propStmt.Step() {
		var prop model.RevisionProposal
		if err := json.Unmarshal([]byte(propStmt.ColumnText(0)), &prop); err != nil {
			continue
		}
		if prop.Payload.Kind != model.ProposalTargetProcedure || prop.Payload.Procedure == nil || prop.Payload.Procedure.Draft == nil {
			continue
		}
		draft := *prop.Payload.Procedure.Draft
		if rID, ok := extract.ProcedureScopeRepo(draft.Scope); !ok || rID != repoID {
			continue
		}
		props = append(props, prop)
	}
	if err := propStmt.Err(); err != nil {
		propStmt.Close()
		return nil, err
	}
	propStmt.Close()

	for i := range props {
		prop := props[i]
		propBlocked, err := extract.RefsBlockedInDB(r, nil, extract.CollectProposalRefs(prop))
		if err != nil {
			return nil, err
		}
		if propBlocked {
			continue
		}
		draft := *prop.Payload.Procedure.Draft
		propCopy := prop
		out = append(out, ExistingProcedureEntry{
			CandidateID:  prop.ProposalID.String(),
			Source:       "pending_proposal",
			Draft:        extract.CloneProcedureDraft(draft),
			EvidenceRefs: slices.Clone(prop.EvidenceRefs),
			CreatedAtUS:  prop.CreatedAtUS,
			Features:     ProcedureFeatures(draft),
			Usage:        nil,
			TargetKind:   ExistingTargetPending,
			PendingProp:  &propCopy,
		})
	}

	return out, nil
}

func loadProcedureUsageFeedback(
	r store.Reader,
	revID model.RevisionID,
	rowPubState string,
) (*llm.ProcedureUsageFeedback, error) {
	var summary llm.ProcedureUsageFeedback

	pubState := strings.TrimSpace(rowPubState)
	if pubState == "" {
		stStmt, _, err := r.Conn().Prepare(`
			SELECT to_state FROM procedure_state_events
			WHERE procedure_revision_id = ? AND is_current = 1
			ORDER BY updated_seq DESC LIMIT 1
		`)
		if err != nil {
			return nil, err
		}
		stStmt.BindText(1, revID.String())
		if stStmt.Step() {
			pubState = strings.TrimSpace(stStmt.ColumnText(0))
		}
		if err := stStmt.Err(); err != nil {
			stStmt.Close()
			return nil, err
		}
		stStmt.Close()
	}
	if pubState != "" {
		ps := pubState
		summary.PublicationState = &ps
	}

	// Count routed, executed (stage >= action), and positive (outcome_supported == true).
	uStmt, _, err := r.Conn().Prepare(`
		SELECT outcome_supported, payload_json
		FROM procedure_usages
		WHERE procedure_revision_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	uStmt.BindText(1, revID.String())
	for uStmt.Step() {
		outcomeCol := uStmt.ColumnText(0)
		payloadStr := uStmt.ColumnText(1)
		summary.RoutedCount++

		var u model.ProcedureUsageRevision
		if json.Unmarshal([]byte(payloadStr), &u) == nil && u.Stage != "" {
			if u.Stage.Rank() >= model.UsageStageAction.Rank() {
				summary.ExecutedCount++
			}
			if u.OutcomeSupported == model.ProcTruthTrue {
				summary.PositiveCount++
			}
		} else if outcomeCol == string(model.ProcTruthTrue) {
			summary.PositiveCount++
		}
	}
	if err := uStmt.Err(); err != nil {
		uStmt.Close()
		return nil, err
	}
	uStmt.Close()

	// Count pending/upheld negative evidence, ineffective vs harmful, and localized quarantines.
	nStmt, _, err := r.Conn().Prepare(`
		SELECT level, review_status, payload_json
		FROM procedure_negative_evidence
		WHERE procedure_revision_id = ?
	`)
	if err != nil {
		return nil, err
	}
	nStmt.BindText(1, revID.String())
	for nStmt.Step() {
		level := nStmt.ColumnText(0)
		status := nStmt.ColumnText(1)
		payloadStr := nStmt.ColumnText(2)

		switch status {
		case "", string(model.ProcNegReviewPending):
			summary.NegativePendingCount++
		case string(model.ProcNegReviewUpheld):
			summary.NegativeUpheldCount++
		case string(model.ProcNegReviewDismissed), string(model.ProcNegReviewSuperseded):
			continue
		default:
			continue
		}

		if level == string(model.ProcNegativeIneffective) {
			summary.IneffectiveCount++
		} else {
			summary.HarmfulCount++
		}

		if level == string(model.ProcNegativeSuspectedHarm) {
			var neg model.ProcedureNegativeEvidence
			if json.Unmarshal([]byte(payloadStr), &neg) == nil && neg.LocalContext != nil {
				summary.QuarantinedContexts++
			}
		}
	}
	if err := nStmt.Err(); err != nil {
		nStmt.Close()
		return nil, err
	}
	nStmt.Close()

	hasSignal := summary.PublicationState != nil ||
		summary.RoutedCount > 0 ||
		summary.NegativePendingCount > 0 ||
		summary.NegativeUpheldCount > 0 ||
		summary.QuarantinedContexts > 0
	if !hasSignal {
		return nil, nil
	}
	return &summary, nil
}

// JobBudget constructs the durable job budget for procedure_distillation_v1.
func JobBudget(cfg config.LlmConfig, maxWallTime time.Duration) (llm.JobBudget, error) {
	maxWallMs, err := extract.CappedWallTimeMs(cfg, maxWallTime)
	if err != nil {
		return llm.JobBudget{}, err
	}
	maxItems := uint32(MaxBatchDigests)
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

// IdempotencyKey builds the canonical procedure_distillation_v1 idempotency key.
func IdempotencyKey(repoID model.RepositoryID, watermark uint64) string {
	return Kind + ":" + repoID.String() + ":" + strconv.FormatUint(watermark, 10)
}

func repoLastSucceededWatermark(r store.Reader, repoKey string, cfgHash [32]byte) (uint64, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT COALESCE(MAX(target_watermark), 0)
		FROM jobs
		WHERE kind = ? AND config_hash = ? AND target_revision = ? AND state = 'succeeded'
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	stmt.BindText(1, Kind)
	stmt.BindBlob(2, cfgHash[:])
	stmt.BindText(3, repoKey)
	if !stmt.Step() {
		return 0, stmt.Err()
	}
	v := stmt.ColumnInt64(0)
	if v < 0 {
		return 0, nil
	}
	return uint64(v), nil
}

func repoHasActiveJob(r store.Reader, repoKey string, cfgHash [32]byte) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT 1 FROM jobs
		WHERE kind = ? AND config_hash = ? AND target_revision = ? AND state IN ('queued', 'leased')
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, Kind)
	stmt.BindBlob(2, cfgHash[:])
	stmt.BindText(3, repoKey)
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func loadCoveredDistillKeys(r store.Reader, cfgHash [32]byte) (map[string]struct{}, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT idempotency_key FROM jobs WHERE kind = ? AND config_hash = ?`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, Kind)
	stmt.BindBlob(2, cfgHash[:])
	out := make(map[string]struct{})
	for stmt.Step() {
		out[stmt.ColumnText(0)] = struct{}{}
	}
	return out, stmt.Err()
}

// PlanJobsTx plans up to limit procedure_distillation_v1 jobs enforcing:
//   - Modes: Off (0 jobs), SeededOnly (requires existing/seeded procedure), ClusteredAuto
//   - Per-repository watermark cursor & single-active-job guard
//   - Initial (>=3 new, >=2 success>=60) vs Incremental (>=2 new) thresholds
func PlanJobsTx(
	r store.Reader,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	limit int,
	nowUS int64,
) ([]store.Job, error) {
	mode := cfg.Dreaming.ProcedureDistillationMode
	if limit <= 0 || !cfg.Llm.Enabled || mode == config.ProcedureDistillationOff {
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

	byRepo, err := CollectRepoDigests(r)
	if err != nil {
		return nil, err
	}
	if len(byRepo) == 0 {
		return nil, nil
	}
	covered, err := loadCoveredDistillKeys(r, effectiveConfigHash)
	if err != nil {
		return nil, err
	}

	repoIDs := make([]model.RepositoryID, 0, len(byRepo))
	for repoID := range byRepo {
		repoIDs = append(repoIDs, repoID)
	}
	slices.Sort(repoIDs)

	modelID := cfg.Llm.Model
	planned := make([]store.Job, 0, min(limit, len(repoIDs)))
	for _, repoID := range repoIDs {
		blocked, err := extract.IsRepositoryBlocked(r, repoID)
		if err != nil {
			return nil, err
		}
		if blocked {
			continue
		}
		entries := byRepo[repoID]
		repoKey := repoID.String()

		active, err := repoHasActiveJob(r, repoKey, effectiveConfigHash)
		if err != nil {
			return nil, err
		}
		if active {
			continue
		}
		lastWM, err := repoLastSucceededWatermark(r, repoKey, effectiveConfigHash)
		if err != nil {
			return nil, err
		}
		newItems := make([]RepoDigestEntry, 0, MaxBatchDigests)
		for _, entry := range entries {
			if entry.Seq > lastWM {
				newItems = append(newItems, entry)
				if len(newItems) >= MaxBatchDigests {
					break
				}
			}
		}
		if len(newItems) == 0 {
			continue
		}

		existingProcs, err := CollectExistingProcedures(r, repoID, false)
		if err != nil {
			return nil, err
		}
		hasExisting := len(existingProcs) > 0

		var eligible bool
		if hasExisting {
			eligible = len(newItems) >= MinNewDigestsIncremental
		} else if mode == config.ProcedureDistillationSeededOnly {
			eligible = false
		} else {
			successCount := 0
			for _, e := range newItems {
				if !e.IsFailureOnly {
					successCount++
				}
			}
			eligible = len(newItems) >= MinNewDigestsInitial && successCount >= MinSuccessDigestsInitial
		}
		if !eligible {
			continue
		}

		batchWM := max(newItems[len(newItems)-1].Seq, 1)
		key := IdempotencyKey(repoID, batchWM)
		if _, exists := covered[key]; exists {
			continue
		}
		covered[key] = struct{}{}
		mCopy := modelID
		planned = append(planned, store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    key,
			Kind:              Kind,
			TargetRevision:    repoKey,
			TargetWatermark:   int64(batchWM),
			TargetGeneration:  1,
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
			break
		}
	}
	return planned, nil
}

func selectBatchAndHistory(r store.Reader, job store.Job) (model.RepositoryID, []RepoDigestEntry, []RepoDigestEntry, bool, error) {
	repoID, err := model.ParseRepositoryID(job.TargetRevision)
	if err != nil {
		return "", nil, nil, false, nil
	}
	blocked, err := extract.IsRepositoryBlocked(r, repoID)
	if err != nil {
		return "", nil, nil, false, err
	}
	if blocked {
		return "", nil, nil, false, nil
	}
	byRepo, err := CollectRepoDigests(r)
	if err != nil {
		return "", nil, nil, false, err
	}
	entries := byRepo[repoID]
	if len(entries) == 0 {
		return "", nil, nil, false, nil
	}
	targetWM := uint64(max(job.TargetWatermark, 0))
	prevWM, err := repoLastSucceededWatermark(r, job.TargetRevision, job.ConfigHash)
	if err != nil {
		return "", nil, nil, false, err
	}

	var newBatch, history []RepoDigestEntry
	for _, entry := range entries {
		if entry.Seq > targetWM {
			continue
		}
		if entry.Seq > prevWM {
			newBatch = append(newBatch, entry)
		} else {
			history = append(history, entry)
		}
	}
	if len(newBatch) == 0 {
		return "", nil, nil, false, nil
	}
	if len(newBatch) > MaxBatchDigests {
		newBatch = newBatch[:MaxBatchDigests]
	}
	existingProcs, err := CollectExistingProcedures(r, repoID, false)
	if err != nil {
		return "", nil, nil, false, err
	}
	if len(existingProcs) > 0 {
		if len(newBatch) < MinNewDigestsIncremental {
			return "", nil, nil, false, nil
		}
	} else {
		successCount := 0
		for _, e := range newBatch {
			if !e.IsFailureOnly {
				successCount++
			}
		}
		if len(newBatch) < MinNewDigestsInitial || successCount < MinSuccessDigestsInitial {
			return "", nil, nil, false, nil
		}
	}
	return repoID, newBatch, history, true, nil
}

// IsCurrentTx reports whether job still has an eligible non-empty new digest batch up to target_watermark.
func IsCurrentTx(r store.Reader, job store.Job) (bool, error) {
	if job.Kind != Kind || job.AlgorithmRevision != Kind {
		return false, nil
	}
	_, _, _, ok, err := selectBatchAndHistory(r, job)
	return ok, err
}

// TargetRepositoryAndRefs resolves the repository and sorted union of direct refs for job.
func TargetRepositoryAndRefs(r store.Reader, job store.Job) (model.RepositoryID, []string, bool, error) {
	repoID, newBatch, history, ok, err := selectBatchAndHistory(r, job)
	if err != nil || !ok {
		return "", nil, false, err
	}
	return repoID, collectSourceRefs(newBatch, history), true, nil
}

func collectSourceRefs(groups ...[]RepoDigestEntry) []string {
	set := make(map[string]struct{})
	for _, g := range groups {
		for _, entry := range g {
			for _, ref := range entry.Digest.SelectedDirectRefs {
				set[ref] = struct{}{}
			}
		}
	}
	return sortedKeys(set)
}

func pushUniqueCapped(list *codec.NonNilSlice[string], value string, capN int) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(*list) >= capN || slices.Contains(*list, trimmed) {
		return
	}
	*list = append(*list, trimmed)
}

// ApplyProcedurePatchOps applies all 11 ProcedurePatchOp variants onto a deep clone of base,
// enforcing list caps (when.*<=8, stages<=5, pitfalls<=4, avoid<=8, branches<=8x5),
// safely ignoring out-of-range replace_stage indices, and validating quality & domain invariants.
// Returns (zero, false) when ops produces no change or fails validation.
func ApplyProcedurePatchOps(
	base model.ProcedureDraft,
	ops []llm.ProcedurePatchOp,
	evidenceRefs []string,
) (model.ProcedureDraft, bool) {
	if len(ops) == 0 {
		return model.ProcedureDraft{}, false
	}
	next := extract.CloneProcedureDraft(base)
	for _, op := range ops {
		switch op.Op {
		case llm.PatchOpSetDescription:
			if s := strings.TrimSpace(op.Summary); s != "" {
				next.Summary = s
			}
		case llm.PatchOpAddWhenGoal:
			pushUniqueCapped(&next.When.Goals, op.Value, 8)
		case llm.PatchOpAddWhenSignal:
			pushUniqueCapped(&next.When.Signals, op.Value, 8)
		case llm.PatchOpAddWhenTarget:
			pushUniqueCapped(&next.When.Targets, op.Value, 8)
		case llm.PatchOpAddWhenRequire:
			pushUniqueCapped(&next.When.Requires, op.Value, 8)
		case llm.PatchOpAddWhenExclude:
			pushUniqueCapped(&next.When.Excludes, op.Value, 8)
		case llm.PatchOpReplaceStage:
			if op.Index >= 0 && op.Index < len(next.Actions.Stages) {
				if s := strings.TrimSpace(op.Stage); s != "" {
					next.Actions.Stages[op.Index] = s
				}
			} else {
				slog.Debug("skipped out-of-range replace_stage patch op",
					"index", op.Index, "stages_len", len(next.Actions.Stages))
			}
		case llm.PatchOpAppendStage:
			pushUniqueCapped(&next.Actions.Stages, op.Stage, 5)
		case llm.PatchOpAppendPitfall:
			pushUniqueCapped(&next.Pitfalls, op.Pitfall, 4)
		case llm.PatchOpAppendAvoid:
			pushUniqueCapped(&next.Actions.Avoid, op.Item, 8)
		case llm.PatchOpUpsertBranch:
			cleanLabel := strings.TrimSpace(op.Label)
			cleanStages := make(codec.NonNilSlice[string], 0, min(len(op.Stages), 5))
			for _, s := range op.Stages {
				if t := strings.TrimSpace(s); t != "" {
					cleanStages = append(cleanStages, t)
					if len(cleanStages) >= 5 {
						break
					}
				}
			}
			if cleanLabel == "" || len(cleanStages) == 0 {
				continue
			}
			updated := false
			for i := range next.Actions.Branches {
				if next.Actions.Branches[i].Label == cleanLabel {
					next.Actions.Branches[i].Stages = cleanStages
					updated = true
					break
				}
			}
			if !updated && len(next.Actions.Branches) < 8 {
				next.Actions.Branches = append(next.Actions.Branches, model.ProcedureBranch{
					Label:     cleanLabel,
					Condition: model.DefaultProcedureConstraintExpr(true),
					Stages:    cleanStages,
				})
			}
		}
	}
	next.EvidenceRefs = codec.NonNilSlice[string](sortedUniqueStrings(evidenceRefs))
	extract.NormalizeProcedureDraft(&next)
	if next.Equal(base) || !textguard.ValidateProcedureContentQuality(next) {
		return model.ProcedureDraft{}, false
	}
	if err := next.Validate(); err != nil {
		return model.ProcedureDraft{}, false
	}
	return next, true
}

// BuildValidatedProcedureDraft converts ProviderProcedureContent into a normalized,
// quality-checked, domain-validated ProcedureDraft (rejecting any non-nil stage_alignment).
func BuildValidatedProcedureDraft(
	scope model.Scope,
	content llm.ProviderProcedureContent,
	evidenceRefs []string,
) (model.ProcedureDraft, bool) {
	if content.StageAlignment != nil {
		return model.ProcedureDraft{}, false
	}
	draft := model.ProcedureDraft{
		Scope:               scope,
		Title:               content.Title,
		Summary:             content.Summary,
		Kind:                content.ProcedureKind,
		When:                content.When,
		ConditionIRVersion:  1,
		ApplicabilityExpr:   content.ApplicabilityExpr,
		AvoidExpr:           content.AvoidExpr,
		CompletionExpr:      content.CompletionExpr,
		StageAlignment:      nil,
		Actions:             content.Actions,
		Done:                content.Done,
		Pitfalls:            codec.NonNilSlice[string](slices.Clone(content.Pitfalls)),
		EvidenceRefs:        codec.NonNilSlice[string](sortedUniqueStrings(evidenceRefs)),
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	extract.NormalizeProcedureDraft(&draft)
	if !textguard.ValidateProcedureContentQuality(draft) {
		return model.ProcedureDraft{}, false
	}
	if err := draft.Validate(); err != nil {
		return model.ProcedureDraft{}, false
	}
	return draft, true
}

// PairTopicSimilarity computes lexical or hybrid (0.65*max(cos,0) + 0.35*lex) similarity
// along with the corresponding admission threshold (0.22 lexical / 0.42 hybrid).
func PairTopicSimilarity(
	leftFeatures, rightFeatures map[string]struct{},
	leftVec, rightVec []float32,
) (score float64, threshold float64) {
	lex := extract.LexicalSimilarity(leftFeatures, rightFeatures)
	if len(leftVec) > 0 && len(rightVec) > 0 {
		cos := max(extract.CosineSimilarity(leftVec, rightVec), 0.0)
		return 0.65*cos + 0.35*lex, TopicHybridThreshold
	}
	return lex, TopicLexicalThreshold
}

// SelectFocusedCluster performs pre-LLM hybrid topic clustering:
//   - Phase 1: Match newBatch against existing/seeded procedures first.
//   - Phase 2 (ClusteredAuto only): Largest cohesive connected component over
//     newBatch + last 24 history digests with size >= 2, >= 1 new, and >= 1 non-failure.
//   - Returns nil for isolated unrelated tasks (allowing 0-LLM watermark advance!).
func SelectFocusedCluster(
	newBatch []RepoDigestEntry,
	history []RepoDigestEntry,
	existing []ExistingProcedureEntry,
	mode config.ProcedureDistillationMode,
	digestVecs map[string][]float32,
	existingVecs map[string][]float32,
) *FocusedCluster {
	if len(newBatch) == 0 || mode == config.ProcedureDistillationOff {
		return nil
	}

	// Phase 1: Prefer matching existing / seeded procedures.
	matchedNew := make(map[int]struct{})
	matchedExisting := make(map[int]struct{})
	for ni, entry := range newBatch {
		nvec := digestVecs[entry.DigestID.String()]
		for ei, proc := range existing {
			evec := existingVecs[proc.CandidateID]
			sim, thresh := PairTopicSimilarity(entry.Features, proc.Features, nvec, evec)
			if sim >= thresh {
				matchedNew[ni] = struct{}{}
				matchedExisting[ei] = struct{}{}
			}
		}
	}
	if len(matchedNew) > 0 {
		focusedNew := make([]RepoDigestEntry, 0, len(matchedNew))
		for i := range newBatch {
			if _, ok := matchedNew[i]; ok {
				focusedNew = append(focusedNew, newBatch[i])
			}
		}
		focusedExisting := make([]ExistingProcedureEntry, 0, len(matchedExisting))
		for i := range existing {
			if _, ok := matchedExisting[i]; ok {
				focusedExisting = append(focusedExisting, existing[i])
			}
		}
		features := unionDigestFeatures(focusedNew)
		supporting := SelectSupportingDigests(history, focusedExisting, features)
		return &FocusedCluster{
			NewDigests:         focusedNew,
			SupportingDigests:  supporting,
			ExistingProcedures: SelectExistingForPrompt(focusedExisting, features),
		}
	}
	if mode == config.ProcedureDistillationSeededOnly {
		return nil
	}

	// Phase 2: Connected components over newBatch + up to 24 most recent history digests.
	type poolItem struct {
		isNew bool
		entry RepoDigestEntry
	}
	histStart := 0
	if len(history) > MaxClusterHistoryDigests {
		histStart = len(history) - MaxClusterHistoryDigests
	}
	pool := make([]poolItem, 0, len(newBatch)+(len(history)-histStart))
	for _, e := range newBatch {
		pool = append(pool, poolItem{isNew: true, entry: e})
	}
	for _, e := range history[histStart:] {
		pool = append(pool, poolItem{isNew: false, entry: e})
	}

	n := len(pool)
	visited := make([]bool, n)
	var (
		hasBest      bool
		bestCompSize int
		bestNewCount int
		bestComp     []int
	)
	for start := 0; start < len(newBatch); start++ {
		if visited[start] {
			continue
		}
		queue := []int{start}
		visited[start] = true
		var comp []int
		for len(queue) > 0 {
			u := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			comp = append(comp, u)
			uVec := digestVecs[pool[u].entry.DigestID.String()]
			for v := 0; v < n; v++ {
				if visited[v] {
					continue
				}
				vVec := digestVecs[pool[v].entry.DigestID.String()]
				sim, thresh := PairTopicSimilarity(pool[u].entry.Features, pool[v].entry.Features, uVec, vVec)
				if sim >= thresh {
					visited[v] = true
					queue = append(queue, v)
				}
			}
		}
		hasSuccess := false
		newCount := 0
		for _, idx := range comp {
			if !pool[idx].entry.IsFailureOnly {
				hasSuccess = true
			}
			if pool[idx].isNew {
				newCount++
			}
		}
		if len(comp) >= MinCorroboratingDigestsAdd && hasSuccess {
			if !hasBest || len(comp) > bestCompSize || (len(comp) == bestCompSize && newCount > bestNewCount) {
				hasBest = true
				bestCompSize = len(comp)
				bestNewCount = newCount
				bestComp = comp
			}
		}
	}
	if !hasBest {
		return nil
	}

	slices.SortFunc(bestComp, func(a, b int) int {
		if c := cmp.Compare(pool[a].entry.Seq, pool[b].entry.Seq); c != 0 {
			return c
		}
		return strings.Compare(pool[a].entry.DigestID.String(), pool[b].entry.DigestID.String())
	})
	var focusedNew, focusedSupport []RepoDigestEntry
	for _, idx := range bestComp {
		if pool[idx].isNew {
			if len(focusedNew) < MaxBatchDigests {
				focusedNew = append(focusedNew, pool[idx].entry)
			}
		} else {
			if len(focusedSupport) < MaxSupportingDigests {
				focusedSupport = append(focusedSupport, pool[idx].entry)
			}
		}
	}
	if len(focusedNew) == 0 {
		return nil
	}
	features := unionDigestFeatures(focusedNew, focusedSupport)
	return &FocusedCluster{
		NewDigests:         focusedNew,
		SupportingDigests:  focusedSupport,
		ExistingProcedures: SelectExistingForPrompt(existing, features),
	}
}

func unionDigestFeatures(groups ...[]RepoDigestEntry) map[string]struct{} {
	out := make(map[string]struct{})
	for _, g := range groups {
		for _, e := range g {
			for k := range e.Features {
				out[k] = struct{}{}
			}
		}
	}
	return out
}

// SelectExistingForPrompt selects up to MaxExistingProcedures (10) procedures for the LLM prompt.
func SelectExistingForPrompt(existing []ExistingProcedureEntry, batchFeatures map[string]struct{}) []ExistingProcedureEntry {
	out := slices.Clone(existing)
	if len(out) <= MaxExistingProcedures {
		slices.SortFunc(out, func(a, b ExistingProcedureEntry) int {
			if c := cmp.Compare(b.CreatedAtUS, a.CreatedAtUS); c != 0 {
				return c
			}
			return strings.Compare(a.CandidateID, b.CandidateID)
		})
		return out
	}
	slices.SortFunc(out, func(a, b ExistingProcedureEntry) int {
		sa := extract.LexicalSimilarity(batchFeatures, a.Features)
		sb := extract.LexicalSimilarity(batchFeatures, b.Features)
		if c := cmp.Compare(sb, sa); c != 0 {
			return c
		}
		if c := cmp.Compare(b.CreatedAtUS, a.CreatedAtUS); c != 0 {
			return c
		}
		return strings.Compare(a.CandidateID, b.CandidateID)
	})
	return out[:MaxExistingProcedures]
}

// SelectSupportingDigests selects up to MaxSupportingDigests (6) historical digests,
// prioritizing lineage digests cited by existing procedures, then lexical similarity, score, and seq.
func SelectSupportingDigests(
	history []RepoDigestEntry,
	existing []ExistingProcedureEntry,
	batchFeatures map[string]struct{},
) []RepoDigestEntry {
	if len(history) == 0 {
		return nil
	}
	lineage := make(map[string]struct{})
	for _, proc := range existing {
		for _, ref := range proc.EvidenceRefs {
			lineage[ref] = struct{}{}
		}
	}
	type ranked struct {
		inLineage bool
		sim       float64
		score     uint8
		entry     RepoDigestEntry
	}
	items := make([]ranked, 0, len(history))
	for _, entry := range history {
		_, inLin := lineage[entry.DigestID.String()]
		score := uint8(60)
		if entry.Digest.Application.OutcomeScore != nil {
			score = *entry.Digest.Application.OutcomeScore
		}
		items = append(items, ranked{
			inLineage: inLin,
			sim:       extract.LexicalSimilarity(batchFeatures, entry.Features),
			score:     score,
			entry:     entry,
		})
	}
	slices.SortFunc(items, func(a, b ranked) int {
		if a.inLineage != b.inLineage {
			if a.inLineage {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.sim, a.sim); c != 0 {
			return c
		}
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		if c := cmp.Compare(b.entry.Seq, a.entry.Seq); c != 0 {
			return c
		}
		return strings.Compare(a.entry.DigestID.String(), b.entry.DigestID.String())
	})
	limit := min(len(items), MaxSupportingDigests)
	out := make([]RepoDigestEntry, limit)
	for i := 0; i < limit; i++ {
		out[i] = items[i].entry
	}
	return out
}

// SelectOpSourceRefs selects bounded (<= 12) valid source refs for a distillation op,
// falling back to up to FallbackRefsPerDigest (4) refs from each cited digest.
func SelectOpSourceRefs(
	citedDigests []string,
	citedRefs []string,
	digestMap map[string]*RepoDigestEntry,
) []string {
	valid := make(map[string]struct{})
	fallback := make([]string, 0)
	for _, sdig := range citedDigests {
		entry, ok := digestMap[sdig]
		if !ok {
			continue
		}
		for _, r := range entry.Digest.SelectedDirectRefs {
			valid[r] = struct{}{}
		}
		limit := min(len(entry.Digest.SelectedDirectRefs), FallbackRefsPerDigest)
		fallback = append(fallback, entry.Digest.SelectedDirectRefs[:limit]...)
	}

	chosen := make([]string, 0, len(citedRefs))
	for _, r := range citedRefs {
		if _, ok := valid[r]; ok {
			chosen = append(chosen, r)
		}
	}
	chosen = sortedUniqueStrings(chosen)
	if len(chosen) > extract.MaxProposalSourceRefs {
		chosen = chosen[:extract.MaxProposalSourceRefs]
	}
	if len(chosen) > 0 {
		return chosen
	}
	fallback = sortedUniqueStrings(fallback)
	if len(fallback) > extract.MaxProposalSourceRefs {
		fallback = fallback[:extract.MaxProposalSourceRefs]
	}
	return fallback
}

// CollectOpCandidateRefs collects the candidate source refs touched by one distillation op
// for deletion admission validation.
func CollectOpCandidateRefs(
	op llm.ProcedureDistillationOp,
	existingMap map[string]ExistingProcedureEntry,
	digestMap map[string]*RepoDigestEntry,
	newDigestIDs []string,
) []string {
	refs := make(map[string]struct{})
	cited := make([]string, 0, len(op.SupportingDigests))
	for _, id := range op.SupportingDigests {
		if _, ok := digestMap[id]; ok {
			cited = append(cited, id)
		}
	}
	cited = sortedUniqueStrings(cited)
	if len(cited) == 0 && op.Action != llm.DistillActionAdd {
		cited = slices.Clone(newDigestIDs)
	}
	if op.Action != llm.DistillActionSkip {
		for _, r := range SelectOpSourceRefs(cited, op.SupportingRefs, digestMap) {
			refs[r] = struct{}{}
		}
	}
	if op.TargetID != nil {
		if existing, ok := existingMap[*op.TargetID]; ok && existing.TargetKind == ExistingTargetPending && existing.PendingProp != nil {
			for _, r := range existing.PendingProp.SourceCohortRefs {
				refs[r] = struct{}{}
			}
		}
	}
	return sortedKeys(refs)
}

// ApplyDistillationOps executes distillation ops enforcing multi-digest/non-failure Add gates,
// time-order Update guard, 11-op surgical patch preference, rewrite collapse guard, and ManualRequired routing.
func ApplyDistillationOps(
	emitter *extract.ProposalEmitter,
	repoID model.RepositoryID,
	ops []llm.ProcedureDistillationOp,
	existingMap map[string]ExistingProcedureEntry,
	digestMap map[string]*RepoDigestEntry,
	newDigestIDs []string,
	latestEpisodeTimeUS int64,
) (int, []extract.CorroboratedProposal, error) {
	usedTargets := make(map[string]struct{})
	var corroborated []extract.CorroboratedProposal
	applied, err := ApplyDistillationOpsWithTargets(
		emitter,
		repoID,
		ops,
		existingMap,
		digestMap,
		newDigestIDs,
		latestEpisodeTimeUS,
		usedTargets,
		&corroborated,
	)
	return applied, corroborated, err
}

// ApplyDistillationOpsWithTargets executes ops sharing caller-managed usedTargets and corroborated slices
// (used when >256 refs across ops degrades to per-op deletion admission validation).
func ApplyDistillationOpsWithTargets(
	emitter *extract.ProposalEmitter,
	repoID model.RepositoryID,
	ops []llm.ProcedureDistillationOp,
	existingMap map[string]ExistingProcedureEntry,
	digestMap map[string]*RepoDigestEntry,
	newDigestIDs []string,
	latestEpisodeTimeUS int64,
	usedTargets map[string]struct{},
	corroborated *[]extract.CorroboratedProposal,
) (int, error) {
	applied := 0
	for _, op := range ops {
		citedDigests := make([]string, 0, len(op.SupportingDigests))
		for _, id := range op.SupportingDigests {
			if _, ok := digestMap[id]; ok {
				citedDigests = append(citedDigests, id)
			}
		}
		citedDigests = sortedUniqueStrings(citedDigests)

		switch op.Action {
		case llm.DistillActionSkip:
			if op.TargetID == nil {
				continue
			}
			tid := *op.TargetID
			if _, used := usedTargets[tid]; used {
				continue
			}
			digests := citedDigests
			if len(digests) == 0 {
				digests = slices.Clone(newDigestIDs)
			}
			if len(digests) == 0 {
				continue
			}
			existing, ok := existingMap[tid]
			if !ok || existing.TargetKind != ExistingTargetPending || existing.PendingProp == nil {
				continue
			}
			hasNewDigest := false
			for _, d := range digests {
				if !slices.Contains(existing.PendingProp.EvidenceRefs, d) {
					hasNewDigest = true
					break
				}
			}
			if !hasNewDigest {
				continue
			}
			nextRev, err := emitter.EmitPendingSuccessor(existing.PendingProp.ProposalID, nil, digests, nil)
			if err != nil {
				return applied, err
			}
			if nextRev != nil {
				*corroborated = append(*corroborated, extract.CorroboratedProposal{
					ProposalID: existing.PendingProp.ProposalID,
					RevisionID: *nextRev,
				})
				usedTargets[tid] = struct{}{}
				applied++
			}

		case llm.DistillActionAdd:
			if len(citedDigests) < MinCorroboratingDigestsAdd {
				slog.Info("blocked procedure distillation add without multi-digest corroboration",
					"repo", repoID, "cited", len(citedDigests))
				continue
			}
			hasSuccess := false
			for _, id := range citedDigests {
				if entry, ok := digestMap[id]; ok && !entry.IsFailureOnly {
					hasSuccess = true
					break
				}
			}
			if !hasSuccess {
				slog.Info("blocked procedure distillation add backed only by failed episodes", "repo", repoID)
				continue
			}
			if op.Procedure == nil {
				continue
			}
			sourceRefs := SelectOpSourceRefs(citedDigests, op.SupportingRefs, digestMap)
			if len(sourceRefs) == 0 {
				continue
			}
			draft, ok := BuildValidatedProcedureDraft(model.RepositoryScope(repoID), *op.Procedure, sourceRefs)
			if !ok {
				continue
			}
			draftCopy := extract.CloneProcedureDraft(draft)
			payload := model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation: model.ProposalOpCreate,
					Draft:     &draftCopy,
				},
			}
			okSubmit, err := emitter.SubmitProposal(
				citedDigests,
				sourceRefs,
				model.ProposalTargetProcedure,
				nil,
				nil,
				model.ProposalOpCreate,
				payload,
			)
			if err != nil {
				return applied, err
			}
			if okSubmit {
				applied++
			}

		case llm.DistillActionUpdate:
			if op.TargetID == nil {
				continue
			}
			tid := *op.TargetID
			if _, used := usedTargets[tid]; used {
				continue
			}
			existing, ok := existingMap[tid]
			if !ok {
				continue
			}
			if latestEpisodeTimeUS < existing.CreatedAtUS {
				slog.Warn("blocked procedure distillation update from older episode batch",
					"repo", repoID, "target", tid,
					"latest_episode_time_us", latestEpisodeTimeUS,
					"target_created_at_us", existing.CreatedAtUS)
				continue
			}
			digests := citedDigests
			if len(digests) == 0 {
				digests = slices.Clone(newDigestIDs)
			}
			sourceRefs := SelectOpSourceRefs(digests, op.SupportingRefs, digestMap)
			mergedRefs := extract.MergeBoundedRefs(existing.Draft.EvidenceRefs, sourceRefs, MaxDomainRefs)

			var (
				draft   model.ProcedureDraft
				draftOK bool
			)
			if len(op.PatchOps) > 0 {
				draft, draftOK = ApplyProcedurePatchOps(existing.Draft, op.PatchOps, mergedRefs)
			} else if op.Procedure != nil {
				draft, draftOK = BuildValidatedProcedureDraft(existing.Draft.Scope, *op.Procedure, mergedRefs)
				if draftOK && textguard.ProcedureRewriteCollapsesContent(existing.Draft, draft) {
					slog.Warn("blocked collapsing procedure full rewrite", "repo", repoID, "target", tid)
					draftOK = false
				}
			}
			if !draftOK {
				continue
			}

			var updated bool
			switch existing.TargetKind {
			case ExistingTargetPending:
				prop := existing.PendingProp
				if prop == nil || prop.Payload.Kind != model.ProposalTargetProcedure || prop.Payload.Procedure == nil {
					continue
				}
				var nextOp model.ProposalOperation
				switch prop.Payload.Procedure.Operation {
				case model.ProposalOpCreate:
					nextOp = model.ProposalOpCreate
				case model.ProposalOpReplace:
					nextOp = model.ProposalOpReplace
				default:
					continue
				}
				draftCopy := extract.CloneProcedureDraft(draft)
				nextPayload := model.ProposalPayload{
					Kind: model.ProposalTargetProcedure,
					Procedure: &model.ProcedureProposalPayload{
						Operation: nextOp,
						Draft:     &draftCopy,
					},
				}
				nextRev, err := emitter.EmitPendingSuccessor(prop.ProposalID, &nextPayload, digests, sourceRefs)
				if err != nil {
					return applied, err
				}
				if nextRev != nil {
					*corroborated = append(*corroborated, extract.CorroboratedProposal{
						ProposalID: prop.ProposalID,
						RevisionID: *nextRev,
					})
					updated = true
				}

			case ExistingTargetActive:
				procRev := existing.ActiveProc
				if procRev == nil {
					continue
				}
				draftCopy := extract.CloneProcedureDraft(draft)
				targetID := &model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: procRev.ProcedureID}
				baseRev := procRev.RevisionID
				var err error
				updated, err = emitter.SubmitProposal(
					digests,
					sourceRefs,
					model.ProposalTargetProcedure,
					targetID,
					&baseRev,
					model.ProposalOpReplace,
					model.ProposalPayload{
						Kind: model.ProposalTargetProcedure,
						Procedure: &model.ProcedureProposalPayload{
							Operation: model.ProposalOpReplace,
							Draft:     &draftCopy,
						},
					},
				)
				if err != nil {
					return applied, err
				}
			}
			if updated {
				usedTargets[tid] = struct{}{}
				applied++
			}
		}
	}
	return applied, nil
}

// Service orchestrates Stage 4 cross-episode procedure distillation directly against internal/store.
type Service struct {
	store     *store.Store
	client    llm.SemanticClient
	embClient llm.EmbeddingClient
	clock     llm.Clock
}

// NewService constructs a distillation Service.
func NewService(
	st *store.Store,
	client llm.SemanticClient,
	embClient llm.EmbeddingClient,
	clock llm.Clock,
) *Service {
	if clock == nil {
		clock = llm.SystemClock{}
	}
	return &Service{
		store:     st,
		client:    client,
		embClient: embClient,
		clock:     clock,
	}
}

// PlanJobs scans repositories and plans up to limit procedure_distillation_v1 jobs.
func (s *Service) PlanJobs(
	ctx context.Context,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	limit int,
	nowUS int64,
) ([]store.Job, error) {
	if limit <= 0 || !cfg.Llm.Enabled || s.client == nil ||
		cfg.Dreaming.ProcedureDistillationMode == config.ProcedureDistillationOff {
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

// IsCurrent reports whether job still points to a valid unconsumed digest batch.
func (s *Service) IsCurrent(ctx context.Context, job store.Job) (bool, error) {
	var cur bool
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		cur, txErr = IsCurrentTx(rx, job)
		return txErr
	})
	return cur, err
}

// Execute runs procedure_distillation_v1 for job:
//   - Pre-LLM hybrid topic clustering advances the watermark with 0 LLM calls when tasks are isolated!
//   - Injects real usage & negative-evidence telemetry into existing_procedures.
//   - Releases DB read handles before any HTTP call.
//   - Enforces SeededOnly (strips Add ops), Off (no ops), >256 refs per-op deletion admission degradation,
//     all 11 ProcedurePatchOps, and ProcedureRewriteCollapsesContent guard.
func (s *Service) Execute(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	occurredAtUS int64,
	admit extract.RefsAdmissionFunc,
) (Outcome, error) {
	if occurredAtUS == 0 {
		occurredAtUS = s.clock.NowUS()
	}
	mode := cfg.Dreaming.ProcedureDistillationMode

	// Phase 1: Short ReadTx to load new batch, history, and existing procedures + usage telemetry.
	var (
		repoID      model.RepositoryID
		rawNewBatch []RepoDigestEntry
		history     []RepoDigestEntry
		allExisting []ExistingProcedureEntry
		found       bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		repoID, rawNewBatch, history, found, err = selectBatchAndHistory(rx, job)
		if err != nil || !found {
			return err
		}
		allExisting, err = CollectExistingProcedures(rx, repoID, true)
		return err
	}); err != nil {
		return Outcome{}, err
	}
	if !found {
		return Outcome{}, ErrBaseConflict
	}

	// Phase 2: Pre-HTTP direct SQLite gate + optional embedding (outside DB tx) + pre-LLM clustering.
	preEmbedAccess := buildClusterAccessInput(repoID, rawNewBatch, historyTail(history), existingHead(allExisting))
	checkPreEmbed := func(callCtx context.Context) error {
		return extract.CheckAccess(callCtx, s.store, preEmbedAccess, admit)
	}
	if err := checkPreEmbed(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{}, ctxErr
		}
		return Outcome{}, wrapBaseConflict(err)
	}
	digestVecs, existingVecs, err := s.embedDistillationTexts(
		ctx, cfg.Embedding, rawNewBatch, history, allExisting, checkPreEmbed,
	)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{}, ctxErr
		}
		return Outcome{}, wrapBaseConflict(err)
	}
	if err := ctx.Err(); err != nil {
		return Outcome{}, err
	}
	cluster := SelectFocusedCluster(rawNewBatch, history, allExisting, mode, digestVecs, existingVecs)
	if cluster == nil {
		// Isolated unrelated digests (or Off/SeededOnly with no match): advance watermark with 0 LLM cost!
		resultRef := fmt.Sprintf("%s:0", repoID)
		if err := s.commitTerminalJob(ctx, job, preEmbedAccess, occurredAtUS, resultRef); err != nil {
			return Outcome{}, err
		}
		return Outcome{
			Usage:          llm.Usage{},
			AppliedCount:   0,
			ZeroLLMAdvance: true,
			ResultRef:      resultRef,
		}, nil
	}

	if s.client == nil {
		return Outcome{}, ErrInvalidInput
	}

	// Phase 3: Short ReadTx to compute latest_episode_time_us and repository_name, then release before HTTP.
	newBatch := cluster.NewDigests
	supporting := cluster.SupportingDigests
	existingForPrompt := cluster.ExistingProcedures

	var (
		latestEpisodeTimeUS int64
		repositoryName      *string
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for i, entry := range newBatch {
			t := extract.EpisodeEventTimeUS(rx, entry.Digest, occurredAtUS)
			if i == 0 || t > latestEpisodeTimeUS {
				latestEpisodeTimeUS = t
			}
		}
		if len(newBatch) == 0 {
			latestEpisodeTimeUS = occurredAtUS
		}
		repositoryName = extract.RepositoryDisplayName(rx, repoID)
		return nil
	}); err != nil {
		return Outcome{}, err
	}

	promptExisting := make([]llm.ProcedureDistillationExisting, len(existingForPrompt))
	for i, e := range existingForPrompt {
		promptExisting[i] = e.ToPromptExisting(latestEpisodeTimeUS)
	}
	promptNew := make([]llm.ProcedureDistillationDigest, len(newBatch))
	for i, e := range newBatch {
		promptNew[i] = e.ToPromptDigest()
	}
	promptSupport := make([]llm.ProcedureDistillationDigest, len(supporting))
	for i, e := range supporting {
		promptSupport[i] = e.ToPromptDigest()
	}

	input := llm.ProcedureDistillationInput{
		RepositoryName:      repositoryName,
		LatestEpisodeTimeUS: latestEpisodeTimeUS,
		ExistingProcedures:  promptExisting,
		NewDigests:          promptNew,
		SupportingDigests:   promptSupport,
	}

	promptAccess := buildClusterAccessInput(repoID, newBatch, supporting, existingForPrompt)
	checkAll := func(callCtx context.Context) error {
		return extract.CheckAccess(callCtx, s.store, promptAccess, admit)
	}
	maxOut := resolveJobMaxOutputTokens(job.BudgetJSON, MaxOutputTokens)

	// Phase 4: Pre-HTTP direct SQLite gate + LLM DistillProcedures call (outside DB tx).
	if err := checkAll(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{}, ctxErr
		}
		return Outcome{}, wrapBaseConflict(err)
	}
	distillOut, usage, err := s.client.DistillProcedures(ctx, input, maxOut, checkAll)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{Usage: usage}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{Usage: usage}, ctxErr
		}
		slog.Warn("procedure distillation provider call failed", "repo", repoID, "error", err)
		if errors.Is(err, llm.ErrSchema) {
			return Outcome{Usage: usage}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
		return Outcome{Usage: usage}, wrapBaseConflict(err)
	}

	// Phase 5: Post-HTTP direct SQLite + optional callback admission check.
	if err := ctx.Err(); err != nil {
		return Outcome{Usage: usage}, err
	}
	if err := checkAll(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{Usage: usage}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{Usage: usage}, ctxErr
		}
		return Outcome{Usage: usage}, wrapBaseConflict(err)
	}

	ops := distillOut.Ops
	if len(ops) > MaxOpsPerCall {
		ops = ops[:MaxOpsPerCall]
	}

	// Phase 6: Single atomic write transaction for proposals (with >256 refs per-op fallback) + terminal job.
	var (
		applied      int
		corroborated []extract.CorroboratedProposal
		resultRef    string
	)
	if err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
			return ErrBaseConflict
		}
		stillCurrent, err := IsCurrentTx(tx, job)
		if err != nil {
			return err
		}
		if !stillCurrent {
			return ErrBaseConflict
		}
		blocked, err := extract.AccessBlockedInDB(tx, promptAccess)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBaseConflict
		}

		if len(ops) > 0 && mode != config.ProcedureDistillationOff {
			filteredOps := make([]llm.ProcedureDistillationOp, 0, len(ops))
			for _, op := range ops {
				if mode == config.ProcedureDistillationSeededOnly && op.Action == llm.DistillActionAdd {
					continue
				}
				filteredOps = append(filteredOps, op)
			}

			if len(filteredOps) > 0 {
				freshExisting, err := CollectExistingProcedures(tx, repoID, false)
				if err != nil {
					return err
				}
				existingMap := make(map[string]ExistingProcedureEntry, len(freshExisting))
				for _, e := range freshExisting {
					existingMap[e.CandidateID] = e
				}
				digestMap := make(map[string]*RepoDigestEntry, len(newBatch)+len(supporting))
				for i := range newBatch {
					digestMap[newBatch[i].DigestID.String()] = &newBatch[i]
				}
				for i := range supporting {
					digestMap[supporting[i].DigestID.String()] = &supporting[i]
				}
				newDigestIDs := make([]string, len(newBatch))
				for i, e := range newBatch {
					newDigestIDs[i] = e.DigestID.String()
				}

				candRefSet := make(map[string]struct{})
				for _, op := range filteredOps {
					for _, r := range CollectOpCandidateRefs(op, existingMap, digestMap, newDigestIDs) {
						candRefSet[r] = struct{}{}
					}
				}
				candRefs := sortedKeys(candRefSet)

				if len(candRefs) > 0 && len(candRefs) <= MaxDomainRefs {
					delAdmission, err := extract.LoadDeletionAdmission(tx, candRefs)
					if err != nil {
						return err
					}
					emitter := extract.NewProposalEmitter(tx, delAdmission, occurredAtUS, Kind, nil)
					applied, corroborated, err = ApplyDistillationOps(
						emitter, repoID, filteredOps, existingMap, digestMap, newDigestIDs, latestEpisodeTimeUS,
					)
					if err != nil {
						return err
					}
				} else if len(candRefs) > MaxDomainRefs {
					// >256 refs across ops: degrade cleanly to per-op deletion admission validation!
					usedTargets := make(map[string]struct{})
					for _, op := range filteredOps {
						opRefs := CollectOpCandidateRefs(op, existingMap, digestMap, newDigestIDs)
						if len(opRefs) == 0 || len(opRefs) > MaxDomainRefs {
							continue
						}
						delAdmission, err := extract.LoadDeletionAdmission(tx, opRefs)
						if err != nil {
							return err
						}
						emitter := extract.NewProposalEmitter(tx, delAdmission, occurredAtUS, Kind, nil)
						opApplied, err := ApplyDistillationOpsWithTargets(
							emitter, repoID, []llm.ProcedureDistillationOp{op},
							existingMap, digestMap, newDigestIDs, latestEpisodeTimeUS,
							usedTargets, &corroborated,
						)
						if err != nil {
							return err
						}
						applied += opApplied
					}
				}
			}
		}

		resultRef = fmt.Sprintf("%s:%d", repoID, applied)
		return upsertSucceededJob(tx, job, occurredAtUS, resultRef)
	}); err != nil {
		return Outcome{Usage: usage}, err
	}

	return Outcome{
		Usage:                 usage,
		AppliedCount:          applied,
		ZeroLLMAdvance:        false,
		CorroboratedProposals: corroborated,
		ResultRef:             resultRef,
	}, nil
}

func (s *Service) commitTerminalJob(
	ctx context.Context,
	job store.Job,
	access extract.AccessCheckInput,
	occurredAtUS int64,
	resultRef string,
) error {
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := liveJobLeaseMatches(tx, job)
		if err != nil {
			return err
		}
		if !leaseOK {
			return ErrBaseConflict
		}
		stillCurrent, err := IsCurrentTx(tx, job)
		if err != nil {
			return err
		}
		if !stillCurrent {
			return ErrBaseConflict
		}
		blocked, err := extract.AccessBlockedInDB(tx, access)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBaseConflict
		}
		return upsertSucceededJob(tx, job, occurredAtUS, resultRef)
	})
}

func historyTail(history []RepoDigestEntry) []RepoDigestEntry {
	if len(history) <= MaxClusterHistoryDigests {
		return history
	}
	return history[len(history)-MaxClusterHistoryDigests:]
}

func existingHead(existing []ExistingProcedureEntry) []ExistingProcedureEntry {
	if len(existing) <= MaxExistingProcedures {
		return existing
	}
	return existing[:MaxExistingProcedures]
}

func buildClusterAccessInput(
	repoID model.RepositoryID,
	newBatch []RepoDigestEntry,
	supporting []RepoDigestEntry,
	existing []ExistingProcedureEntry,
) extract.AccessCheckInput {
	repos := []model.RepositoryID{repoID}
	var wts []model.WorktreeID
	dbRefs := make([]string, 0, len(newBatch)*4+len(supporting)*4+len(existing)*2)
	admitRefs := make([]string, 0, len(newBatch)*4+len(supporting)*4)

	addEntries := func(entries []RepoDigestEntry) {
		for _, e := range entries {
			in := extract.DigestAccessInput(e.Episode, e.Digest)
			for _, r := range in.RepoIDs {
				if !slices.Contains(repos, r) {
					repos = append(repos, r)
				}
			}
			for _, wt := range in.WorktreeIDs {
				if !slices.Contains(wts, wt) {
					wts = append(wts, wt)
				}
			}
			dbRefs = append(dbRefs, in.DBRefs...)
			admitRefs = append(admitRefs, in.AdmitRefs...)
		}
	}
	addEntries(newBatch)
	addEntries(supporting)

	for _, ex := range existing {
		switch ex.TargetKind {
		case ExistingTargetActive:
			if ex.ActiveProc != nil {
				dbRefs = append(dbRefs, extract.CollectProcedureRefs(*ex.ActiveProc)...)
			}
		case ExistingTargetPending:
			if ex.PendingProp != nil {
				dbRefs = append(dbRefs, extract.CollectProposalRefs(*ex.PendingProp)...)
			}
		}
	}

	return extract.AccessCheckInput{
		RepoIDs:     repos,
		WorktreeIDs: wts,
		DBRefs:      sortedUniqueStrings(dbRefs),
		AdmitRefs:   sortedUniqueStrings(admitRefs),
	}
}

func wrapBaseConflict(err error) error {
	if errors.Is(err, ErrBaseConflict) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrBaseConflict, err)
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

func upsertSucceededJob(tx *store.Tx, job store.Job, occurredAtUS int64, resultRef string) error {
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
}

func (s *Service) embedDistillationTexts(
	ctx context.Context,
	embCfg config.EmbeddingConfig,
	newBatch []RepoDigestEntry,
	history []RepoDigestEntry,
	existing []ExistingProcedureEntry,
	checkAdmit func(context.Context) error,
) (map[string][]float32, map[string][]float32, error) {
	digestVecs := make(map[string][]float32)
	existingVecs := make(map[string][]float32)
	if !embCfg.Enabled || s.embClient == nil {
		return digestVecs, existingVecs, nil
	}

	batchCap := max(int(s.embClient.BatchSize()), 1)
	histStart := 0
	if len(history) > MaxClusterHistoryDigests {
		histStart = len(history) - MaxClusterHistoryDigests
	}
	type embedItem struct {
		isDigest bool
		id       string
		text     string
	}
	items := make([]embedItem, 0, len(newBatch)+(len(history)-histStart)+min(len(existing), MaxExistingProcedures))
	for _, e := range newBatch {
		items = append(items, embedItem{isDigest: true, id: e.DigestID.String(), text: DigestSearchText(e.Episode, e.Digest)})
	}
	for _, e := range history[histStart:] {
		items = append(items, embedItem{isDigest: true, id: e.DigestID.String(), text: DigestSearchText(e.Episode, e.Digest)})
	}
	procLimit := min(len(existing), MaxExistingProcedures)
	for i := 0; i < procLimit; i++ {
		p := existing[i]
		items = append(items, embedItem{isDigest: false, id: p.CandidateID, text: p.Draft.Title + " " + p.Draft.Summary})
	}

	budget := embCfg.Timeout.Duration()
	if budget <= 0 || budget > EmbeddingTimeoutCap {
		budget = EmbeddingTimeoutCap
	}
	for start := 0; start < len(items); start += batchCap {
		if checkAdmit != nil {
			if err := checkAdmit(ctx); err != nil {
				return nil, nil, err
			}
		}
		end := min(start+batchCap, len(items))
		chunk := items[start:end]
		texts := make([]string, len(chunk))
		for i, it := range chunk {
			texts[i] = it.text
		}
		embedCtx, cancel := context.WithTimeout(ctx, budget)
		vecs, err := s.embClient.EmbedBatch(embedCtx, texts)
		cancel()
		if err != nil || len(vecs) != len(chunk) {
			break
		}
		for i, it := range chunk {
			if it.isDigest {
				digestVecs[it.id] = vecs[i]
			} else {
				existingVecs[it.id] = vecs[i]
			}
		}
	}
	return digestVecs, existingVecs, nil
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

func clampU64(v, lo, hi uint64) uint64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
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
