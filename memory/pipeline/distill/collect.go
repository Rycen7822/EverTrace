package distill

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

const (
	Kind = llm.JobKindProcedureDistillation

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
	ErrBaseConflict = extract.ErrBaseConflict
	ErrInvalidInput = extract.ErrInvalidInput
)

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

type ExistingProcedureTargetKind uint8

const (
	ExistingTargetActive ExistingProcedureTargetKind = iota + 1
	ExistingTargetPending
)

type ExistingProcedureEntry struct {
	CandidateID  string
	Source       string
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

type FocusedCluster struct {
	NewDigests         []RepoDigestEntry
	SupportingDigests  []RepoDigestEntry
	ExistingProcedures []ExistingProcedureEntry
}

type Outcome struct {
	Usage                 llm.Usage
	AppliedCount          int
	ZeroLLMAdvance        bool
	CorroboratedProposals []extract.CorroboratedProposal
	ResultRef             string
}

func IsFailureOnlyDigest(digest model.SemanticDigest) bool {
	return digest.Application.OutcomeScore != nil && *digest.Application.OutcomeScore < MinSuccessOutcomeScore
}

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

func ProcedureFeatures(draft model.ProcedureDraft) map[string]struct{} {
	return textguard.FeatureSet(textguard.ProcedureSearchText(draft))
}

func CollectRepoDigests(r store.Reader, repoIDs ...model.RepositoryID) (map[model.RepositoryID][]RepoDigestEntry, error) {
	var repoFilterArgs []any
	var epRepoClause, digRepoClause string
	if len(repoIDs) > 0 {
		seen := make(map[string]struct{}, len(repoIDs))
		for _, rid := range repoIDs {
			if s := rid.String(); s != "" {
				if _, dup := seen[s]; !dup {
					seen[s] = struct{}{}
					repoFilterArgs = append(repoFilterArgs, s)
				}
			}
		}
		if len(repoFilterArgs) > 0 {
			ph := sqlite.Placeholders(len(repoFilterArgs))
			epRepoClause = ` AND e.repository_id IN (` + ph + `)`
			digRepoClause = ` AND (d.repository_id IS NULL OR d.repository_id IN (` + ph + `))`
		}
	}

	var episodes []model.WorkEpisode
	if err := sqlite.ForEach(r.Conn(), `
		SELECT e.payload_json
		FROM work_episodes e
		WHERE e.is_current = 1
		  AND e.repository_id IS NOT NULL`+epRepoClause+`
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
	`, func(stmt *sqlite3.Stmt) error {
		var ep model.WorkEpisode
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &ep) == nil {
			episodes = append(episodes, ep)
		}
		return nil
	}, repoFilterArgs...); err != nil {
		return nil, err
	}

	type digestWithSeq struct {
		digest model.SemanticDigest
		seq    uint64
	}
	digests := make(map[model.SemanticDigestID]digestWithSeq)
	if err := sqlite.ForEach(r.Conn(), `
		SELECT d.updated_seq, d.payload_json
		FROM semantic_digests d
		WHERE d.status = 'llm_enriched'`+digRepoClause+`
		  AND (d.repository_id IS NULL
		   OR (
		     NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = d.repository_id)
		     AND NOT EXISTS (
		       SELECT 1 FROM repositories r
		       WHERE r.repository_id = d.repository_id
		         AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		     )
		   ))
	`, func(stmt *sqlite3.Stmt) error {
		seq := uint64(max(stmt.ColumnInt64(0), 0))
		var d model.SemanticDigest
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &d) == nil {
			digests[d.SemanticDigestID] = digestWithSeq{digest: d, seq: seq}
		}
		return nil
	}, repoFilterArgs...); err != nil {
		return nil, err
	}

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
				Features:      textguard.FeatureSet(DigestSearchText(ep, ds.digest)),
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

	type procRow struct {
		pubState string
		rev      model.ProcedureRevision
	}
	var procs []procRow
	if err := sqlite.ForEach(r.Conn(), `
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
	`, func(stmt *sqlite3.Stmt) error {
		pubState := stmt.ColumnText(0)
		var rev model.ProcedureRevision
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &rev) != nil {
			return nil
		}
		if rID, ok := extract.ProcedureScopeRepo(rev.Draft.Scope); !ok || rID != repoID {
			return nil
		}
		procs = append(procs, procRow{pubState: pubState, rev: rev})
		return nil
	}, repoID.String()); err != nil {
		return nil, err
	}

	var usageSummaries map[string]*store.ProcedureUsageSummary
	if withUsage && len(procs) > 0 {
		revIDs := make([]string, len(procs))
		for i := range procs {
			revIDs[i] = procs[i].rev.RevisionID.String()
		}
		var uErr error
		usageSummaries, uErr = store.LoadProcedureUsageSummaries(r, revIDs)
		if uErr != nil {
			return nil, uErr
		}
	}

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
			usage = procedureUsageFeedbackFromSummary(usageSummaries[pr.rev.RevisionID.String()], pr.pubState)
		}
		revCopy := pr.rev
		out = append(out, ExistingProcedureEntry{
			CandidateID:  pr.rev.ProcedureID.String(),
			Source:       "active_procedure",
			Draft:        pr.rev.Draft.Clone(),
			EvidenceRefs: slices.Clone(pr.rev.Draft.EvidenceRefs),
			CreatedAtUS:  pr.rev.CreatedAtUS,
			Features:     ProcedureFeatures(pr.rev.Draft),
			Usage:        usage,
			TargetKind:   ExistingTargetActive,
			ActiveProc:   &revCopy,
		})
	}

	var props []model.RevisionProposal
	if err := sqlite.ForEach(r.Conn(), `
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
	`, func(stmt *sqlite3.Stmt) error {
		var prop model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &prop) != nil {
			return nil
		}
		if prop.Payload.Kind != model.ProposalTargetProcedure || prop.Payload.Procedure == nil || prop.Payload.Procedure.Draft == nil {
			return nil
		}
		draft := *prop.Payload.Procedure.Draft
		if rID, ok := extract.ProcedureScopeRepo(draft.Scope); !ok || rID != repoID {
			return nil
		}
		props = append(props, prop)
		return nil
	}, repoID.String()); err != nil {
		return nil, err
	}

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
			Draft:        draft.Clone(),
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

func procedureUsageFeedbackFromSummary(
	sum *store.ProcedureUsageSummary,
	rowPubState string,
) *llm.ProcedureUsageFeedback {
	var summary llm.ProcedureUsageFeedback
	if sum != nil {
		if sum.PublicationState != nil {
			ps := *sum.PublicationState
			summary.PublicationState = &ps
		}
		summary.RoutedCount = sum.RoutedCount
		summary.ExecutedCount = sum.ExecutedCount
		summary.PositiveCount = sum.PositiveCount
		summary.NegativePendingCount = sum.NegativePendingCount
		summary.NegativeUpheldCount = sum.NegativeUpheldCount
		summary.IneffectiveCount = sum.IneffectiveCount
		summary.HarmfulCount = sum.HarmfulCount
		summary.QuarantinedContexts = sum.SuspectedHarmLocalCount
	}
	if summary.PublicationState == nil {
		if ps := strings.TrimSpace(rowPubState); ps != "" {
			summary.PublicationState = &ps
		}
	}
	hasSignal := summary.PublicationState != nil ||
		summary.RoutedCount > 0 ||
		summary.NegativePendingCount > 0 ||
		summary.NegativeUpheldCount > 0 ||
		summary.QuarantinedContexts > 0
	if !hasSignal {
		return nil
	}
	return &summary
}
