package synthesis

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/segment"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func SynthesisTrigger(ep model.WorkEpisode) (model.SemanticDigestTrigger, bool) {
	if ep.PendingSemanticDelta == nil {
		return "", false
	}
	if ep.LifecycleStatus == model.EpisodeClosed {
		valuable := ep.PendingDeltaStats.HighValueSignalCount != 0 ||
			len(ep.FailureRefs) > 0 ||
			len(ep.CompletedOutcomeRefs) > 0 ||
			len(ep.SelectedOutcomeRefs) > 0 ||
			len(ep.VerificationRefs) > 0 ||
			len(ep.OpenLoops) > 0 ||
			len(ep.SourceObservationRefs) > 0
		if valuable {
			return model.DigestTriggerEpisodeFinal, true
		}
		return "", false
	}
	if ep.LifecycleStatus == model.EpisodeOpen &&
		(ep.PendingDeltaStats.SelectedTokenCount >= 1024 || ep.PendingDeltaStats.MeaningfulBurstCount >= 4) {
		return model.DigestTriggerBudgetBackstop, true
	}
	return "", false
}

func SynthesisBudget(llmCfg config.LlmConfig, maxWallTime time.Duration) (llm.JobBudget, error) {
	budget, err := llm.BuildLLMJobBudget(
		llmCfg, maxWallTime, 256, 512*1024,
		SynthesisJobMaxInputTokens, SynthesisJobMaxOutputTokens, 1,
	)
	if err != nil {
		return llm.JobBudget{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return budget, nil
}

func RetryNotBeforeUS(status model.DerivationRunStatus, createdAtUS int64, wallTimeUS uint64, attempt uint32) *int64 {
	switch status {
	case model.DerivationBudgetExhausted:
		next := llm.NextUTCMidnightUS(createdAtUS)
		return &next
	case model.DerivationProviderUnavailable, model.DerivationProviderFailed:
		half := attempt / 2
		var shift uint32
		if half > 1 {
			shift = min(half-1, 4)
		}
		delay := int64(5_000_000) << shift
		wallI64 := int64(min(wallTimeUS, uint64(math.MaxInt64)))
		t := satAddI64(satAddI64(createdAtUS, wallI64), delay)
		return &t
	default:
		return nil
	}
}

func CollectEpisode(
	r store.Reader,
	cas segment.CASReader,
	ep model.WorkEpisode,
	trigger model.SemanticDigestTrigger,
) (*PreparedEpisode, error) {
	if len(ep.SourceObservationRefs) == 0 {
		return &PreparedEpisode{
			Episode:            ep,
			Trigger:            trigger,
			Entries:            []TrajectoryEntry{},
			SelectedDirectRefs: []string{},
		}, nil
	}

	obsIDs := make([]string, len(ep.SourceObservationRefs))
	for i, id := range ep.SourceObservationRefs {
		obsIDs[i] = id.String()
	}
	lister, ok := r.(interface {
		ListSourceRecordsByObsIDs([]string) ([]store.SourceRecord, error)
	})
	if !ok {
		return nil, fmt.Errorf("%w: reader does not support ListSourceRecordsByObsIDs", ErrStore)
	}
	records, err := lister.ListSourceRecordsByObsIDs(obsIDs)
	if err != nil {
		return nil, fmt.Errorf("%w: load episode source_records: %v", ErrStore, err)
	}
	suppressed, err := segment.SuppressedObservationSet(r.Conn(), records)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStore, err)
	}

	type rawEntry struct {
		sourceInstanceID      string
		sourceRevision        string
		sourceSequence        int64
		eventTimeUS           int64
		journalSeq            int64
		obsID                 model.SourceObservationID
		reference             string
		role                  segment.SynthesisRole
		isOtherRole           bool
		hasObjectiveGrounding bool
		text                  string
	}

	rawEntries := make([]rawEntry, 0, len(records))
	for _, rec := range records {
		if rec.HasUnsupportedClass {
			continue
		}
		if _, isSup := suppressed[rec.SourceObservationID]; isSup {
			continue
		}
		role, text, ok := segment.ExtractSynthesisEntry(rec, cas)
		if !ok || strings.TrimSpace(text) == "" {
			continue
		}
		obsID, err := model.ParseSourceObservationID(rec.SourceObservationID)
		if err != nil {
			continue
		}
		ts := rec.EventTimeUS
		if ts <= 0 {
			ts = rec.RecordedAtUS
		}
		srcRole := segment.RecordSourceRole(rec)
		trust := segment.RecordContentTrust(rec)
		obsIsObjective := (srcRole == model.SourceRoleTool || srcRole == model.SourceRoleHost) &&
			trust == model.ContentTrustObserved

		rawEntries = append(rawEntries, rawEntry{
			sourceInstanceID:      rec.SourceInstanceID,
			sourceRevision:        rec.SourceRevision,
			sourceSequence:        rec.SourceSequence,
			eventTimeUS:           ts,
			journalSeq:            rec.UpdatedSeq,
			obsID:                 obsID,
			reference:             rec.SourceObservationID,
			role:                  role,
			isOtherRole:           model.ObservationRole(rec.ObservationRole) == model.ObservationRoleOther,
			hasObjectiveGrounding: role == segment.RoleToolResult || obsIsObjective,
			text:                  text,
		})
	}

	segment.SortSourceChronological(rawEntries, func(e *rawEntry) segment.SourceOrderKey {
		return segment.SourceOrderKey{
			SourceInstanceID: e.sourceInstanceID,
			SourceRevision:   e.sourceRevision,
			SourceSequence:   e.sourceSequence,
			EventTimeUS:      e.eventTimeUS,
			JournalSeq:       e.journalSeq,
			ObsID:            e.obsID,
		}
	})

	// Codex rollout logs emit adjacent mirror copies (event_msg Message vs response_item Other);
	// collapse 1-to-1 pairs, preferring the Message obs ref.
	entries := make([]TrajectoryEntry, 0, len(rawEntries))
	paired := make([]bool, 0, len(rawEntries))
	for _, raw := range rawEntries {
		if n := len(entries); n > 0 {
			prev := &entries[n-1]
			if !paired[n-1] && prev.Role.IsMessage() && raw.role.IsMessage() &&
				prev.IsOtherRole != raw.isOtherRole && prev.Text == raw.text {
				if prev.IsOtherRole && !raw.isOtherRole {
					*prev = TrajectoryEntry{
						Reference:             raw.reference,
						Role:                  raw.role,
						EventTimeUS:           raw.eventTimeUS,
						Text:                  raw.text,
						IsOtherRole:           raw.isOtherRole,
						HasObjectiveGrounding: prev.HasObjectiveGrounding || raw.hasObjectiveGrounding,
					}
				}
				paired[n-1] = true
				continue
			}
		}
		entries = append(entries, TrajectoryEntry{
			Reference:             raw.reference,
			Role:                  raw.role,
			EventTimeUS:           raw.eventTimeUS,
			Text:                  raw.text,
			IsOtherRole:           raw.isOtherRole,
			HasObjectiveGrounding: raw.hasObjectiveGrounding,
		})
		paired = append(paired, false)
	}

	selectedDirectRefs := SelectBoundedDirectRefs(entries, nil, MaxSelectedDirectRefs)
	userMsgCount := 0
	msgCount := 0
	toolCallRounds := 0
	totalBytes := 0
	for i := range entries {
		if entries[i].Role == segment.RoleUser {
			userMsgCount++
		}
		if entries[i].Role.IsMessage() {
			msgCount++
		}
		if entries[i].Role == segment.RoleToolCall {
			toolCallRounds++
		}
		totalBytes += len(entries[i].Text)
	}

	return &PreparedEpisode{
		Episode:            ep,
		Trigger:            trigger,
		Entries:            entries,
		SelectedDirectRefs: selectedDirectRefs,
		UserMessageCount:   userMsgCount,
		MessageCount:       msgCount,
		ToolCallRounds:     toolCallRounds,
		TotalTextBytes:     totalBytes,
	}, nil
}

func PlanJobs(
	ctx context.Context,
	st *store.Store,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	nowUS int64,
	limit int,
) ([]store.Job, error) {
	if limit <= 0 || limit > 32 {
		return nil, ErrInvalidInput
	}
	budget, err := SynthesisBudget(cfg.Llm, maxWallTime)
	if err != nil {
		return nil, err
	}
	budgetBytes, err := codec.MarshalCanonical(budget)
	if err != nil {
		return nil, err
	}

	type coveredKey struct {
		idem string
		gen  int64
	}
	var episodes []model.WorkEpisode
	covered := make(map[coveredKey]struct{})

	err = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if err := sqlite.ForEach(rx.Conn(), `
			SELECT idempotency_key, target_generation, config_hash
			FROM jobs
			WHERE kind = ?
		`, func(stmt *sqlite3.Stmt) error {
			cfgBlob := stmt.ColumnRawBlob(2)
			if len(cfgBlob) == 32 && slices.Equal(cfgBlob, effectiveConfigHash[:]) {
				covered[coveredKey{
					idem: stmt.ColumnText(0),
					gen:  stmt.ColumnInt64(1),
				}] = struct{}{}
			}
			return nil
		}, JobKind); err != nil {
			return fmt.Errorf("%w: query synthesis jobs: %v", ErrStore, err)
		}

		var candidates []model.WorkEpisode
		if err := sqlite.ForEach(rx.Conn(), `
			SELECT e.payload_json
			FROM work_episodes e
			WHERE e.is_current = 1
			  AND e.semantic_watermark < e.source_watermark
			  AND (e.repository_id IS NULL OR (
			      NOT EXISTS (
			          SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id
			      )
			      AND NOT EXISTS (
			          SELECT 1 FROM repositories r
			          WHERE r.repository_id = e.repository_id
			            AND (r.user_disabled = 1 OR r.trust_revoked = 1)
			      )
			  ))
		`, func(stmt *sqlite3.Stmt) error {
			var ep model.WorkEpisode
			if json.Unmarshal([]byte(stmt.ColumnText(0)), &ep) != nil {
				return nil
			}
			if _, ok := SynthesisTrigger(ep); !ok {
				return nil
			}
			idem := synthesisIdempotencyKey(ep)
			if _, seen := covered[coveredKey{idem: idem, gen: int64(ep.RevisionGeneration)}]; seen {
				return nil
			}
			candidates = append(candidates, ep)
			return nil
		}); err != nil {
			return fmt.Errorf("%w: query pending episodes: %v", ErrStore, err)
		}
		for _, ep := range candidates {
			blocked, err := episodeAccessBlockedInDB(rx, ep)
			if err != nil {
				return err
			}
			if blocked {
				continue
			}
			episodes = append(episodes, ep)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.SortFunc(episodes, func(a, b model.WorkEpisode) int {
		aClosed := a.LifecycleStatus == model.EpisodeClosed
		bClosed := b.LifecycleStatus == model.EpisodeClosed
		if aClosed != bClosed {
			if aClosed {
				return -1
			}
			return 1
		}
		aHigh := isHighSignalEpisode(a)
		bHigh := isHighSignalEpisode(b)
		if aHigh != bHigh {
			if aHigh {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.SourceWatermark, a.SourceWatermark); c != 0 {
			return c
		}
		return cmp.Compare(a.RevisionID.String(), b.RevisionID.String())
	})
	if len(episodes) > limit {
		episodes = episodes[:limit]
	}

	out := make([]store.Job, 0, len(episodes))
	for _, ep := range episodes {
		modelID := cfg.Llm.Model
		var prio int64 = 10
		if ep.LifecycleStatus == model.EpisodeClosed {
			prio = 0
		}
		out = append(out, store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    synthesisIdempotencyKey(ep),
			Kind:              JobKind,
			TargetRevision:    ep.RevisionID.String(),
			TargetWatermark:   int64(ep.SourceWatermark),
			TargetGeneration:  int64(ep.RevisionGeneration),
			AlgorithmRevision: JobKind,
			ModelID:           &modelID,
			Priority:          prio,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        effectiveConfigHash,
			BudgetJSON:        string(budgetBytes),
			OccurredAtUS:      nowUS,
		})
	}
	return out, nil
}

func RetryFailedJobs(
	r store.Reader,
	cfg config.LlmConfig,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	nowUS int64,
	limit int,
) ([]store.Job, error) {
	if !cfg.Enabled || limit <= 0 {
		return nil, nil
	}
	expectedBudget, err := SynthesisBudget(cfg, maxWallTime)
	if err != nil {
		return nil, err
	}
	expectedBudgetBytes, err := codec.MarshalCanonical(expectedBudget)
	if err != nil {
		return nil, err
	}
	expectedBudgetStr := string(expectedBudgetBytes)

	type retryCandidate struct {
		job store.Job
		ep  model.WorkEpisode
	}
	var candidates []retryCandidate
	if err := sqlite.ForEach(r.Conn(), `
		SELECT j.job_id, j.idempotency_key, j.kind, j.target_revision, j.target_watermark, j.target_generation,
		       j.algorithm_revision, j.model_id, j.priority, j.state, j.attempt, j.lease_until_us, j.backoff_until_us,
		       j.config_hash, j.budget_json, j.terminal_json, j.occurred_at_us, j.updated_seq,
		       e.payload_json
		FROM jobs j
		JOIN work_episodes e ON e.revision_id = j.target_revision AND e.is_current = 1
		WHERE j.kind = ?
		  AND j.state = 'failed'
		  AND (e.repository_id IS NULL OR (
		      NOT EXISTS (
		          SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id
		      )
		      AND NOT EXISTS (
		          SELECT 1 FROM repositories r
		          WHERE r.repository_id = e.repository_id
		            AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		      )
		  ))
	`, func(stmt *sqlite3.Stmt) error {
		job := store.ScanJob(stmt)
		epJSON := stmt.ColumnText(18)

		if job.ConfigHash != effectiveConfigHash ||
			job.AlgorithmRevision != JobKind ||
			job.ModelID == nil || *job.ModelID != cfg.Model ||
			!strings.HasPrefix(job.IdempotencyKey, JobKind+":") ||
			job.BudgetJSON != expectedBudgetStr {
			return nil
		}
		var reason string
		if audit, ok := store.DecodeTerminalAudit(job.TerminalJSON); ok {
			reason = audit.Reason
		}
		transientOK := (reason == "source_unavailable" || reason == "budget_exhausted") &&
			job.Attempt < MaxTransientRetryAttempts &&
			job.BackoffUntilUS != nil && *job.BackoffUntilUS <= nowUS
		schemaOK := reason == "unsupported" &&
			job.Attempt <= MaxSchemaRetryAttempts &&
			(job.BackoffUntilUS == nil || *job.BackoffUntilUS <= nowUS)
		if !transientOK && !schemaOK {
			return nil
		}

		var ep model.WorkEpisode
		if json.Unmarshal([]byte(epJSON), &ep) != nil {
			return nil
		}
		if len(ep.SourceObservationRefs) == 0 {
			return nil
		}
		if _, ok := SynthesisTrigger(ep); !ok {
			return nil
		}
		if job.TargetWatermark != int64(ep.SourceWatermark) || job.TargetGeneration != int64(ep.RevisionGeneration) {
			return nil
		}
		candidates = append(candidates, retryCandidate{job: job, ep: ep})
		return nil
	}, JobKind); err != nil {
		return nil, fmt.Errorf("%w: query failed synthesis jobs: %v", ErrStore, err)
	}

	var retries []store.Job
	for _, c := range candidates {
		blocked, err := episodeAccessBlockedInDB(r, c.ep)
		if err != nil {
			return nil, err
		}
		if blocked {
			continue
		}
		retry := c.job
		retry.State = "queued"
		retry.Attempt++
		retry.BackoffUntilUS = nil
		retry.LeaseUntilUS = nil
		retry.TerminalJSON = nil
		retry.UpdatedSeq = 0
		retries = append(retries, retry)
	}

	slices.SortFunc(retries, func(a, b store.Job) int {
		if c := cmp.Compare(b.TargetWatermark, a.TargetWatermark); c != 0 {
			return c
		}
		return cmp.Compare(a.JobID, b.JobID)
	})
	if len(retries) > limit {
		retries = retries[:limit]
	}
	return retries, nil
}
