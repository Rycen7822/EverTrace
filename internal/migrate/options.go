package migrate

import (
	"encoding/hex"

	"evertrace/internal/model"
)

// MigrateOptions configures a read-only Rust v4-v8 -> Go v2 migration.
type MigrateOptions struct {
	// SourceDataDir is the legacy EverTrace data directory (containing store/evertrace.sqlite).
	// Opened strictly read-only; NEVER mutated.
	SourceDataDir string
	// TargetDataDir is the destination directory for the migrated Go v2 data directory.
	// Required when DryRun is false; ignored/never touched when DryRun is true.
	TargetDataDir string
	// DryRun runs the complete read-only extraction, validation, Go v2 staging,
	// FTS5 rebuild, and parity/integrity checks without mutating TargetDataDir.
	DryRun bool
	// IncludeRawEvidence streams all non-purged legacy source_receipt/source_observation/evidence_surface
	// rows into v2 source_records (500 rows/batch). When false (default), only observations
	// directly referenced by migrated atoms/proposals are materialized.
	IncludeRawEvidence bool
	// ForceVitality imports runtime/vitality.sqlite even when db_file_identity or
	// last_seen_frontier does not match source evertrace.sqlite.
	ForceVitality bool
	// ReportJSONPath optionally writes the canonical JSON MigrationReport (mode 0600).
	ReportJSONPath string
}

// SuppressionKey is the Go v2 anti-reproposal suppression key for rejected proposals,
// matching Rust's RevisionProposal::suppression_key() = (fingerprint, source_cohort_hash, base_revision_id)
// with Go v2 pure structural ETC1 Fingerprint.
type SuppressionKey struct {
	Fingerprint      [32]byte          `json:"fingerprint"`
	SourceCohortHash [32]byte          `json:"source_cohort_hash"`
	BaseRevisionID   *model.RevisionID `json:"base_revision_id"`
}

// String returns a deterministic canonical string encoding of SuppressionKey.
func (k SuppressionKey) String() string {
	base := "none"
	if k.BaseRevisionID != nil {
		base = k.BaseRevisionID.String()
	}
	return "v2:" + hex.EncodeToString(k.Fingerprint[:]) + ":" + hex.EncodeToString(k.SourceCohortHash[:]) + ":" + base
}

// MigrationCounts captures exact entity, skipped-item, and parity counts for reporting & assertions.
type MigrationCounts struct {
	// Tombstones (Step 1)
	ObjectDeletions        int `json:"object_deletions"`
	ScopePurges            int `json:"scope_purges"`
	SuppressionHashes      int `json:"suppression_hashes"`
	FilteredDeletedObjects int `json:"filtered_deleted_objects"`
	FilteredPurgedRepoRows int `json:"filtered_purged_repo_rows"`

	// Workspace & Catalog (Step 2)
	Repositories          int `json:"repositories"`
	Worktrees             int `json:"worktrees"`
	WorktreeSnapshots     int `json:"worktree_snapshots"`
	WorktreeTransitions   int `json:"worktree_transitions"`
	CapabilityInventories int `json:"capability_inventories"`
	Tasks                 int `json:"tasks"`
	Workstreams           int `json:"workstreams"`
	Sessions              int `json:"sessions"`
	SourceWatermarks      int `json:"source_watermarks"`
	CaptureLanes          int `json:"capture_lanes"`
	CaptureGaps           int `json:"capture_gaps"`

	// Memories, Procedures, Core, Work (Step 3)
	AtomsTotal                int            `json:"atoms_total"`
	AtomsCurrent              int            `json:"atoms_current"`
	AtomsActive               int            `json:"atoms_active"`
	AtomKinds                 map[string]int `json:"atom_kinds"`
	ProceduresTotal           int            `json:"procedures_total"`
	ProceduresCurrent         int            `json:"procedures_current"`
	ProcedureStateEvents      int            `json:"procedure_state_events"`
	ProcedureUsages           int            `json:"procedure_usages"`
	ProcedureNegativeEvidence int            `json:"procedure_negative_evidence"`
	CoreMemberships           int            `json:"core_memberships"`
	SupportContracts          int            `json:"support_contracts"`
	WorkCheckpoints           int            `json:"work_checkpoints"`
	WorkAttempts              int            `json:"work_attempts"`
	WorkArtifacts             int            `json:"work_artifacts"`
	ResultEvidence            int            `json:"result_evidence"`
	WorkBindings              int            `json:"work_bindings"`

	// Proposals (Step 4 — ALL statuses including rejected!)
	ProposalsTotal                  int `json:"proposals_total"`
	ProposalsDistinct               int `json:"proposals_distinct"`
	ProposalsAccepted               int `json:"proposals_accepted"`
	ProposalsPending                int `json:"proposals_pending"`
	ProposalsPendingAtom            int `json:"proposals_pending_atom"`
	ProposalsPendingProcedure       int `json:"proposals_pending_procedure"`
	ProposalsDeferred               int `json:"proposals_deferred"`
	ProposalsRejected               int `json:"proposals_rejected"`
	ProposalsSuperseded             int `json:"proposals_superseded"`
	ProposalsValidating             int `json:"proposals_validating"`
	RejectedSuppressionKeysComputed int `json:"rejected_suppression_keys_computed"`

	// Episodes, Digests, Runs, Relations, Recall, Jobs (Step 5)
	WorkEpisodesTotal       int            `json:"work_episodes_total"`
	WorkEpisodesCurrent     int            `json:"work_episodes_current"`
	WorkEpisodesClosed      int            `json:"work_episodes_closed"`
	EpisodeSessions         int            `json:"episode_sessions"`
	SemanticDigests         int            `json:"semantic_digests"`
	SemanticDigestStatuses  map[string]int `json:"semantic_digest_statuses"`
	DerivationRunsSucceeded int            `json:"derivation_runs_succeeded"`
	Relations               int            `json:"relations"`
	RelationKinds           map[string]int `json:"relation_kinds"`
	RecallTriggers          int            `json:"recall_triggers"`
	RecallNeeds             int            `json:"recall_needs"`
	RecallLedgerEvents      int            `json:"recall_ledger_events"`
	Jobs                    int            `json:"jobs"`

	// Vitality (Step 6)
	VitalityPresent        bool   `json:"vitality_present"`
	VitalityMigrated       bool   `json:"vitality_migrated"`
	VitalitySkippedReason  string `json:"vitality_skipped_reason,omitempty"`
	MemoryVitality         int    `json:"memory_vitality"`
	ProposalAudits         int    `json:"proposal_audits"`
	DeepDreamNegativePairs int    `json:"deep_dream_negative_pairs"`

	// Evidence (Step 7)
	SourceRecords        int `json:"source_records"`
	V4SessionIDFallbacks int `json:"v4_session_id_fallbacks"`

	// Explicitly Skipped (Step 8)
	SkippedScenarios            int `json:"skipped_scenarios"`
	SkippedWikiPages            int `json:"skipped_wiki_pages"`
	SkippedFailedDerivationRuns int `json:"skipped_failed_derivation_runs"`
	SkippedRawEvidenceRows      int `json:"skipped_raw_evidence_rows"`
	SkippedJournalEvents        int `json:"skipped_journal_events"`

	// Search & Verification (Step 9)
	SearchDocs           int64  `json:"search_docs"`
	SearchFTSDocsize     int64  `json:"search_fts_docsize"`
	FTSParityOK          bool   `json:"fts_parity_ok"`
	IntegrityCheck       string `json:"integrity_check"`
	ForeignKeyViolations int    `json:"foreign_key_violations"`
}

// MigrationReport is the structured, machine-verifiable JSON summary produced by Migrate.
type MigrationReport struct {
	SourceDataDir               string          `json:"source_data_dir"`
	TargetDataDir               string          `json:"target_data_dir"`
	DryRun                      bool            `json:"dry_run"`
	IncludeRawEvidence          bool            `json:"include_raw_evidence"`
	ForceVitality               bool            `json:"force_vitality"`
	LegacyApplicationID         string          `json:"legacy_application_id"`
	LegacyUserVersion           int64           `json:"legacy_user_version"`
	LegacySchemaVersion         int64           `json:"legacy_schema_version"`
	LegacyFrontier              int64           `json:"legacy_frontier"`
	UsedJournalFallback         bool            `json:"used_journal_fallback"`
	SourceEvertraceSHA256Before string          `json:"source_evertrace_sha256_before"`
	SourceEvertraceSHA256After  string          `json:"source_evertrace_sha256_after"`
	SourceVitalitySHA256Before  string          `json:"source_vitality_sha256_before,omitempty"`
	SourceVitalitySHA256After   string          `json:"source_vitality_sha256_after,omitempty"`
	SourceZeroMutationVerified  bool            `json:"source_zero_mutation_verified"`
	Counts                      MigrationCounts `json:"counts"`
	CopiedFiles                 []string        `json:"copied_files"`
	Warnings                    []string        `json:"warnings"`
	DurationMS                  int64           `json:"duration_ms"`
}
