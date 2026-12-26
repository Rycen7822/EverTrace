package store

import "fmt"

// MigrationMeta carries the store_meta counters and config audit fields written
// verbatim at the end of a v1 -> v2 migration transaction.
type MigrationMeta struct {
	SeqCounter               int64
	ObjectDeletionGeneration int64
	ScopePurgeGeneration     int64
	ConfigVersion            int64
	EffectiveConfigHash      [32]byte
	ConfigCurrentJSON        *string
	ConfigAttemptJSON        *string
}

// UpsertObjectDeletion writes an exact object_deletions row without bumping
// object_deletion_generation or triggering live cascade side effects.
func (tx *Tx) UpsertObjectDeletion(d ObjectDeletion) error {
	if d.TargetKind == "" || d.TargetID == "" {
		return fmt.Errorf("%w: object_deletion requires target_kind and target_id", ErrInvalidInput)
	}
	seq := d.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO object_deletions (
			target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
			semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
			exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_kind, target_id) DO UPDATE SET
			phase                        = excluded.phase,
			deletion_generation          = excluded.deletion_generation,
			purge_job_id                 = excluded.purge_job_id,
			purge_job_audit_ref          = excluded.purge_job_audit_ref,
			semantic_kind_hash           = excluded.semantic_kind_hash,
			canonical_payload_hash       = excluded.canonical_payload_hash,
			scope_identity_hash          = excluded.scope_identity_hash,
			source_derivation_guard_hash = excluded.source_derivation_guard_hash,
			exact_revision_ids_json      = excluded.exact_revision_ids_json,
			recorded_at_us               = excluded.recorded_at_us,
			updated_seq                  = excluded.updated_seq,
			payload_json                 = excluded.payload_json
	`, d.TargetKind, d.TargetID, d.Phase, d.DeletionGeneration, d.PurgeJobID, d.PurgeJobAuditRef,
		d.SemanticKindHash, d.CanonicalPayloadHash, d.ScopeIdentityHash, d.SourceDerivationGuardHash,
		d.ExactRevisionIDsJSON, d.RecordedAtUS, seq, d.PayloadJSON)
}

// UpsertSuppressionHash inserts a suppression_hashes row idempotently
// (ON CONFLICT(ref_hash) DO NOTHING) preserving exact migrated rows.
func (tx *Tx) UpsertSuppressionHash(h SuppressionHash) error {
	if h.RefHash == "" || h.TargetKind == "" || h.TargetID == "" {
		return fmt.Errorf("%w: suppression_hash requires ref_hash, target_kind, target_id", ErrInvalidInput)
	}
	return execSQL(tx.conn, `
		INSERT INTO suppression_hashes (ref_hash, target_kind, target_id)
		VALUES (?, ?, ?)
		ON CONFLICT(ref_hash) DO NOTHING
	`, h.RefHash, h.TargetKind, h.TargetID)
}

// UpsertScopePurge writes an exact scope_purges row without bumping
// scope_purge_generation or running live closure deletion.
func (tx *Tx) UpsertScopePurge(sp ScopePurge) error {
	if sp.RepositoryID == "" {
		return fmt.Errorf("%w: scope_purge requires repository_id", ErrInvalidInput)
	}
	seq := sp.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO scope_purges (
			repository_id, repository_revision, stage, confirmation_frontier,
			deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
			recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(repository_id) DO UPDATE SET
			repository_revision   = excluded.repository_revision,
			stage                 = excluded.stage,
			confirmation_frontier = excluded.confirmation_frontier,
			deletion_generation   = excluded.deletion_generation,
			next_ordinal          = excluded.next_ordinal,
			purge_job_id          = excluded.purge_job_id,
			terminal_audit_ref    = excluded.terminal_audit_ref,
			recorded_at_us        = excluded.recorded_at_us,
			updated_seq           = excluded.updated_seq,
			payload_json          = excluded.payload_json
	`, sp.RepositoryID, sp.RepositoryRevision, sp.Stage, sp.ConfirmationFrontier,
		sp.DeletionGeneration, sp.NextOrdinal, sp.PurgeJobID, sp.TerminalAuditRef,
		sp.RecordedAtUS, seq, sp.PayloadJSON)
}

// UpsertProposalAuditRaw writes an exact proposal_audits row without computing
// live delta increments or resetting deep_dream_ignore_count.
func (tx *Tx) UpsertProposalAuditRaw(a ProposalAudit) error {
	if a.ProposalID == "" || a.ProposalRevisionID == "" {
		return fmt.Errorf("%w: proposal_audit requires proposal_id and proposal_revision_id", ErrInvalidInput)
	}
	return execSQL(tx.conn, `
		INSERT INTO proposal_audits (
			proposal_id, proposal_revision_id, deep_dream_ignore_count,
			recurrence_count, last_recurred_at_us, updated_at_us
		) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(proposal_id) DO UPDATE SET
			proposal_revision_id    = excluded.proposal_revision_id,
			deep_dream_ignore_count = excluded.deep_dream_ignore_count,
			recurrence_count        = excluded.recurrence_count,
			last_recurred_at_us     = excluded.last_recurred_at_us,
			updated_at_us           = excluded.updated_at_us
	`, a.ProposalID, a.ProposalRevisionID, a.DeepDreamIgnoreCount,
		a.RecurrenceCount, a.LastRecurredAtUS, a.UpdatedAtUS)
}

// UpsertNegativePairRaw writes an exact deep_dream_negative_pairs row without
// synthesizing a canonical key or running per-row LRU eviction.
func (tx *Tx) UpsertNegativePairRaw(
	pairKey, leftID, leftRev, rightID, rightRev string,
	updatedAtUS int64,
) error {
	if pairKey == "" || leftID == "" || leftRev == "" || rightID == "" || rightRev == "" {
		return fmt.Errorf("%w: negative pair requires pair_key, ids, and revisions", ErrInvalidInput)
	}
	return execSQL(tx.conn, `
		INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(pair_key) DO UPDATE SET
			left_rev      = excluded.left_rev,
			right_rev     = excluded.right_rev,
			updated_at_us = excluded.updated_at_us
	`, pairKey, leftID, leftRev, rightID, rightRev, updatedAtUS)
}

// SetMigrationMeta updates store_meta counters and config audit fields to the
// exact values established during legacy migration.
func (tx *Tx) SetMigrationMeta(meta MigrationMeta) error {
	return execSQL(tx.conn, `
		UPDATE store_meta
		SET seq_counter                = ?,
		    object_deletion_generation = ?,
		    scope_purge_generation     = ?,
		    config_version             = ?,
		    effective_config_hash      = ?,
		    config_current_json        = ?,
		    config_attempt_json        = ?
		WHERE id = 1
	`, meta.SeqCounter, meta.ObjectDeletionGeneration, meta.ScopePurgeGeneration,
		meta.ConfigVersion, meta.EffectiveConfigHash[:], meta.ConfigCurrentJSON, meta.ConfigAttemptJSON)
}
