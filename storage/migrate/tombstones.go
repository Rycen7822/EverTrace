package migrate

import (
	"encoding/json"
	"fmt"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func (m *migrator) migrateTombstones() error {
	delRows, err := m.queryPrefixRows("projection:object_deletion:")
	if err != nil {
		return err
	}
	for _, r := range delRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ev model.ObjectDeletionLedgerEvent
		if err := codec.UnmarshalStrict(rawVal, &ev); err != nil {
			return fmt.Errorf("migrate: parse object_deletion %q: %w", r.RowID, err)
		}
		targetKind := ev.Target.KindName()
		targetID := ev.Target.ObjectRef()
		gen := int64(ev.DeletionGeneration)
		if gen > m.maxObjDeletionGen {
			m.maxObjDeletionGen = gen
		}

		exactRevsJSON, err := codec.MarshalCanonical(ev.ExactRevisionIDs)
		if err != nil {
			return err
		}
		canonPayload, err := codec.MarshalCanonical(ev)
		if err != nil {
			return err
		}

		if err := m.tx.UpsertObjectDeletion(store.ObjectDeletion{
			TargetKind:                targetKind,
			TargetID:                  targetID,
			Phase:                     string(ev.Phase),
			DeletionGeneration:        gen,
			PurgeJobID:                ev.PurgeJobID.String(),
			PurgeJobAuditRef:          ev.PurgeJobAuditRef,
			SemanticKindHash:          ev.SemanticKindHash,
			CanonicalPayloadHash:      ev.CanonicalPayloadHash,
			ScopeIdentityHash:         ev.ScopeIdentityHash,
			SourceDerivationGuardHash: ev.SourceDerivationGuardHash,
			ExactRevisionIDsJSON:      string(exactRevsJSON),
			RecordedAtUS:              ev.RecordedAtUS,
			UpdatedSeq:                r.Seq,
			PayloadJSON:               string(canonPayload),
		}); err != nil {
			return fmt.Errorf("migrate: insert object_deletion %s/%s: %w", targetKind, targetID, err)
		}

		m.deletedTargets[targetKind+":"+targetID] = true
		m.deletedObjectIDs[targetID] = true
		for _, rev := range ev.ExactRevisionIDs {
			m.deletedRevs[rev.String()] = true
		}
		m.report.Counts.ObjectDeletions++

		for _, h := range ev.DefaultRetrievalSuppressionRefHashes {
			if err := m.tx.UpsertSuppressionHash(store.SuppressionHash{
				RefHash:    h,
				TargetKind: targetKind,
				TargetID:   targetID,
			}); err != nil {
				return fmt.Errorf("migrate: insert suppression_hash %s: %w", h, err)
			}
			if !m.suppressedHashes[h] {
				m.suppressedHashes[h] = true
				m.report.Counts.SuppressionHashes++
			}
		}
	}

	purgeRows, err := m.queryPrefixRows("projection:scope_purge:repository:")
	if err != nil {
		return err
	}
	for _, r := range purgeRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var sp struct {
			SchemaVersion uint16 `json:"schema_version"`
			Target        struct {
				Kind               string `json:"kind"`
				RepositoryID       string `json:"repository_id"`
				RepositoryRevision int64  `json:"repository_revision"`
			} `json:"target"`
			ConfirmationFrontier int64   `json:"confirmation_frontier"`
			DeletionGeneration   int64   `json:"deletion_generation"`
			Stage                string  `json:"stage"`
			NextOrdinal          int64   `json:"next_ordinal"`
			PurgeJobID           string  `json:"purge_job_id"`
			RecordedAtUS         int64   `json:"recorded_at_us"`
			TerminalAuditRef     *string `json:"terminal_audit_ref"`
		}
		if err := json.Unmarshal(rawVal, &sp); err != nil {
			return fmt.Errorf("migrate: parse scope_purge %q: %w", r.RowID, err)
		}
		if sp.Target.RepositoryID == "" {
			return fmt.Errorf("%w: scope_purge missing repository_id in %q", ErrCorruptPayload, r.RowID)
		}
		if sp.DeletionGeneration > m.maxScopePurgeGen {
			m.maxScopePurgeGen = sp.DeletionGeneration
		}
		if err := m.tx.UpsertScopePurge(store.ScopePurge{
			RepositoryID:         sp.Target.RepositoryID,
			RepositoryRevision:   sp.Target.RepositoryRevision,
			Stage:                sp.Stage,
			ConfirmationFrontier: sp.ConfirmationFrontier,
			DeletionGeneration:   sp.DeletionGeneration,
			NextOrdinal:          sp.NextOrdinal,
			PurgeJobID:           sp.PurgeJobID,
			TerminalAuditRef:     sp.TerminalAuditRef,
			RecordedAtUS:         sp.RecordedAtUS,
			UpdatedSeq:           r.Seq,
			PayloadJSON:          string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: insert scope_purge %s: %w", sp.Target.RepositoryID, err)
		}
		m.purgedRepos[sp.Target.RepositoryID] = true
		m.report.Counts.ScopePurges++
	}
	return nil
}
