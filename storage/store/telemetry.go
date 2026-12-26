package store

import (
	"encoding/json"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

// ProcedureUsageSummary aggregates procedure telemetry; QuarantinedContexts deduplicates non-dismissed resolved_localized
// contexts, whereas SuspectedHarmLocalCount counts all non-dismissed suspected_harm rows with any local_context.
type ProcedureUsageSummary struct {
	PublicationState        *string
	RoutedCount             uint32
	ExecutedCount           uint32
	PositiveCount           uint32
	NegativePendingCount    uint32
	NegativeUpheldCount     uint32
	IneffectiveCount        uint32
	HarmfulCount            uint32
	QuarantinedContexts     uint32
	SuspectedHarmLocalCount uint32
	LatestNegativeSeq       int64
}

func LoadProcedureUsageSummaries(r Reader, revIDs []string) (map[string]*ProcedureUsageSummary, error) {
	out := make(map[string]*ProcedureUsageSummary)
	unique := dedupSortedNonEmpty(revIDs)
	if r == nil || r.Conn() == nil || len(unique) == 0 {
		return out, nil
	}
	conn := r.Conn()
	for _, revID := range unique {
		out[revID] = &ProcedureUsageSummary{}
	}

	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT revision_id, publication_state FROM procedures WHERE revision_id IN (` +
			placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			revID := stmt.ColumnText(0)
			if ps := strings.TrimSpace(stmt.ColumnText(1)); ps != "" {
				out[revID].PublicationState = &ps
			}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}

	var missingPub []string
	for _, revID := range unique {
		if out[revID].PublicationState == nil {
			missingPub = append(missingPub, revID)
		}
	}
	for start := 0; start < len(missingPub); start += scopeBatchSize {
		chunk := missingPub[start:min(start+scopeBatchSize, len(missingPub))]
		q := `SELECT procedure_revision_id, to_state FROM procedure_state_events
			WHERE procedure_revision_id IN (` + placeholders(len(chunk)) + `) AND is_current = 1
			ORDER BY updated_seq DESC`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			revID := stmt.ColumnText(0)
			if out[revID].PublicationState != nil {
				return nil
			}
			if ps := strings.TrimSpace(stmt.ColumnText(1)); ps != "" {
				out[revID].PublicationState = &ps
			}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}

	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT procedure_revision_id, outcome_supported, payload_json
			FROM procedure_usages
			WHERE procedure_revision_id IN (` + placeholders(len(chunk)) + `) AND is_current = 1`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			sum := out[stmt.ColumnText(0)]
			outcomeCol := stmt.ColumnText(1)
			payloadStr := stmt.ColumnText(2)
			sum.RoutedCount++

			var u struct {
				Stage            model.ProcedureUsageStage `json:"stage"`
				OutcomeSupported model.ProcedureTruth      `json:"outcome_supported"`
			}
			parsed := json.Unmarshal([]byte(payloadStr), &u) == nil
			if parsed && u.Stage.Rank() >= model.UsageStageAction.Rank() {
				sum.ExecutedCount++
			}
			if parsed && u.OutcomeSupported != "" {
				if u.OutcomeSupported == model.ProcTruthTrue {
					sum.PositiveCount++
				}
			} else if outcomeCol == string(model.ProcTruthTrue) {
				sum.PositiveCount++
			}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}

	quarantineKeys := make(map[string]map[string]struct{})
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT procedure_revision_id, level, review_status, updated_seq, payload_json
			FROM procedure_negative_evidence
			WHERE procedure_revision_id IN (` + placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			revID := stmt.ColumnText(0)
			sum := out[revID]
			level := model.ProcedureNegativeLevel(stmt.ColumnText(1))
			status := model.ProcedureNegativeReviewStatus(stmt.ColumnText(2))
			seq := stmt.ColumnInt64(3)
			payloadStr := stmt.ColumnText(4)

			switch status {
			case "", model.ProcNegReviewPending:
				sum.NegativePendingCount++
			case model.ProcNegReviewUpheld:
				sum.NegativeUpheldCount++
			case model.ProcNegReviewDismissed, model.ProcNegReviewSuperseded:
				return nil
			default:
				return nil
			}
			if level == model.ProcNegativeIneffective {
				sum.IneffectiveCount++
			} else {
				sum.HarmfulCount++
			}
			if seq > sum.LatestNegativeSeq {
				sum.LatestNegativeSeq = seq
			}

			var neg struct {
				AttributionBasis model.ProcedureAttributionBasis `json:"attribution_basis"`
				LocalContext     *model.ProcedureLocalContext    `json:"local_context"`
			}
			if json.Unmarshal([]byte(payloadStr), &neg) == nil && neg.LocalContext != nil {
				if level == model.ProcNegativeSuspectedHarm {
					sum.SuspectedHarmLocalCount++
				}
				if neg.AttributionBasis == model.AttributionResolvedLocalized {
					b, _ := codec.MarshalCanonical(neg.LocalContext)
					if quarantineKeys[revID] == nil {
						quarantineKeys[revID] = make(map[string]struct{})
					}
					quarantineKeys[revID][string(b)] = struct{}{}
				}
			}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}

	for revID, qset := range quarantineKeys {
		out[revID].QuarantinedContexts = uint32(len(qset))
	}
	return out, nil
}
