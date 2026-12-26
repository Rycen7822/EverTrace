package store

import (
	"encoding/json"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"github.com/ncruces/go-sqlite3"
)

func nonEmptyPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func extractProposalScopeColumns(
	p model.RevisionProposal,
	fallback *model.Scope,
) (scopeKind, repoID, wtID, taskID *string) {
	var scope *model.Scope
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			s := p.Payload.Atom.Draft.Scope
			scope = &s
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			s := p.Payload.Procedure.Draft.Scope
			scope = &s
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			s := p.Payload.CoreMembership.ScopeIdentity.AsScope()
			scope = &s
		}
	}
	if scope == nil {
		scope = fallback
	}
	if scope == nil {
		return nil, nil, nil, nil
	}
	return nonEmptyPtr(string(scope.Kind)),
		nonEmptyPtr(scope.RepositoryID.String()),
		nonEmptyPtr(scope.WorktreeID.String()),
		nonEmptyPtr(scope.TaskID.String())
}

// ProposalRowFromModel converts a validated model.RevisionProposal into a
// store.Proposal row with canonical JSON payload. fallbackScope supplies scope
// columns for payload variants (such as Deprecate) that do not embed a Draft.
func ProposalRowFromModel(
	p model.RevisionProposal,
	fallbackScope *model.Scope,
	isCurrent bool,
	occurredAtUS int64,
) (Proposal, error) {
	raw, err := codec.MarshalCanonical(p)
	if err != nil {
		return Proposal{}, err
	}
	var targetID, baseRevID, accAuth *string
	if p.TargetID != nil {
		targetID = nonEmptyPtr(p.TargetID.String())
	}
	if p.BaseRevisionID != nil {
		baseRevID = nonEmptyPtr(p.BaseRevisionID.String())
	}
	if p.Acceptance != nil {
		accAuth = nonEmptyPtr(string(p.Acceptance.AuthorityBasis.Kind))
	}
	scopeKind, repoID, wtID, taskID := extractProposalScopeColumns(p, fallbackScope)

	return Proposal{
		ProposalRevisionID:  p.ProposalRevisionID.String(),
		ProposalID:          p.ProposalID.String(),
		IsCurrent:           isCurrent,
		TargetKind:          string(p.TargetKind),
		TargetID:            targetID,
		BaseRevisionID:      baseRevID,
		Operation:           string(p.Operation),
		Status:              string(p.Status),
		CreatedBy:           string(p.CreatedBy),
		AcceptanceAuthority: accAuth,
		ReviewReason:        p.ReviewReason,
		ScopeKind:           scopeKind,
		RepositoryID:        repoID,
		WorktreeID:          wtID,
		TaskID:              taskID,
		CreatedAtUS:         p.CreatedAtUS,
		OccurredAtUS:        occurredAtUS,
		IngestedAtUS:        occurredAtUS,
		PayloadJSON:         string(raw),
	}, nil
}

// AtomRowFromModel converts a model.Atom into a store.Atom row with canonical JSON payload.
func AtomRowFromModel(a model.Atom, isCurrent bool, occurredAtUS int64) (Atom, error) {
	raw, err := codec.MarshalCanonical(a)
	if err != nil {
		return Atom{}, err
	}
	var parentRev *string
	if a.ParentRevisionID != nil {
		parentRev = nonEmptyPtr(a.ParentRevisionID.String())
	}
	return Atom{
		RevisionID:       a.RevisionID.String(),
		AtomID:           a.AtomID.String(),
		IsCurrent:        isCurrent,
		ParentRevisionID: parentRev,
		Kind:             string(a.Kind),
		ScopeKind:        string(a.Scope.Kind),
		RepositoryID:     nonEmptyPtr(a.Scope.RepositoryID.String()),
		WorktreeID:       nonEmptyPtr(a.Scope.WorktreeID.String()),
		TaskID:           nonEmptyPtr(a.Scope.TaskID.String()),
		LifecycleStatus:  string(a.LifecycleStatus),
		EpistemicStatus:  string(a.EpistemicStatus),
		Authority:        string(a.Authority),
		Subject:          a.Value.Subject,
		Predicate:        a.Value.Predicate,
		Text:             a.Value.Text,
		CreatedAtUS:      a.CreatedAtUS,
		OccurredAtUS:     occurredAtUS,
		IngestedAtUS:     occurredAtUS,
		PayloadJSON:      string(raw),
	}, nil
}

// AtomSearchDocFromModel builds the current object-projection SearchDoc for a model.Atom.
func AtomSearchDocFromModel(a model.Atom, occurredAtUS int64) SearchDoc {
	revID := a.RevisionID.String()
	atomID := a.AtomID.String()
	objKind := "atom_revision"
	cur := "current"
	life := string(a.LifecycleStatus)
	epi := string(a.EpistemicStatus)
	auth := string(a.Authority)
	obj := ""
	if a.Value.Object != nil {
		obj = *a.Value.Object
	}
	searchText := a.Value.Subject + " " + a.Value.Predicate + " " + obj + " " + a.Value.Text
	return SearchDoc{
		DocID:                 revID,
		RowVariant:            "object",
		CandidateID:           &revID,
		SourceRef:             &atomID,
		ObjectKind:            &objKind,
		Currentness:           &cur,
		Lifecycle:             &life,
		Epistemic:             &epi,
		Authority:             &auth,
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		RepositoryID:          nonEmptyPtr(a.Scope.RepositoryID.String()),
		WorktreeID:            nonEmptyPtr(a.Scope.WorktreeID.String()),
		TaskID:                nonEmptyPtr(a.Scope.TaskID.String()),
		EventTimeUS:           a.CreatedAtUS,
		RecordedAtUS:          occurredAtUS,
		TimeDomain:            "event_time",
		RetrievalCompleteness: "complete",
		Text:                  searchText,
	}
}

// RepositoryDisplayName resolves a sanitized single-line path basename (<= 128 bytes)
// for repoID from repositories, returning nil if repoID is missing, empty, or blocked
// (user_disabled, trust_revoked, or present in scope_purges).
func RepositoryDisplayName(r Reader, repoID string) *string {
	if r == nil || r.Conn() == nil || repoID == "" {
		return nil
	}
	rawPath, err := sqliteutil.QueryOne(r.Conn(), `
		SELECT current_path FROM repositories
		WHERE repository_id = ?
		  AND user_disabled = 0
		  AND trust_revoked = 0
		  AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = repositories.repository_id)
	`, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, repoID)
	if err != nil {
		return nil
	}
	trimmed := strings.TrimRight(rawPath, `/\`)
	if trimmed == "" {
		return nil
	}
	norm := strings.ReplaceAll(trimmed, `\`, `/`)
	base := path.Base(norm)
	if base == "." || base == "/" {
		base = trimmed
	}
	clean := sanitizeDisplaySingleLine(base, 128)
	if clean == "" {
		return nil
	}
	return &clean
}

func sanitizeDisplaySingleLine(raw string, maxBytes int) string {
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
	end := maxBytes
	for end > 0 && !utf8.RuneStart(compact[end]) {
		end--
	}
	return strings.TrimRightFunc(compact[:end], unicode.IsSpace)
}

// ProcedureUsageSummary aggregates current usage and negative-evidence telemetry
// for one procedure revision across procedure_usages and procedure_negative_evidence.
//
// Outcome fallback semantics:
//   - PositiveCount prefers the JSON `outcome_supported` field when present and
//     non-empty, falling back to the SQL `outcome_supported` column when omitted
//     or unparseable (consistent across both distill and dream).
//
// QuarantinedContexts localization semantics:
//   - QuarantinedContexts counts deduplicated canonical LocalContext payloads
//     among non-dismissed negative-evidence rows whose attribution_basis is
//     `resolved_localized` and local_context is non-nil (dream's localized
//     quarantine count).
//   - SuspectedHarmLocalCount counts non-dismissed `suspected_harm` rows that
//     carry any non-nil local_context regardless of attribution_basis (distill's
//     suspected-harm local counter).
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

// LoadProcedureUsageSummaries loads aggregated telemetry for revIDs in 64-item
// chunks from procedures, procedure_state_events (fallback when publication_state
// is blank), procedure_usages (is_current = 1), and procedure_negative_evidence.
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

	// 1. Publication state from procedures (with procedure_state_events fallback for blanks).
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT revision_id, publication_state FROM procedures WHERE revision_id IN (` +
			placeholders(len(chunk)) + `)`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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

	// 2. Aggregate procedure_usages (is_current = 1).
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT procedure_revision_id, outcome_supported, payload_json
			FROM procedure_usages
			WHERE procedure_revision_id IN (` + placeholders(len(chunk)) + `) AND is_current = 1`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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

	// 3. Aggregate procedure_negative_evidence.
	quarantineKeys := make(map[string]map[string]struct{})
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT procedure_revision_id, level, review_status, updated_seq, payload_json
			FROM procedure_negative_evidence
			WHERE procedure_revision_id IN (` + placeholders(len(chunk)) + `)`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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
