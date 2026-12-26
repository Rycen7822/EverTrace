package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type DeletionPreviewStatus string

const (
	DeletionPreviewAvailable   DeletionPreviewStatus = "available"
	DeletionPreviewNoDelta     DeletionPreviewStatus = "no_delta"
	DeletionPreviewUnavailable DeletionPreviewStatus = "unavailable"
)

type RepositoryPurgeBlocker string

const (
	BlockerRepoDerivedGlobalDep RepositoryPurgeBlocker = "repository_derived_global_dependency"
	BlockerCrossScopeDependency RepositoryPurgeBlocker = "cross_scope_dependency"
	BlockerCommandEventCap      RepositoryPurgeBlocker = "command_event_cap"
)

type ForgetPreviewDetails struct {
	Target                             model.ObjectDeletionTarget `json:"target"`
	CurrentRevisionID                  model.RevisionID           `json:"current_revision_id"`
	ExactRevisionIDs                   []model.RevisionID         `json:"exact_revision_ids"`
	DeletionGeneration                 uint64                     `json:"deletion_generation"`
	SharedSourceCount                  uint32                     `json:"shared_source_count"`
	SuppressedSourceCount              uint32                     `json:"suppressed_source_count"`
	SuppressionRefCount                uint32                     `json:"suppression_ref_count"`
	DownstreamSupportRevalidationCount uint32                     `json:"downstream_support_revalidation_count"`
	DependentProcedureReviewHoldCount  uint32                     `json:"dependent_procedure_review_hold_count"`
}

type ForgetPreviewResult struct {
	Frontier                   uint64                `json:"frontier"`
	Status                     DeletionPreviewStatus `json:"status"`
	Preview                    *ForgetPreviewDetails `json:"preview"`
	CurrentRevisionRef         *string               `json:"current_revision_ref"`
	CoreMembershipAtomRetained bool                  `json:"core_membership_atom_retained"`
}

func (s *Service) ForgetPreview(ctx context.Context, target model.ObjectDeletionTarget) (*ForgetPreviewResult, error) {
	if err := target.Validate(); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid forget target")
	}

	var out *ForgetPreviewResult
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var innerErr error
		out, innerErr = maintBuildForgetPreview(rx, target)
		return innerErr
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return out, nil
}

func maintBuildForgetPreview(rx *store.ReadTx, target model.ObjectDeletionTarget) (*ForgetPreviewResult, error) {
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return nil, err
	}
	frontier := opsUint64(meta.SeqCounter)
	targetKind := target.KindName()
	targetID := target.ObjectRef()
	coreAtomRetained := target.Kind == model.ProposalTargetCoreMembership

	if gen, err := sqlite.QueryOne(
		rx.Conn(),
		`SELECT deletion_generation FROM object_deletions WHERE target_kind = ? AND target_id = ?`,
		func(stmt *sqlite3.Stmt) (uint64, error) { return opsUint64(stmt.ColumnInt64(0)), nil },
		targetKind, targetID,
	); err == nil {
		revRef := fmt.Sprintf("deletion-generation-%d", gen)
		return &ForgetPreviewResult{
			Frontier:                   frontier,
			Status:                     DeletionPreviewNoDelta,
			CurrentRevisionRef:         &revRef,
			CoreMembershipAtomRetained: coreAtomRetained,
		}, nil
	} else if !errors.Is(err, sqlite.ErrNotFound) {
		return nil, err
	}

	var (
		allRevs    []string
		currentRev string
	)
	switch target.Kind {
	case model.ProposalTargetAtom:
		allRevs, currentRev, err = maintLoadTargetRevisions(rx.Conn(),
			`SELECT revision_id, is_current FROM atoms WHERE atom_id = ? ORDER BY revision_id ASC`, targetID)
	case model.ProposalTargetProcedure:
		allRevs, currentRev, err = maintLoadTargetRevisions(rx.Conn(),
			`SELECT revision_id, is_current FROM procedures WHERE procedure_id = ? ORDER BY revision_id ASC`, targetID)
	case model.ProposalTargetCoreMembership:
		allRevs, currentRev, err = maintLoadTargetRevisions(rx.Conn(),
			`SELECT membership_revision_id, is_current FROM core_memberships WHERE core_membership_id = ? ORDER BY membership_revision_id ASC`, targetID)
	}
	if err != nil {
		return nil, err
	}
	if len(allRevs) == 0 {
		return &ForgetPreviewResult{
			Frontier:                   frontier,
			Status:                     DeletionPreviewUnavailable,
			Preview:                    nil,
			CurrentRevisionRef:         nil,
			CoreMembershipAtomRetained: coreAtomRetained,
		}, nil
	}
	if currentRev == "" {
		currentRev = allRevs[len(allRevs)-1]
	}

	parsedRevs := make([]model.RevisionID, 0, len(allRevs))
	for _, r := range allRevs {
		rid, parseErr := model.ParseRevisionID(r)
		if parseErr != nil {
			return nil, store.ErrStoreCorrupt
		}
		parsedRevs = append(parsedRevs, rid)
	}
	curRevID, err := model.ParseRevisionID(currentRev)
	if err != nil {
		return nil, store.ErrStoreCorrupt
	}

	allTargetIDs := make([]string, 0, len(allRevs)+1)
	allTargetIDs = append(allTargetIDs, targetID)
	allTargetIDs = append(allTargetIDs, allRevs...)

	sharedCnt, suppressedCnt, err := maintCountSuppressionImpact(rx, targetID, allTargetIDs)
	if err != nil {
		return nil, err
	}

	downstream, err := store.FindDownstreamSupportImpact(rx, allTargetIDs)
	if err != nil {
		return nil, err
	}
	contractCnt := uint32(len(downstream.ContractIDs))
	procHoldCnt := uint32(len(downstream.ProcedureIDs))

	curRevStr := curRevID.String()
	return &ForgetPreviewResult{
		Frontier:           frontier,
		Status:             DeletionPreviewAvailable,
		CurrentRevisionRef: &curRevStr,
		Preview: &ForgetPreviewDetails{
			Target:                             target,
			CurrentRevisionID:                  curRevID,
			ExactRevisionIDs:                   parsedRevs,
			DeletionGeneration:                 opsUint64(meta.ObjectDeletionGeneration) + 1,
			SharedSourceCount:                  sharedCnt,
			SuppressedSourceCount:              suppressedCnt,
			SuppressionRefCount:                suppressedCnt,
			DownstreamSupportRevalidationCount: contractCnt,
			DependentProcedureReviewHoldCount:  procHoldCnt,
		},
		CoreMembershipAtomRetained: coreAtomRetained,
	}, nil
}

func maintLoadTargetRevisions(conn *sqlite3.Conn, query, targetID string) ([]string, string, error) {
	var revs []string
	var cur string
	err := sqlite.ForEach(conn, query, func(stmt *sqlite3.Stmt) error {
		rev := stmt.ColumnText(0)
		revs = append(revs, rev)
		if stmt.ColumnInt64(1) != 0 {
			cur = rev
		}
		return nil
	}, targetID)
	if err != nil {
		return nil, "", err
	}
	sort.Strings(revs)
	return revs, cur, nil
}

func maintCountSuppressionImpact(r store.Reader, targetID string, allTargetIDs []string) (sharedCnt, suppressedCnt uint32, err error) {
	conn := r.Conn()
	ph := sqlite.Placeholders(len(allTargetIDs))
	targetArgs := make([]any, len(allTargetIDs))
	for i, id := range allTargetIDs {
		targetArgs[i] = id
	}
	args1 := append(append([]any{targetID}, targetArgs...), targetArgs...)
	h1, err := opsQueryStrings(conn,
		`SELECT DISTINCT suppression_ref_hash FROM search_docs
		 WHERE suppression_ref_hash IS NOT NULL
		   AND (source_ref = ? OR doc_id IN (`+ph+`) OR candidate_id IN (`+ph+`))`,
		args1...)
	if err != nil {
		return 0, 0, err
	}
	h2, err := opsQueryStrings(conn,
		`SELECT DISTINCT sr.suppression_ref_hash
		 FROM relations rel
		 JOIN source_records sr ON sr.source_observation_id = rel.target_id
		 WHERE rel.relation_kind = 'atom_from_source_observation'
		   AND rel.source_id IN (`+ph+`)
		   AND sr.suppression_ref_hash IS NOT NULL`,
		targetArgs...)
	if err != nil {
		return 0, 0, err
	}
	impact, err := store.AnalyzeForgetSuppressionImpact(r, targetID, allTargetIDs, append(h1, h2...))
	if err != nil {
		return 0, 0, err
	}
	return uint32(len(impact.SharedHashes)), uint32(len(impact.ExclusiveHashes)), nil
}

func maintDeriveDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	switch target.Kind {
	case model.ProposalTargetAtom:
		return maintDeriveAtomDeletionGuards(conn, target)
	case model.ProposalTargetProcedure:
		return maintDeriveProcedureDeletionGuards(conn, target)
	case model.ProposalTargetCoreMembership:
		return maintDeriveCoreMembershipDeletionGuards(conn, target)
	default:
		return model.ObjectDeletionGuards{}, model.NewError(model.ErrorInvalidInput, "invalid object deletion target")
	}
}

func maintDeriveAtomDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	type atomRow struct {
		kind        string
		scopeKind   string
		repoID      string
		wtID        string
		taskID      string
		subject     string
		predicate   string
		text        string
		revisionID  string
		payloadJSON string
	}
	row, err := sqlite.QueryOne(conn, `
		SELECT kind, scope_kind, COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, ''),
		       subject, predicate, text, revision_id, payload_json
		FROM atoms
		WHERE atom_id = ?
		ORDER BY is_current DESC, revision_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (atomRow, error) {
		return atomRow{
			kind:        stmt.ColumnText(0),
			scopeKind:   stmt.ColumnText(1),
			repoID:      stmt.ColumnText(2),
			wtID:        stmt.ColumnText(3),
			taskID:      stmt.ColumnText(4),
			subject:     stmt.ColumnText(5),
			predicate:   stmt.ColumnText(6),
			text:        stmt.ColumnText(7),
			revisionID:  stmt.ColumnText(8),
			payloadJSON: stmt.ColumnText(9),
		}, nil
	}, target.AtomID.String())
	if errors.Is(err, sqlite.ErrNotFound) {
		return model.ObjectDeletionGuards{}, store.ErrNotFound
	}
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}

	var atom model.Atom
	if json.Unmarshal([]byte(row.payloadJSON), &atom) != nil ||
		!atom.Kind.Valid() ||
		atom.Scope.Validate() != nil {
		return model.ObjectDeletionGuards{}, store.ErrStoreCorrupt
	}
	if atom.AtomID == "" {
		atom.AtomID = target.AtomID
	}
	if atom.RevisionID == "" {
		atom.RevisionID = model.RevisionID(row.revisionID)
	}
	cohortRefs, err := maintAtomSourceCohortRefs(conn, atom)
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}
	return model.DeriveAtomDeletionGuards(target.AtomID, atom.Kind, atom.Value, atom.Scope, cohortRefs)
}

func maintAtomSourceCohortRefs(conn *sqlite3.Conn, atom model.Atom) ([]string, error) {
	if atom.AcceptedProposalRevisionID != nil {
		if refs, found, err := maintAcceptedProposalCohortRefsByRev(conn, atom.AcceptedProposalRevisionID.String(), func(p model.RevisionProposal) bool {
			return p.Acceptance != nil &&
				p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetAtom &&
				p.Acceptance.AcceptedTarget.AtomID == atom.AtomID &&
				p.Acceptance.AcceptedTarget.AtomRevisionID == atom.RevisionID
		}); err != nil {
			return nil, err
		} else if found {
			return refs, nil
		}
	}
	if refs, found, err := maintAcceptedProposalCohortRefsScan(conn, "atom", atom.RevisionID.String(), func(p model.RevisionProposal) bool {
		return p.Acceptance != nil &&
			p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetAtom &&
			p.Acceptance.AcceptedTarget.AtomID == atom.AtomID &&
			p.Acceptance.AcceptedTarget.AtomRevisionID == atom.RevisionID
	}); err != nil {
		return nil, err
	} else if found {
		return refs, nil
	}

	refs := make([]string, 0, len(atom.SourceObservationRefs)+len(atom.EvidenceRefs))
	for _, obs := range atom.SourceObservationRefs {
		refs = append(refs, obs.String())
	}
	refs = append(refs, atom.EvidenceRefs...)
	if len(refs) == 0 && atom.RevisionID != "" {
		relRefs, err := opsQueryStrings(conn, `
			SELECT target_id FROM relations
			WHERE relation_kind = 'atom_from_source_observation' AND source_id = ?
		`, atom.RevisionID.String())
		if err != nil {
			return nil, err
		}
		refs = append(refs, relRefs...)
	}
	return model.NormalizeDeletionGuardRefs(refs), nil
}

func maintDeriveProcedureDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	type procRow struct {
		scopeKind   string
		repoID      string
		wtID        string
		title       string
		summary     string
		revisionID  string
		payloadJSON string
	}
	row, err := sqlite.QueryOne(conn, `
		SELECT scope_kind, COALESCE(repository_id, ''), COALESCE(worktree_id, ''),
		       title, summary, revision_id, payload_json
		FROM procedures
		WHERE procedure_id = ?
		ORDER BY is_current DESC, revision_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (procRow, error) {
		return procRow{
			scopeKind:   stmt.ColumnText(0),
			repoID:      stmt.ColumnText(1),
			wtID:        stmt.ColumnText(2),
			title:       stmt.ColumnText(3),
			summary:     stmt.ColumnText(4),
			revisionID:  stmt.ColumnText(5),
			payloadJSON: stmt.ColumnText(6),
		}, nil
	}, target.ProcedureID.String())
	if errors.Is(err, sqlite.ErrNotFound) {
		return model.ObjectDeletionGuards{}, store.ErrNotFound
	}
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}

	var procRev model.ProcedureRevision
	if json.Unmarshal([]byte(row.payloadJSON), &procRev) != nil ||
		!procRev.Draft.Kind.Valid() ||
		procRev.Draft.Scope.ValidateForProcedure() != nil {
		return model.ObjectDeletionGuards{}, store.ErrStoreCorrupt
	}
	if procRev.ProcedureID == "" {
		procRev.ProcedureID = target.ProcedureID
	}
	if procRev.RevisionID == "" {
		procRev.RevisionID = model.RevisionID(row.revisionID)
	}
	cohortRefs, err := maintProcedureSourceCohortRefs(conn, procRev)
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}
	return model.DeriveProcedureDeletionGuards(target.ProcedureID, procRev.Draft, cohortRefs)
}

func maintProcedureSourceCohortRefs(conn *sqlite3.Conn, procRev model.ProcedureRevision) ([]string, error) {
	if refs, found, err := maintAcceptedProposalCohortRefsScan(conn, "procedure", procRev.RevisionID.String(), func(p model.RevisionProposal) bool {
		return p.Acceptance != nil &&
			p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetProcedure &&
			p.Acceptance.AcceptedTarget.ProcedureID == procRev.ProcedureID &&
			p.Acceptance.AcceptedTarget.ProcedureRevisionID == procRev.RevisionID
	}); err != nil {
		return nil, err
	} else if found {
		return refs, nil
	}
	return model.NormalizeDeletionGuardRefs(procRev.Draft.EvidenceRefs), nil
}

func maintDeriveCoreMembershipDeletionGuards(conn *sqlite3.Conn, target model.ObjectDeletionTarget) (model.ObjectDeletionGuards, error) {
	type cmRow struct {
		scopeKind   string
		repoID      string
		atomRevID   string
		memRevID    string
		payloadJSON string
	}
	row, err := sqlite.QueryOne(conn, `
		SELECT scope_kind, COALESCE(repository_id, ''), atom_revision_id, membership_revision_id, payload_json
		FROM core_memberships
		WHERE core_membership_id = ?
		ORDER BY is_current DESC, membership_revision_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (cmRow, error) {
		return cmRow{
			scopeKind:   stmt.ColumnText(0),
			repoID:      stmt.ColumnText(1),
			atomRevID:   stmt.ColumnText(2),
			memRevID:    stmt.ColumnText(3),
			payloadJSON: stmt.ColumnText(4),
		}, nil
	}, target.CoreMembershipID.String())
	if errors.Is(err, sqlite.ErrNotFound) {
		return model.ObjectDeletionGuards{}, store.ErrNotFound
	}
	if err != nil {
		return model.ObjectDeletionGuards{}, err
	}

	var cm struct {
		ScopeIdentity                  model.CoreScopeIdentity `json:"scope_identity"`
		AtomRevisionID                 model.RevisionID        `json:"atom_revision_id"`
		MembershipRevisionID           model.RevisionID        `json:"membership_revision_id"`
		Active                         bool                    `json:"active"`
		SupersedesMembershipRevisionID *model.RevisionID       `json:"supersedes_membership_revision_id"`
		CreatedByAcceptanceRef         model.RevisionID        `json:"created_by_acceptance_ref"`
	}
	if json.Unmarshal([]byte(row.payloadJSON), &cm) != nil {
		return model.ObjectDeletionGuards{}, store.ErrStoreCorrupt
	}
	if cm.ScopeIdentity.Validate() != nil || cm.AtomRevisionID.Validate() != nil {
		return model.ObjectDeletionGuards{}, store.ErrStoreCorrupt
	}
	grantRev := cm.MembershipRevisionID
	if grantRev == "" {
		grantRev = model.RevisionID(row.memRevID)
	}
	if !cm.Active && cm.SupersedesMembershipRevisionID != nil && *cm.SupersedesMembershipRevisionID != "" {
		grantRev = *cm.SupersedesMembershipRevisionID
	}

	var cohortRefs []string
	if cm.CreatedByAcceptanceRef != "" {
		if refs, found, err := maintAcceptedProposalCohortRefsByRev(conn, cm.CreatedByAcceptanceRef.String(), func(p model.RevisionProposal) bool {
			return p.Acceptance != nil &&
				p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetCoreMembership &&
				p.Acceptance.AcceptedTarget.CoreMembershipID == target.CoreMembershipID &&
				p.Acceptance.AcceptedTarget.MembershipRevisionID == grantRev
		}); err != nil {
			return model.ObjectDeletionGuards{}, err
		} else if found {
			cohortRefs = refs
		}
	}
	if len(cohortRefs) == 0 && grantRev != "" {
		if refs, found, err := maintAcceptedProposalCohortRefsScan(conn, "core_membership", grantRev.String(), func(p model.RevisionProposal) bool {
			return p.Acceptance != nil &&
				p.Acceptance.AcceptedTarget.Kind == model.AcceptedTargetCoreMembership &&
				p.Acceptance.AcceptedTarget.CoreMembershipID == target.CoreMembershipID &&
				p.Acceptance.AcceptedTarget.MembershipRevisionID == grantRev
		}); err != nil {
			return model.ObjectDeletionGuards{}, err
		} else if found {
			cohortRefs = refs
		}
	}

	return model.DeriveCoreMembershipDeletionGuards(target.CoreMembershipID, cm.AtomRevisionID, cm.ScopeIdentity, cohortRefs)
}

func maintAcceptedProposalCohortRefsByRev(conn *sqlite3.Conn, propRevID string, match func(model.RevisionProposal) bool) ([]string, bool, error) {
	raw, err := sqlite.QueryOne(conn, `
		SELECT payload_json FROM proposals
		WHERE proposal_revision_id = ? AND status = 'accepted'
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, propRevID)
	if errors.Is(err, sqlite.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var prop model.RevisionProposal
	if json.Unmarshal([]byte(raw), &prop) != nil || !match(prop) {
		return nil, false, nil
	}
	return model.NormalizeDeletionGuardRefs(prop.SourceCohortRefs), true, nil
}

func maintAcceptedProposalCohortRefsScan(
	conn *sqlite3.Conn,
	targetKind, revNeedle string,
	match func(model.RevisionProposal) bool,
) ([]string, bool, error) {
	if revNeedle == "" {
		return nil, false, nil
	}
	var foundRefs []string
	found := false
	err := sqlite.ForEach(conn, `
		SELECT payload_json FROM proposals
		WHERE target_kind = ? AND status = 'accepted' AND instr(payload_json, ?) > 0
		ORDER BY updated_seq DESC
	`, func(stmt *sqlite3.Stmt) error {
		if found {
			return nil
		}
		var prop model.RevisionProposal
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &prop) != nil {
			return nil
		}
		if match(prop) {
			foundRefs = model.NormalizeDeletionGuardRefs(prop.SourceCohortRefs)
			found = true
		}
		return nil
	}, targetKind, revNeedle)
	if err != nil {
		return nil, false, err
	}
	return foundRefs, found, nil
}
