package web

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func isModelScopeReadableTx(rx *store.ReadTx, dbRepoID, dbWtID, dbTaskID string, sc model.Scope) (bool, error) {
	ok, err := rx.IsScopeReadable(dbRepoID, dbWtID, dbTaskID)
	if err != nil || !ok {
		return ok, err
	}
	return rx.IsScopeReadable(sc.RepositoryID.String(), sc.WorktreeID.String(), sc.TaskID.String())
}

func isDigestReadableTx(rx *store.ReadTx, row *store.SemanticDigest, d *model.SemanticDigest) (bool, error) {
	ok, err := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID))
	if err != nil || !ok {
		return ok, err
	}
	epRef := ""
	if d != nil && d.EpisodeRevisionID != nil {
		epRef = d.EpisodeRevisionID.String()
	} else if row.EpisodeID != nil && *row.EpisodeID != "" {
		epRef = *row.EpisodeID
	} else if d != nil && d.EpisodeID != nil {
		epRef = d.EpisodeID.String()
	}
	if epRef != "" {
		if epRow, ep, eErr := lookupWorkEpisodeByRef(rx, epRef); eErr == nil && ep != nil {
			taskID := firstNonEmpty(epRow.TaskID, ep.TaskID.String())
			return rx.IsScopeReadable(derefStr(epRow.RepositoryID), derefStr(epRow.WorktreeID), taskID)
		}
	}
	return true, nil
}

func isProposalReadableTx(rx *store.ReadTx, row *store.Proposal, p *model.RevisionProposal) (bool, error) {
	ok, err := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID))
	if err != nil || !ok || p == nil {
		return ok, err
	}
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			sc := p.Payload.Atom.Draft.Scope
			if ok, err = rx.IsScopeReadable(sc.RepositoryID.String(), sc.WorktreeID.String(), sc.TaskID.String()); err != nil || !ok {
				return ok, err
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			sc := p.Payload.Procedure.Draft.Scope
			if ok, err = rx.IsScopeReadable(sc.RepositoryID.String(), sc.WorktreeID.String(), sc.TaskID.String()); err != nil || !ok {
				return ok, err
			}
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			if ok, err = rx.IsRepositoryReadable(p.Payload.CoreMembership.ScopeIdentity.RepositoryID.String()); err != nil || !ok {
				return ok, err
			}
		}
	}
	if p.BaseRevisionID != nil {
		baseRev := p.BaseRevisionID.String()
		switch p.TargetKind {
		case model.ProposalTargetAtom:
			if aRow, a, err := lookupAtomByRef(rx, baseRev); err == nil && a != nil {
				return isModelScopeReadableTx(rx, derefStr(aRow.RepositoryID), derefStr(aRow.WorktreeID), derefStr(aRow.TaskID), a.Scope)
			}
		case model.ProposalTargetProcedure:
			if pRow, pr, err := lookupProcedureByRef(rx, baseRev); err == nil && pr != nil {
				return isModelScopeReadableTx(rx, derefStr(pRow.RepositoryID), derefStr(pRow.WorktreeID), "", pr.Draft.Scope)
			}
		case model.ProposalTargetCoreMembership:
			if cmRow, cm, err := lookupCoreMembershipByRef(rx, baseRev); err == nil && cm != nil {
				if ok, err := rx.IsRepositoryReadable(derefStr(cmRow.RepositoryID)); err != nil || !ok {
					return ok, err
				}
				return rx.IsRepositoryReadable(cm.ScopeIdentity.RepositoryID.String())
			}
		}
	}
	return true, nil
}

func lookupModel[Model, Row any](ref string, get func(string) (*Row, error), payload func(*Row) string) (*Row, *Model, error) {
	row, err := get(ref)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var m Model
	if err := codec.UnmarshalStrict([]byte(payload(row)), &m); err != nil {
		return nil, nil, err
	}
	return row, &m, nil
}

func lookupAtomByRef(rx *store.ReadTx, ref string) (*store.Atom, *model.Atom, error) {
	return lookupModel[model.Atom](ref, rx.GetAtomByRef, func(r *store.Atom) string { return r.PayloadJSON })
}

func lookupProcedureByRef(rx *store.ReadTx, ref string) (*store.Procedure, *model.ProcedureRevision, error) {
	return lookupModel[model.ProcedureRevision](ref, rx.GetProcedureByRef, func(r *store.Procedure) string { return r.PayloadJSON })
}

func lookupWorkEpisodeByRef(rx *store.ReadTx, ref string) (*store.WorkEpisode, *model.WorkEpisode, error) {
	return lookupModel[model.WorkEpisode](ref, rx.GetWorkEpisodeByRef, func(r *store.WorkEpisode) string { return r.PayloadJSON })
}

func lookupDigestByID(rx *store.ReadTx, id string) (*store.SemanticDigest, *model.SemanticDigest, error) {
	return lookupModel[model.SemanticDigest](id, rx.GetSemanticDigestByID, func(r *store.SemanticDigest) string { return r.PayloadJSON })
}

func lookupProposalByRef(rx *store.ReadTx, ref string) (*store.Proposal, *model.RevisionProposal, error) {
	return lookupModel[model.RevisionProposal](ref, rx.GetProposalByRef, func(r *store.Proposal) string { return r.PayloadJSON })
}

func lookupCoreMembershipByRef(rx *store.ReadTx, ref string) (*store.CoreMembership, *governance.ReviewCoreMembership, error) {
	return lookupModel[governance.ReviewCoreMembership](ref, rx.GetCoreMembershipByRef, func(r *store.CoreMembership) string { return r.PayloadJSON })
}

func lookupSourceRecord(rx *store.ReadTx, ref, rev string) (*store.SourceRecord, error) {
	rec, err := rx.GetSourceRecordByRef(ref, rev)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return rec, nil
}

type checkedRecord struct {
	atom           *model.Atom
	procedure      *model.ProcedureRevision
	workEpisode    *model.WorkEpisode
	digest         *model.SemanticDigest
	proposal       *model.RevisionProposal
	coreMembership *governance.ReviewCoreMembership
}

func (r *checkedRecord) found() bool {
	return r != nil && (r.atom != nil || r.procedure != nil || r.workEpisode != nil ||
		r.digest != nil || r.proposal != nil || r.coreMembership != nil)
}

func (r *checkedRecord) inferLineage() (string, string) {
	if r == nil {
		return "", ""
	}
	switch {
	case r.atom != nil:
		return "atom", r.atom.AtomID.String()
	case r.procedure != nil:
		return "procedure", r.procedure.ProcedureID.String()
	case r.proposal != nil:
		return "proposal", r.proposal.ProposalID.String()
	case r.coreMembership != nil:
		return "core_membership", r.coreMembership.CoreMembershipID.String()
	case r.digest != nil:
		return "semantic_digest", r.digest.SemanticDigestID.String()
	default:
		return "", ""
	}
}

func checkRecordAccessTx(rx *store.ReadTx, target string) (*checkedRecord, bool, error) {
	if row, a, err := lookupAtomByRef(rx, target); err == nil && a != nil {
		ok, aErr := isModelScopeReadableTx(rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), derefStr(row.TaskID), a.Scope)
		if aErr != nil || !ok {
			return nil, aErr == nil, aErr
		}
		return &checkedRecord{atom: a}, false, nil
	}
	if row, pr, err := lookupProcedureByRef(rx, target); err == nil && pr != nil {
		ok, aErr := isModelScopeReadableTx(rx, derefStr(row.RepositoryID), derefStr(row.WorktreeID), "", pr.Draft.Scope)
		if aErr != nil || !ok {
			return nil, aErr == nil, aErr
		}
		return &checkedRecord{procedure: pr}, false, nil
	}
	if row, ep, err := lookupWorkEpisodeByRef(rx, target); err == nil && ep != nil {
		ok, aErr := rx.IsScopeReadable(derefStr(row.RepositoryID), derefStr(row.WorktreeID), firstNonEmpty(row.TaskID, ep.TaskID.String()))
		if aErr != nil || !ok {
			return nil, aErr == nil, aErr
		}
		return &checkedRecord{workEpisode: ep}, false, nil
	}
	if row, d, err := lookupDigestByID(rx, target); err == nil && d != nil {
		ok, aErr := isDigestReadableTx(rx, row, d)
		if aErr != nil || !ok {
			return nil, aErr == nil, aErr
		}
		return &checkedRecord{digest: d}, false, nil
	}
	if row, p, err := lookupProposalByRef(rx, target); err == nil && p != nil {
		ok, aErr := isProposalReadableTx(rx, row, p)
		if aErr != nil || !ok {
			return nil, aErr == nil, aErr
		}
		return &checkedRecord{proposal: p}, false, nil
	}
	if row, cm, err := lookupCoreMembershipByRef(rx, target); err == nil && cm != nil {
		ok, aErr := rx.IsRepositoryReadable(derefStr(row.RepositoryID))
		if aErr != nil {
			return nil, false, aErr
		}
		if ok {
			if ok, aErr = rx.IsRepositoryReadable(cm.ScopeIdentity.RepositoryID.String()); aErr != nil {
				return nil, false, aErr
			}
		}
		if !ok {
			return nil, true, nil
		}
		return &checkedRecord{coreMembership: cm}, false, nil
	}
	return nil, false, nil
}

func formatRecordPayload(rec *checkedRecord, repr string) []byte {
	if rec == nil {
		return nil
	}
	wantJSON := repr == "semantic_json"
	switch {
	case rec.atom != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.atom, "", "  ")
			return b
		}
		return []byte(rec.atom.Value.Text)
	case rec.procedure != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.procedure, "", "  ")
			return b
		}
		return []byte(rec.procedure.Draft.Summary)
	case rec.workEpisode != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.workEpisode, "", "  ")
			return b
		}
		var sb strings.Builder
		sb.WriteString(rec.workEpisode.PhaseContract.LocalGoal)
		sb.WriteString("\n\n未解决事项\n")
		for i, loop := range rec.workEpisode.OpenLoops {
			sb.WriteString(strconv.Itoa(i+1) + ". " + loop + "\n")
		}
		return []byte(sb.String())
	case rec.digest != nil:
		if wantJSON {
			b, _ := json.MarshalIndent(rec.digest, "", "  ")
			return b
		}
		if rec.digest.Application.KeyInsight != nil {
			return []byte(*rec.digest.Application.KeyInsight)
		}
		return nil
	case rec.proposal != nil:
		b, _ := json.MarshalIndent(rec.proposal, "", "  ")
		return b
	case rec.coreMembership != nil:
		b, _ := json.MarshalIndent(rec.coreMembership, "", "  ")
		return b
	default:
		return nil
	}
}

func resolveScopeDisplayTx(rx *store.ReadTx, scope model.Scope) string {
	switch scope.Kind {
	case model.ScopeGlobal:
		return "全局"
	case model.ScopeTask:
		if scope.TaskID != "" {
			return "任务 " + ShortRef(scope.TaskID.String())
		}
		return "任务"
	case model.ScopeRepository, model.ScopeWorktree:
		prefix := "仓库"
		if scope.Kind == model.ScopeWorktree {
			prefix = "工作树"
		}
		repoID := scope.RepositoryID.String()
		if repoID == "" {
			return string(scope.Kind)
		}
		if rx != nil {
			if r, err := rx.GetRepository(repoID); err == nil && r != nil && r.CurrentPath != "" {
				if base, ok := pathBasename(r.CurrentPath); ok {
					return prefix + "：" + base
				}
			}
		}
		return prefix + "：" + ShortRef(repoID)
	default:
		return string(scope.Kind)
	}
}

type sourceDigestPill struct {
	DigestID  string `json:"digest_id"`
	PhaseName string `json:"phase_name,omitempty"`
	Headline  string `json:"headline,omitempty"`
}

func enrichSourceDigestsTx(rx *store.ReadTx, evidenceRefs []string) []sourceDigestPill {
	var refs []string
	for _, r := range evidenceRefs {
		if strings.HasPrefix(r, "sdig:") {
			refs = append(refs, r)
			if len(refs) >= 4 {
				break
			}
		}
	}
	if len(refs) == 0 || rx == nil {
		return nil
	}
	var out []sourceDigestPill
	for _, ref := range refs {
		dRow, d, err := lookupDigestByID(rx, ref)
		if err != nil || d == nil {
			continue
		}
		if ok, aErr := isDigestReadableTx(rx, dRow, d); aErr != nil || !ok {
			continue
		}
		epLabel := ""
		if d.EpisodeRevisionID != nil {
			if _, ep, err := lookupWorkEpisodeByRef(rx, d.EpisodeRevisionID.String()); err == nil && ep != nil {
				epLabel = ep.PhaseContract.PhaseLabel
			}
		}
		headline := ""
		if d.Application.KeyInsight != nil {
			headline = strings.TrimSpace(*d.Application.KeyInsight)
		}
		out = append(out, sourceDigestPill{
			DigestID:  d.SemanticDigestID.String(),
			PhaseName: epLabel,
			Headline:  SlicePrefix(headline, 120),
		})
	}
	return out
}

func revIDsToStrings(ids []model.RevisionID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

func obsIDsToStrings(ids []model.SourceObservationID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}
