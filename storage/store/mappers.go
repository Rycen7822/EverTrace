package store

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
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

func RepositoryDisplayName(r Reader, repoID string) *string {
	if r == nil || r.Conn() == nil || repoID == "" {
		return nil
	}
	rawPath, err := sqlite.QueryOne(r.Conn(), `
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
