package governance

import (
	"context"
	"slices"
	"sort"

	"evertrace/core/model"
	"evertrace/storage/store"
)

type InboxQuery struct {
	Automatic          bool
	AfterProposalRevID string
	Limit              int
}

type InboxEntry struct {
	Proposal    model.RevisionProposal `json:"proposal"`
	ExplicitAdd bool                   `json:"explicit_add"`
	UpdatedSeq  int64                  `json:"updated_seq"`
}

type InboxPage struct {
	Frontier     uint64       `json:"frontier"`
	Items        []InboxEntry `json:"items"`
	HasMore      bool         `json:"has_more"`
	HasFailedJob bool         `json:"has_failed_job"`
}

// ReadInbox returns newest-first automatic acceptance records, or pending/deferred proposals with explicit_add pinned first.
func (s *ReviewService) ReadInbox(ctx context.Context, q InboxQuery) (*InboxPage, error) {
	limit := q.Limit
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	var page *InboxPage
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		frontier, err := store.GetFrontier(rx)
		if err != nil {
			return err
		}
		hasFailed, err := store.HasFailedJob(rx)
		if err != nil {
			return err
		}
		if q.Automatic {
			items := make([]InboxEntry, 0, limit)
			hasMore := false
			cursor := q.AfterProposalRevID
			for {
				rows, rawMore, err := rx.ListAutomaticAcceptanceRefs(cursor, limit)
				if err != nil {
					return err
				}
				for _, row := range rows {
					p, err := govDecodeStrict[model.RevisionProposal](row.PayloadJSON, "automatic proposal")
					if err != nil {
						return err
					}
					ok, err := s.revCanAccessProposalRow(ctx, rx, row, p)
					if err != nil {
						return err
					}
					if !ok {
						continue
					}
					if len(items) == limit {
						hasMore = true
						break
					}
					items = append(items, InboxEntry{
						Proposal:    p,
						ExplicitAdd: revIsExplicitAddProposal(p),
						UpdatedSeq:  row.UpdatedSeq,
					})
				}
				if hasMore || !rawMore || len(rows) == 0 {
					break
				}
				cursor = rows[len(rows)-1].ProposalRevisionID
			}
			page = &InboxPage{
				Frontier:     frontier,
				Items:        items,
				HasMore:      hasMore,
				HasFailedJob: hasFailed,
			}
			return nil
		}

		all := make([]InboxEntry, 0, limit)
		var afterSeq int64
		var afterRev string
		for {
			rows, more, err := rx.ListOpenInboxProposals(afterSeq, afterRev, 200)
			if err != nil {
				return err
			}
			for _, row := range rows {
				p, err := govDecodeStrict[model.RevisionProposal](row.PayloadJSON, "inbox proposal")
				if err != nil {
					return err
				}
				ok, err := s.revCanAccessProposalRow(ctx, rx, row, p)
				if err != nil {
					return err
				}
				if ok {
					all = append(all, InboxEntry{
						Proposal:    p,
						ExplicitAdd: revIsExplicitAddProposal(p),
						UpdatedSeq:  row.UpdatedSeq,
					})
				}
			}
			if !more || len(rows) == 0 {
				break
			}
			last := rows[len(rows)-1]
			afterSeq, afterRev = last.UpdatedSeq, last.ProposalRevisionID
		}

		sort.SliceStable(all, func(i, j int) bool {
			return all[i].ExplicitAdd && !all[j].ExplicitAdd
		})

		start := 0
		if q.AfterProposalRevID != "" {
			found := false
			for i, it := range all {
				if it.Proposal.ProposalRevisionID.String() == q.AfterProposalRevID {
					start = i + 1
					found = true
					break
				}
			}
			if !found {
				return model.NewError(model.ErrorInvalidInput, "inbox cursor not found")
			}
		}
		rem := all[start:]
		hasMore := len(rem) > limit
		if hasMore {
			rem = rem[:limit]
		}
		page = &InboxPage{
			Frontier:     frontier,
			Items:        rem,
			HasMore:      hasMore,
			HasFailedJob: hasFailed,
		}
		return nil
	})
	return page, err
}

func revIsExplicitAddProposal(p model.RevisionProposal) bool {
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		return slices.Contains(p.Payload.Atom.Draft.Provenance, model.ProvenanceAgentClaimed)
	}
	return false
}

func (s *ReviewService) revCanAccessProposalRow(
	ctx context.Context, r store.Reader, row store.Proposal, p model.RevisionProposal,
) (bool, error) {
	repoID, wtID, taskID := "", "", ""
	if row.RepositoryID != nil {
		repoID = *row.RepositoryID
	}
	if row.WorktreeID != nil {
		wtID = *row.WorktreeID
	}
	if row.TaskID != nil {
		taskID = *row.TaskID
	}
	return s.revCanAccessInboxProposal(ctx, r, repoID, wtID, taskID, p)
}

func (s *ReviewService) revCanAccessInboxProposal(
	ctx context.Context, r store.Reader, dbRepoID, dbWtID, dbTaskID string, p model.RevisionProposal,
) (bool, error) {
	if ok, err := s.revCanAccessScopeRefs(ctx, r, dbRepoID, dbWtID, dbTaskID); err != nil || !ok {
		return ok, err
	}
	if sc := revProposalScope(p); sc != nil {
		if ok, err := s.revCanAccessScope(ctx, r, *sc); err != nil || !ok {
			return ok, err
		}
	}
	if p.BaseRevisionID != nil {
		switch p.TargetKind {
		case model.ProposalTargetAtom:
			if a, _, err := revGetAtomByRevision(r, *p.BaseRevisionID); err == nil && a != nil {
				return s.revCanAccessScope(ctx, r, a.Scope)
			}
		case model.ProposalTargetProcedure:
			if pr, _, _, err := revGetProcedureByRevision(r, *p.BaseRevisionID); err == nil && pr != nil {
				return s.revCanAccessScope(ctx, r, pr.Draft.Scope)
			}
		case model.ProposalTargetCoreMembership:
			if cm, _, err := revGetCoreMembershipByRevision(r, *p.BaseRevisionID); err == nil && cm != nil {
				return s.revCanAccessScope(ctx, r, cm.ScopeIdentity.AsScope())
			}
		}
	}
	return true, nil
}
