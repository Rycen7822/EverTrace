package governance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

var errRevRetryFrontier = errors.New("governance: retry frontier")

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
		frontier, err := revGetFrontier(rx)
		if err != nil {
			return err
		}
		hasFailed, err := revHasFailedJob(rx)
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
					var p model.RevisionProposal
					if err := codec.UnmarshalStrict([]byte(row.PayloadJSON), &p); err != nil {
						return fmt.Errorf("%w: decode automatic proposal: %v", store.ErrStoreCorrupt, err)
					}
					dbRepo, dbWt, dbTask := "", "", ""
					if row.RepositoryID != nil {
						dbRepo = *row.RepositoryID
					}
					if row.WorktreeID != nil {
						dbWt = *row.WorktreeID
					}
					if row.TaskID != nil {
						dbTask = *row.TaskID
					}
					ok, err := s.revCanAccessInboxProposal(ctx, rx, dbRepo, dbWt, dbTask, p)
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

		type rawInboxRow struct {
			entry  InboxEntry
			repoID string
			wtID   string
			taskID string
		}
		rawRows, err := govQueryAll(rx.Conn(), `
			SELECT p.updated_seq, p.payload_json, COALESCE(p.repository_id, ''),
			       COALESCE(p.worktree_id, ''), COALESCE(p.task_id, '')
			FROM proposals p
			WHERE p.is_current = 1
			  AND p.status IN ('pending', 'deferred')
			  AND (p.repository_id IS NULL OR (
			    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = p.repository_id)
			    AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.repository_id = p.repository_id
			      AND (r.user_disabled = 1 OR r.trust_revoked = 1))
			  ))
			  AND (p.worktree_id IS NULL OR (
			    NOT EXISTS (SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id
			      WHERE w.worktree_id = p.worktree_id AND w.is_current = 1)
			    AND NOT EXISTS (SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id
			      WHERE w.worktree_id = p.worktree_id AND w.is_current = 1
			      AND (r.user_disabled = 1 OR r.trust_revoked = 1))
			  ))
			  AND (p.target_id IS NULL OR NOT EXISTS (SELECT 1 FROM object_deletions od
			    WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id))
			ORDER BY p.updated_seq DESC, p.proposal_revision_id DESC
		`, func(stmt *sqlite3.Stmt) (rawInboxRow, error) {
			p, err := govDecodeStrict[model.RevisionProposal](stmt.ColumnText(1), "inbox proposal")
			return rawInboxRow{
				entry: InboxEntry{
					Proposal:    p,
					ExplicitAdd: revIsExplicitAddProposal(p),
					UpdatedSeq:  stmt.ColumnInt64(0),
				},
				repoID: stmt.ColumnText(2),
				wtID:   stmt.ColumnText(3),
				taskID: stmt.ColumnText(4),
			}, err
		})
		if err != nil {
			return err
		}
		all := make([]InboxEntry, 0, len(rawRows))
		for _, r := range rawRows {
			ok, err := s.revCanAccessInboxProposal(ctx, rx, r.repoID, r.wtID, r.taskID, r.entry.Proposal)
			if err != nil {
				return err
			}
			if ok {
				all = append(all, r.entry)
			}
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

func (s *ReviewService) revCanAccessInboxProposal(
	ctx context.Context, r store.Reader, dbRepoID, dbWtID, dbTaskID string, p model.RevisionProposal,
) (bool, error) {
	ok, err := s.revCanAccessScopeRefs(ctx, r, dbRepoID, dbWtID, dbTaskID)
	if err != nil || !ok {
		return ok, err
	}
	if sc := revProposalScope(p); sc != nil {
		ok, err := s.revCanAccessScope(ctx, r, *sc)
		if err != nil || !ok {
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
