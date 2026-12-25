package store

import "fmt"

// CountRevisions returns the exact number of stored revisions for (kind, objectID),
// matching ListRevisions's lineage table selection.
func (r *ReadTx) CountRevisions(kind, objectID string) (int64, error) {
	var q string
	var args []any
	switch kind {
	case "atom":
		q = `SELECT COUNT(*) FROM atoms`
		if objectID != "" {
			q += ` WHERE atom_id = ?`
			args = append(args, objectID)
		}
	case "proposal":
		q = `SELECT COUNT(*) FROM proposals`
		if objectID != "" {
			q += ` WHERE proposal_id = ?`
			args = append(args, objectID)
		}
	case "procedure":
		q = `SELECT COUNT(*) FROM procedures`
		if objectID != "" {
			q += ` WHERE procedure_id = ?`
			args = append(args, objectID)
		}
	case "core_membership":
		q = `SELECT COUNT(*) FROM core_memberships`
		if objectID != "" {
			q += ` WHERE core_membership_id = ?`
			args = append(args, objectID)
		}
	case "semantic_digest":
		q = `SELECT COUNT(*) FROM semantic_digests`
		if objectID != "" {
			q += ` WHERE semantic_digest_id = ?`
			args = append(args, objectID)
		}
	default:
		return 0, fmt.Errorf("%w: unknown revision lineage kind %q", ErrInvalidInput, kind)
	}
	return querySingleInt64(r.conn, q, args...)
}
