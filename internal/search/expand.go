package search

import (
	"fmt"
	"sort"

	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
)

// KeptRelations is the closed 23-relation whitelist traversed by bounded 2-hop
// search relation expansion (matching Rust crates/evertrace-engine/src/search/expand.rs).
var KeptRelations = []string{
	"procedure_usage_to_revision",
	"task_contains_workstream",
	"workstream_parent",
	"workstream_dependency",
	"episode_to_task",
	"episode_to_workstream",
	"episode_to_attempt",
	"attempt_to_task",
	"attempt_to_workstream",
	"attempt_to_episode",
	"binding_to_primary_task",
	"binding_to_primary_workstream",
	"binding_to_scope_effect",
	"operation_to_binding_revision",
	"operation_to_scope_effect",
	"atom_supersedes",
	"atom_supports",
	"atom_contradicts",
	"atom_from_source_observation",
	"core_membership_to_atom_revision",
	"support_contract_supports_revision",
	"artifact_produced_by_operation",
	"result_to_raw_artifact",
}

var keptRelationSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(KeptRelations))
	for _, k := range KeptRelations {
		m[k] = struct{}{}
	}
	return m
}()

// IsKeptRelation reports whether kind is in the 23-entry KeptRelations whitelist.
func IsKeptRelation(kind string) bool {
	_, ok := keptRelationSet[kind]
	return ok
}

type RelationDirection uint8

const (
	RelationOutgoing RelationDirection = iota
	RelationIncoming
	RelationAdjacent
	RelationWithinSources
)

// RelationExpansion holds discovered neighbor IDs from bounded BFS expansion.
type RelationExpansion struct {
	NeighborRefs []string
	Incomplete   bool
}

// QueryAdjacentRelations queries the SQLite `relations` table bounded by limit,
// setting truncated=true if more than limit edges match.
func QueryAdjacentRelations(
	rx *store.ReadTx,
	seeds []string,
	kinds []string,
	dir RelationDirection,
	limit int,
) ([]store.Relation, bool, error) {
	if rx == nil || len(seeds) == 0 || len(kinds) == 0 || limit <= 0 {
		return nil, false, nil
	}
	seedPh := sqliteutil.Placeholders(len(seeds))
	kindPh := sqliteutil.Placeholders(len(kinds))

	var where string
	var args []any
	args = append(args, stringsToAny(kinds)...)

	switch dir {
	case RelationOutgoing:
		where = `relation_kind IN (` + kindPh + `) AND source_id IN (` + seedPh + `)`
		args = append(args, stringsToAny(seeds)...)
	case RelationIncoming:
		where = `relation_kind IN (` + kindPh + `) AND target_id IN (` + seedPh + `)`
		args = append(args, stringsToAny(seeds)...)
	case RelationAdjacent:
		where = `relation_kind IN (` + kindPh + `) AND (source_id IN (` + seedPh + `) OR target_id IN (` + seedPh + `))`
		args = append(args, stringsToAny(seeds)...)
		args = append(args, stringsToAny(seeds)...)
	case RelationWithinSources:
		where = `relation_kind IN (` + kindPh + `) AND source_id IN (` + seedPh + `) AND target_id IN (` + seedPh + `)`
		args = append(args, stringsToAny(seeds)...)
		args = append(args, stringsToAny(seeds)...)
	default:
		return nil, false, ErrInvalidQuery
	}
	args = append(args, int64(limit+1))

	stmt, _, err := rx.Conn().Prepare(`
		SELECT relation_kind, source_id, target_id, updated_seq
		FROM relations
		WHERE ` + where + `
		ORDER BY relation_kind ASC, source_id ASC, target_id ASC
		LIMIT ?
	`)
	if err != nil {
		return nil, false, fmt.Errorf("search: prepare relations query: %w", err)
	}
	defer stmt.Close()
	if err := sqliteutil.BindArgs(stmt, args...); err != nil {
		return nil, false, err
	}

	edges := make([]store.Relation, 0)
	for stmt.Step() {
		edges = append(edges, store.Relation{
			RelationKind: stmt.ColumnText(0),
			SourceID:     stmt.ColumnText(1),
			TargetID:     stmt.ColumnText(2),
			UpdatedSeq:   stmt.ColumnInt64(3),
		})
	}
	if err := stmt.Err(); err != nil {
		return nil, false, fmt.Errorf("search: step relations query: %w", err)
	}
	truncated := len(edges) > limit
	if truncated {
		edges = edges[:limit]
	}
	return edges, truncated, nil
}

// ExpandRelations executes bounded BFS up to min(maxHops, 2) over KeptRelations.
func ExpandRelations(
	rx *store.ReadTx,
	seedRefs []string,
	requestedKinds []string,
	maxHops uint8,
	limit int,
) (RelationExpansion, error) {
	if rx == nil || len(seedRefs) == 0 || maxHops == 0 || limit <= 0 {
		return RelationExpansion{}, nil
	}
	kinds := make([]string, 0, len(requestedKinds))
	seenKind := make(map[string]struct{}, len(requestedKinds))
	for _, k := range requestedKinds {
		if IsKeptRelation(k) {
			if _, dup := seenKind[k]; !dup {
				seenKind[k] = struct{}{}
				kinds = append(kinds, k)
			}
		}
	}
	if len(kinds) == 0 {
		return RelationExpansion{}, nil
	}

	visited := make(map[string]struct{}, len(seedRefs))
	frontier := make([]string, 0, len(seedRefs))
	for _, s := range seedRefs {
		if s == "" {
			continue
		}
		if _, dup := visited[s]; !dup {
			visited[s] = struct{}{}
			frontier = append(frontier, s)
		}
	}

	discovered := make(map[string]struct{})
	incomplete := false
	hops := maxHops
	if hops > 2 {
		hops = 2
	}

	for hop := uint8(0); hop < hops; hop++ {
		if len(frontier) == 0 || len(discovered) >= limit {
			break
		}
		budget := limit - len(discovered)
		if budget < 1 {
			budget = 1
		}
		edges, truncated, err := QueryAdjacentRelations(rx, frontier, kinds, RelationAdjacent, budget)
		if err != nil {
			return RelationExpansion{}, err
		}
		if truncated {
			incomplete = true
		}
		nextFrontier := make([]string, 0)
		for _, edge := range edges {
			for _, endpoint := range []string{edge.SourceID, edge.TargetID} {
				if endpoint == "" {
					continue
				}
				if len(discovered) >= limit {
					incomplete = true
					break
				}
				if _, seen := visited[endpoint]; !seen {
					visited[endpoint] = struct{}{}
					discovered[endpoint] = struct{}{}
					nextFrontier = append(nextFrontier, endpoint)
				}
			}
		}
		frontier = nextFrontier
	}

	neighbors := sortedSetKeys(discovered)
	return RelationExpansion{
		NeighborRefs: neighbors,
		Incomplete:   incomplete,
	}, nil
}

// DetectAtomConflicts checks WithinSources `atom_contradicts` edges across
// selected atom_revision candidates (bounded to min(2*N, 64)).
func DetectAtomConflicts(rx *store.ReadTx, candidateIDs []string) (map[string]struct{}, error) {
	conflicted := make(map[string]struct{})
	if rx == nil || len(candidateIDs) < 2 {
		return conflicted, nil
	}
	limit := len(candidateIDs) * 2
	if limit > 64 {
		limit = 64
	}
	edges, _, err := QueryAdjacentRelations(rx, candidateIDs, []string{AtomContradictsRelation}, RelationWithinSources, limit)
	if err != nil {
		return nil, err
	}
	idSet := make(map[string]struct{}, len(candidateIDs))
	for _, id := range candidateIDs {
		idSet[id] = struct{}{}
	}
	for _, edge := range edges {
		_, hasSrc := idSet[edge.SourceID]
		_, hasDst := idSet[edge.TargetID]
		if hasSrc && hasDst {
			conflicted[edge.SourceID] = struct{}{}
			conflicted[edge.TargetID] = struct{}{}
		}
	}
	return conflicted, nil
}

func stringsToAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
