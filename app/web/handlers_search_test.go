package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"evertrace/core/model"
	"evertrace/storage/store"
)

func seedSearchableAtom(
	t *testing.T, st *store.Store, atomID, revID, subject, text string,
	eventUS int64, timeDomain string, validity model.ValidityInterval,
) {
	t.Helper()
	a := sampleAtom(atomID, revID, subject, text, model.RepositoryScope(testRepoID))
	a.CreatedAtUS = eventUS
	a.ValidityInterval = validity
	seedAtom(t, st, a, 0)
	repoStr, objKind, cur, lifecycle := testRepoID, "atom_revision", "current", "active"
	ep, auth := string(a.EpistemicStatus), string(a.Authority)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "doc:" + revID, RowVariant: "object", CandidateID: &revID, SourceRef: &atomID,
			ObjectKind: &objKind, Currentness: &cur, Lifecycle: &lifecycle, Epistemic: &ep, Authority: &auth,
			InstructionAuthority: string(model.InstructionAuthorityNone), RepositoryID: &repoStr,
			EventTimeUS: eventUS, RecordedAtUS: eventUS, TimeDomain: timeDomain,
			RetrievalCompleteness: "complete", Text: subject + " " + text,
		})
		return err
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", revID, err)
	}
}

func hitIDs(resp map[string]any) []string {
	arr, _ := resp["hits"].([]any)
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		m, _ := it.(map[string]any)
		out = append(out, m["candidate_id"].(string))
	}
	return out
}

func TestSearchRejectsInvalidTimeAndSequenceFilters(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, env.dir)
	validObs := "obs:" + strings.Repeat("a", 64)

	cases := []struct {
		name    string
		filters map[string]any
	}{
		{"non_numeric_from_us", map[string]any{"from_us": "not-a-timestamp"}},
		{"negative_from_us", map[string]any{"from_us": "-1"}},
		{"float_from_us", map[string]any{"from_us": "1000.5"}},
		{"overflow_from_us", map[string]any{"from_us": "99999999999999999999"}},
		{"from_gt_until", map[string]any{"from_us": "2000", "until_us": "1000"}},
		{"as_of_with_from", map[string]any{"as_of_us": "2000", "from_us": "1000"}},
		{"wrong_domain_for_timestamps", map[string]any{"time_domain": "source_sequence", "from_us": "1000"}},
		{"order_domain_without_ordering_shape", map[string]any{"time_domain": "event_time", "answer_shape": "source_snippet"}},
		{"sequence_without_source", map[string]any{"sequence": "5"}},
		{"source_without_sequence", map[string]any{"sequence_source": validObs}},
		{"invalid_sequence_source_id", map[string]any{"sequence_source": "not-an-obs", "sequence": "5"}},
		{"sequence_with_from_us", map[string]any{"sequence_source": validObs, "sequence": "5", "from_us": "1000"}},
		{"temporal_comparison_with_from_us", map[string]any{
			"answer_shape": "temporal_comparison", "targets": "atom:a\natom:b", "time_domain": "event_time", "from_us": "1000",
		}},
		{"count_without_unit", map[string]any{"answer_shape": "count"}},
		{"unit_without_count", map[string]any{"answer_shape": "source_snippet", "count_unit": "object_revision"}},
		{"invalid_statement_role", map[string]any{"statement_role": "bogus_role"}},
		{"invalid_relation", map[string]any{"relation": "bogus_rel"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, resp, _ := env.postJSON("/api/search", map[string]any{
				"text": "needle", "selection": map[string]any{"kind": "all"}, "filters": tc.filters, "after": nil,
			})
			if code != http.StatusBadRequest || resp["error"] != "invalid_input" {
				t.Fatalf("case %s: expected 400 invalid_input, got %d (%v)", tc.name, code, resp)
			}
		})
	}
}

func TestSearchFiltersEventTimeAndValidityAccurately(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, env.dir)

	t2023, t2025, t2065 := int64(1_700_000_000_000_000), int64(1_750_000_000_000_000), int64(2_999_999_999_999_999)
	aOldID, aOldRev := "atom:019d0000-0000-7000-8000-000000001001", "019d0000-0000-7000-8000-000000001002"
	endOld := t2023 + 10_000_000
	seedSearchableAtom(
		t, env.store, aOldID, aOldRev, "chronicle", "chrono_token older_2023_entry",
		t2023, "event_time", model.ValidityInterval{ValidFromUS: t2023, ValidUntilUS: &endOld},
	)
	aNewID, aNewRev := "atom:019d0000-0000-7000-8000-000000001003", "019d0000-0000-7000-8000-000000001004"
	seedSearchableAtom(
		t, env.store, aNewID, aNewRev, "chronicle", "chrono_token newer_2025_entry",
		t2025, "recorded", model.ValidityInterval{ValidFromUS: t2025},
	)
	aNoneID, aNoneRev := "atom:019d0000-0000-7000-8000-000000001005", "019d0000-0000-7000-8000-000000001006"
	seedSearchableAtom(t, env.store, aNoneID, aNoneRev, "chronicle", "chrono_token timeless_entry", 0, "none", model.ValidityInterval{ValidFromUS: 0})

	postSearch := func(filters map[string]any) []string {
		t.Helper()
		resp := env.mustPostOK("/api/search", map[string]any{
			"text": "chrono_token", "selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
			"filters": filters, "after": nil,
		})
		return hitIDs(resp)
	}

	if got := postSearch(map[string]any{}); len(got) != 3 {
		t.Fatalf("unfiltered count = %d, want 3", len(got))
	}
	if got := postSearch(map[string]any{"from_us": strconv.FormatInt(t2065, 10)}); len(got) != 0 {
		t.Fatalf("future from_us count = %d, want 0", len(got))
	}
	if got := postSearch(map[string]any{"from_us": strconv.FormatInt(t2023+1, 10)}); len(got) != 1 || got[0] != aNewRev {
		t.Fatalf("from_us mismatch: %v", got)
	}
	if got := postSearch(map[string]any{"until_us": strconv.FormatInt(t2025, 10)}); len(got) != 1 || got[0] != aOldRev {
		t.Fatalf("until_us mismatch: %v", got)
	}
	if got := postSearch(map[string]any{
		"time_domain": "validity_start", "as_of_us": strconv.FormatInt(endOld+1, 10),
	}); len(got) != 1 || got[0] != aNoneRev {
		t.Fatalf("validity_as_of mismatch: %v", got)
	}
	tl := postSearch(map[string]any{"answer_shape": "timeline", "time_domain": "event_time"})
	lt := postSearch(map[string]any{"answer_shape": "latest", "time_domain": "event_time"})
	if len(tl) < 2 || tl[0] != aOldRev || lt[0] != aNewRev {
		t.Fatalf("timeline=%v latest=%v", tl, lt)
	}
}

func TestSearchFiltersSequenceAndExpandsRelations(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, env.dir)

	obs1, obs2, obsOther := "obs:"+strings.Repeat("1", 64), "obs:"+strings.Repeat("2", 64), "obs:"+strings.Repeat("3", 64)
	repoStr, srcKind, srcRole := testRepoID, "evidence_surface", "user"
	nowUS := int64(1_700_000_000_000_000)

	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, r := range []struct {
			obs, rec, inst, rev string
			seq                 int64
			text                string
		}{
			{obs1, "src:" + strings.Repeat("1", 64), "si:stream-a", "rev-a", 2, "seq_token stream_a_turn_2"},
			{obs2, "src:" + strings.Repeat("2", 64), "si:stream-a", "rev-a", 10, "seq_token stream_a_turn_10"},
			{obsOther, "src:" + strings.Repeat("3", 64), "si:stream-b", "rev-b", 1, "seq_token stream_b_turn_1"},
		} {
			txt := r.text
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: r.obs, SourceReceiptID: r.rec, SourceInstanceID: r.inst, SourceRevision: r.rev,
				SourceRecordIdentity: r.obs, SourceSessionRef: r.inst, SourceKind: "codex_session", ObservationRole: "user",
				ArchiveMode: "exact", SourceSequence: r.seq, CasRef: "blake3:" + strings.Repeat("b", 64),
				EventTimeUS: nowUS + r.seq, RecordedAtUS: nowUS + r.seq, SurfaceText: &txt,
				RepositoryID: &repoStr, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
			cand := r.obs
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: "surf:" + r.obs, RowVariant: "evidence_surface", CandidateID: &cand, SourceRef: &cand,
				SourceKind: &srcKind, SourceRole: &srcRole, InstructionAuthority: string(model.InstructionAuthorityNone),
				RepositoryID: &repoStr, EventTimeUS: nowUS + r.seq, RecordedAtUS: nowUS + r.seq,
				SourceSequence: r.seq, TimeDomain: "source_sequence", RetrievalCompleteness: "complete", Text: r.text,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed sequence records: %v", err)
	}

	resp := env.mustPostOK("/api/search", map[string]any{
		"text": "seq_token", "selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"filters": map[string]any{"time_domain": "source_sequence", "sequence_source": obs1, "sequence": "5"}, "after": nil,
	})
	if ids := hitIDs(resp); len(ids) != 1 || ids[0] != obs1 {
		t.Fatalf("sequence filter mismatch: %v", ids)
	}

	a1ID, a1Rev := "atom:019d0000-0000-7000-8000-000000002001", "019d0000-0000-7000-8000-000000002002"
	a2ID, a2Rev := "atom:019d0000-0000-7000-8000-000000002003", "019d0000-0000-7000-8000-000000002004"
	seedSearchableAtom(t, env.store, a1ID, a1Rev, "rel-a", "rel_seed_token anchor fact", nowUS, "event_time", model.ValidityInterval{ValidFromUS: nowUS})
	seedSearchableAtom(
		t, env.store, a2ID, a2Rev, "rel-b", "neighbor_only_fact supporting detail",
		nowUS, "event_time", model.ValidityInterval{ValidFromUS: nowUS},
	)
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRelation(store.Relation{RelationKind: "atom_supports", SourceID: a1Rev, TargetID: a2Rev})
	}); err != nil {
		t.Fatalf("UpsertRelation: %v", err)
	}
	relResp := env.mustPostOK("/api/search", map[string]any{
		"text": "rel_seed_token", "selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"filters": map[string]any{"relation": "atom_supports", "statement_role": "explicit_constraint"}, "after": nil,
	})
	if ids := hitIDs(relResp); len(ids) != 2 || !jsonContains(ids, a1Rev) || !jsonContains(ids, a2Rev) {
		t.Fatalf("relation expansion mismatch: %v", ids)
	}
}
