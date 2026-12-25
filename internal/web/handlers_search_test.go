package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/store"
)

func seedSearchableAtom(
	t *testing.T,
	st *store.Store,
	atomID, revID, subject, text string,
	eventUS int64,
	timeDomain string,
	validity model.ValidityInterval,
) {
	t.Helper()
	a := sampleAtom(atomID, revID, subject, text, model.RepositoryScope(testRepoID))
	a.CreatedAtUS = eventUS
	a.ValidityInterval = validity
	seedAtom(t, st, a, 0)
	repoStr := testRepoID
	objKind := "atom_revision"
	cur := "current"
	lifecycle := "active"
	ep := string(a.EpistemicStatus)
	auth := string(a.Authority)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "doc:" + revID,
			RowVariant:            "object",
			CandidateID:           &revID,
			SourceRef:             &atomID,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &lifecycle,
			Epistemic:             &ep,
			Authority:             &auth,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			RepositoryID:          &repoStr,
			EventTimeUS:           eventUS,
			RecordedAtUS:          eventUS,
			TimeDomain:            timeDomain,
			RetrievalCompleteness: "complete",
			Text:                  subject + " " + text,
		})
		return err
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", revID, err)
	}
}

func TestSearchRejectsInvalidTimeAndSequenceFilters(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, env.dir)
	cookie, csrf := env.login()
	validObs := "obs:" + strings.Repeat("a", 64)

	cases := []struct {
		name    string
		filters map[string]any
	}{
		{"non_numeric_from_us", map[string]any{"from_us": "not-a-timestamp"}},
		{"non_numeric_until_us", map[string]any{"until_us": "not-a-timestamp"}},
		{"non_numeric_as_of_us", map[string]any{"as_of_us": "2026-01-01"}},
		{"negative_from_us", map[string]any{"from_us": "-1"}},
		{"negative_until_us", map[string]any{"until_us": "-100"}},
		{"negative_as_of_us", map[string]any{"as_of_us": "-5"}},
		{"float_from_us", map[string]any{"from_us": "1000.5"}},
		{"plus_prefixed_from_us", map[string]any{"from_us": "+1000"}},
		{"whitespace_from_us", map[string]any{"from_us": " 1000"}},
		{"overflow_from_us", map[string]any{"from_us": "99999999999999999999"}},
		{"from_gt_until", map[string]any{"from_us": "2000", "until_us": "1000"}},
		{"from_eq_until", map[string]any{"from_us": "2000", "until_us": "2000"}},
		{"as_of_with_from", map[string]any{"as_of_us": "2000", "from_us": "1000"}},
		{"as_of_with_until", map[string]any{"as_of_us": "2000", "until_us": "3000"}},
		{"wrong_domain_for_timestamps", map[string]any{"time_domain": "source_sequence", "from_us": "1000"}},
		{"supersession_with_timestamps", map[string]any{"time_domain": "supersession", "from_us": "1000"}},
		{"order_domain_without_ordering_shape", map[string]any{"time_domain": "event_time", "answer_shape": "source_snippet"}},
		{"non_integer_sequence", map[string]any{"sequence": "not-an-integer"}},
		{"sequence_without_source", map[string]any{"sequence": "5"}},
		{"source_without_sequence", map[string]any{"sequence_source": validObs}},
		{"invalid_sequence_source_id", map[string]any{"sequence_source": "not-an-obs", "sequence": "5"}},
		{"negative_sequence", map[string]any{"sequence_source": validObs, "sequence": "-1"}},
		{"overflow_sequence", map[string]any{"sequence_source": validObs, "sequence": "18446744073709551616"}},
		{"sequence_with_from_us", map[string]any{"sequence_source": validObs, "sequence": "5", "from_us": "1000"}},
		{"sequence_with_event_domain", map[string]any{"sequence_source": validObs, "sequence": "5", "time_domain": "event_time"}},
		{
			"temporal_comparison_with_from_us",
			map[string]any{
				"answer_shape": "temporal_comparison",
				"targets":      "atom:a\natom:b",
				"time_domain":  "event_time",
				"from_us":      "1000",
			},
		},
		{"count_without_unit", map[string]any{"answer_shape": "count"}},
		{"unit_without_count", map[string]any{"answer_shape": "source_snippet", "count_unit": "object_revision"}},
		{"invalid_statement_role", map[string]any{"statement_role": "bogus_role"}},
		{"invalid_relation", map[string]any{"relation": "bogus_rel"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, resp, _ := env.postJSON(cookie, csrf, "/api/search", map[string]any{
				"text":      "needle",
				"selection": map[string]any{"kind": "all"},
				"filters":   tc.filters,
				"after":     nil,
			})
			if code != http.StatusBadRequest {
				t.Fatalf("case %s: expected 400, got %d (%v)", tc.name, code, resp)
			}
			if resp["error"] != "invalid_input" {
				t.Fatalf("case %s: expected invalid_input, got %v", tc.name, resp["error"])
			}
		})
	}
}

func TestSearchFiltersEventTimeAndValidityAccurately(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, env.dir)
	cookie, csrf := env.login()

	t2023 := int64(1_700_000_000_000_000) // ~2023-11-14
	t2025 := int64(1_750_000_000_000_000) // ~2025-06-15
	t2065 := int64(2_999_999_999_999_999) // year 2065

	aOldID := "atom:019d0000-0000-7000-8000-000000001001"
	aOldRev := "019d0000-0000-7000-8000-000000001002"
	endOld := t2023 + 10_000_000
	seedSearchableAtom(t, env.store, aOldID, aOldRev, "chronicle", "chrono_token older_2023_entry",
		t2023, "event_time", model.ValidityInterval{ValidFromUS: t2023, ValidUntilUS: &endOld})

	aNewID := "atom:019d0000-0000-7000-8000-000000001003"
	aNewRev := "019d0000-0000-7000-8000-000000001004"
	seedSearchableAtom(t, env.store, aNewID, aNewRev, "chronicle", "chrono_token newer_2025_entry",
		t2025, "recorded", model.ValidityInterval{ValidFromUS: t2025})

	aNoneID := "atom:019d0000-0000-7000-8000-000000001005"
	aNoneRev := "019d0000-0000-7000-8000-000000001006"
	seedSearchableAtom(t, env.store, aNoneID, aNoneRev, "chronicle", "chrono_token timeless_entry",
		0, "none", model.ValidityInterval{ValidFromUS: 0})

	postSearch := func(filters map[string]any) (int, string) {
		t.Helper()
		code, resp, _ := env.postJSON(cookie, csrf, "/api/search", map[string]any{
			"text":      "chrono_token",
			"selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
			"filters":   filters,
			"after":     nil,
		})
		if code != http.StatusOK {
			t.Fatalf("POST /api/search (%v) failed: %d %v", filters, code, resp)
		}
		return int(resp["count"].(float64)), resp["html"].(string)
	}

	// Unfiltered sees all 3 atoms.
	cnt, _ := postSearch(map[string]any{})
	if cnt != 3 {
		t.Fatalf("unfiltered count = %d, want 3", cnt)
	}

	// Future from_us (year 2065, omitted time_domain -> auto event_time) excludes 2023, 2025, and timeless atoms!
	cnt, _ = postSearch(map[string]any{"from_us": strconv.FormatInt(t2065, 10)})
	if cnt != 0 {
		t.Fatalf("future from_us (year 2065) count = %d, want 0", cnt)
	}

	// from_us between 2023 and 2025 keeps ONLY the 2025 atom (including recorded-domain atom from review accept).
	cnt, html := postSearch(map[string]any{"from_us": strconv.FormatInt(t2023+1, 10)})
	if cnt != 1 || !strings.Contains(html, aNewRev) || strings.Contains(html, aOldRev) {
		t.Fatalf("from_us filter mismatch: count=%d html=%s", cnt, html)
	}

	// until_us between 2023 and 2025 keeps ONLY the 2023 atom.
	cnt, html = postSearch(map[string]any{"until_us": strconv.FormatInt(t2025, 10)})
	if cnt != 1 || !strings.Contains(html, aOldRev) || strings.Contains(html, aNewRev) {
		t.Fatalf("until_us filter mismatch: count=%d html=%s", cnt, html)
	}

	// [from_us, until_us) interval matching only 2023 atom.
	cnt, html = postSearch(map[string]any{
		"time_domain": "event_time",
		"from_us":     strconv.FormatInt(t2023, 10),
		"until_us":    strconv.FormatInt(t2023+1, 10),
	})
	if cnt != 1 || !strings.Contains(html, aOldRev) {
		t.Fatalf("interval filter mismatch: count=%d html=%s", cnt, html)
	}

	// as_of_us at exact t2023 includes 2023 (<=), excludes 2025 and timeless.
	cnt, html = postSearch(map[string]any{"as_of_us": strconv.FormatInt(t2023, 10)})
	if cnt != 1 || !strings.Contains(html, aOldRev) || strings.Contains(html, aNewRev) {
		t.Fatalf("as_of_us filter mismatch: count=%d html=%s", cnt, html)
	}

	// validity_as_of after aOld expired (endOld + 1) and before aNew starts (t2025 - 1): only timeless [0, inf) matches.
	cnt, html = postSearch(map[string]any{
		"time_domain": "validity_start",
		"as_of_us":    strconv.FormatInt(endOld+1, 10),
	})
	if cnt != 1 || !strings.Contains(html, aNoneRev) {
		t.Fatalf("validity_as_of mismatch: count=%d html=%s", cnt, html)
	}

	// validity_starts_after t2023 keeps ONLY aNew (ValidFromUS == t2025 > t2023).
	cnt, html = postSearch(map[string]any{
		"time_domain": "validity_start",
		"from_us":     strconv.FormatInt(t2023, 10),
	})
	if cnt != 1 || !strings.Contains(html, aNewRev) {
		t.Fatalf("validity_starts_after mismatch: count=%d html=%s", cnt, html)
	}

	// timeline vs latest ordering by event_time orders aOld before/after aNew deterministically.
	_, htmlTimeline := postSearch(map[string]any{"answer_shape": "timeline", "time_domain": "event_time"})
	_, htmlLatest := postSearch(map[string]any{"answer_shape": "latest", "time_domain": "event_time"})
	if strings.Index(htmlTimeline, aOldRev) >= strings.Index(htmlTimeline, aNewRev) {
		t.Fatalf("timeline did not order older before newer:\n%s", htmlTimeline)
	}
	if strings.Index(htmlLatest, aNewRev) >= strings.Index(htmlLatest, aOldRev) {
		t.Fatalf("latest did not order newer before older:\n%s", htmlLatest)
	}
}

func TestSearchFiltersSequenceAndExpandsRelations(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, env.dir)
	cookie, csrf := env.login()

	obs1 := "obs:" + strings.Repeat("1", 64)
	obs2 := "obs:" + strings.Repeat("2", 64)
	obsOther := "obs:" + strings.Repeat("3", 64)
	repoStr := testRepoID
	srcKind := "evidence_surface"
	srcRole := "user"
	nowUS := int64(1_700_000_000_000_000)

	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		records := []struct {
			obs, rec, inst, rev string
			seq                 int64
			text                string
		}{
			{obs1, "src:" + strings.Repeat("1", 64), "si:stream-a", "rev-a", 2, "seq_token stream_a_turn_2"},
			{obs2, "src:" + strings.Repeat("2", 64), "si:stream-a", "rev-a", 10, "seq_token stream_a_turn_10"},
			{obsOther, "src:" + strings.Repeat("3", 64), "si:stream-b", "rev-b", 1, "seq_token stream_b_turn_1"},
		}
		for _, r := range records {
			txt := r.text
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: r.obs, SourceReceiptID: r.rec,
				SourceInstanceID: r.inst, SourceRevision: r.rev, SourceRecordIdentity: r.obs,
				SourceSessionRef: r.inst, SourceKind: "codex_session", ObservationRole: "user",
				ArchiveMode: "exact", SourceSequence: r.seq, CasRef: "blake3:" + strings.Repeat("b", 64),
				EventTimeUS: nowUS + r.seq, RecordedAtUS: nowUS + r.seq, SurfaceText: &txt,
				RepositoryID: &repoStr, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
			cand := r.obs
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: "surf:" + r.obs, RowVariant: "evidence_surface",
				CandidateID: &cand, SourceRef: &cand, SourceKind: &srcKind,
				SourceRole: &srcRole, InstructionAuthority: string(model.InstructionAuthorityNone),
				RepositoryID: &repoStr, EventTimeUS: nowUS + r.seq, RecordedAtUS: nowUS + r.seq,
				SourceSequence: r.seq, TimeDomain: "source_sequence",
				RetrievalCompleteness: "complete", Text: r.text,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed sequence records: %v", err)
	}

	// sequence <= 5 anchored at obs1 returns ONLY obs1 (seq 2), excluding obs2 (seq 10) and obsOther (other stream).
	code, resp, _ := env.postJSON(cookie, csrf, "/api/search", map[string]any{
		"text":      "seq_token",
		"selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"filters": map[string]any{
			"time_domain":     "source_sequence",
			"sequence_source": obs1,
			"sequence":        "5",
		},
		"after": nil,
	})
	if code != http.StatusOK {
		t.Fatalf("sequence search failed: %d %v", code, resp)
	}
	html := resp["html"].(string)
	if int(resp["count"].(float64)) != 1 || !strings.Contains(html, obs1) ||
		strings.Contains(html, obs2) || strings.Contains(html, obsOther) {
		t.Fatalf("sequence filter mismatch: count=%v html=%s", resp["count"], html)
	}

	// Relation expansion: seed atom A matching "rel_seed_token" linked via atom_supports to atom B ("neighbor_only_fact").
	a1ID := "atom:019d0000-0000-7000-8000-000000002001"
	a1Rev := "019d0000-0000-7000-8000-000000002002"
	a2ID := "atom:019d0000-0000-7000-8000-000000002003"
	a2Rev := "019d0000-0000-7000-8000-000000002004"
	seedSearchableAtom(t, env.store, a1ID, a1Rev, "rel-a", "rel_seed_token anchor fact",
		nowUS, "event_time", model.ValidityInterval{ValidFromUS: nowUS})
	seedSearchableAtom(t, env.store, a2ID, a2Rev, "rel-b", "neighbor_only_fact supporting detail",
		nowUS, "event_time", model.ValidityInterval{ValidFromUS: nowUS})
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRelation(store.Relation{
			RelationKind: "atom_supports", SourceID: a1Rev, TargetID: a2Rev,
		})
	}); err != nil {
		t.Fatalf("UpsertRelation: %v", err)
	}

	code, resp, _ = env.postJSON(cookie, csrf, "/api/search", map[string]any{
		"text":      "rel_seed_token",
		"selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"filters": map[string]any{
			"relation":       "atom_supports",
			"statement_role": "explicit_constraint",
		},
		"after": nil,
	})
	if code != http.StatusOK {
		t.Fatalf("relation search failed: %d %v", code, resp)
	}
	relHTML := resp["html"].(string)
	if int(resp["count"].(float64)) != 2 || !strings.Contains(relHTML, a1Rev) || !strings.Contains(relHTML, a2Rev) {
		t.Fatalf("expected relation expansion to include %s and %s, got count=%v html=%s", a1Rev, a2Rev, resp["count"], relHTML)
	}

	// Cursor binding: a cursor minted with statement_role=explicit_constraint cannot be replayed with another statement_role.
	for i := 0; i < 10; i++ {
		id := "atom:019d0000-0000-7000-8000-000000003" + strconv.Itoa(100+i)
		rev := "019d0000-0000-7000-8000-000000004" + strconv.Itoa(100+i)
		seedSearchableAtom(t, env.store, id, rev, "page", "cursor_bind_token item "+strconv.Itoa(i),
			nowUS+int64(i), "event_time", model.ValidityInterval{ValidFromUS: nowUS})
	}
	code, p1, _ := env.postJSON(cookie, csrf, "/api/search", map[string]any{
		"text":      "cursor_bind_token",
		"selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"filters": map[string]any{
			"statement_role": "explicit_constraint",
			"from_us":        strconv.FormatInt(nowUS-1, 10),
		},
		"after": nil,
	})
	if code != http.StatusOK || p1["next_cursor"] == nil {
		t.Fatalf("expected page 1 with next_cursor, got %d %v", code, p1)
	}
	cursor := p1["next_cursor"].(string)
	code, _, _ = env.postJSON(cookie, csrf, "/api/search", map[string]any{
		"text":      "cursor_bind_token",
		"selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"filters": map[string]any{
			"statement_role": "hypothesis",
			"from_us":        strconv.FormatInt(nowUS-1, 10),
		},
		"after": cursor,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("replaying cursor with changed statement_role must return 400, got %d", code)
	}
	code, _, _ = env.postJSON(cookie, csrf, "/api/search", map[string]any{
		"text":      "cursor_bind_token",
		"selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"filters": map[string]any{
			"statement_role": "explicit_constraint",
			"from_us":        strconv.FormatInt(nowUS+1, 10),
		},
		"after": cursor,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("replaying cursor with changed from_us must return 400, got %d", code)
	}
}
