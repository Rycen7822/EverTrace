package llm

import (
	"errors"
	"testing"

	"evertrace/internal/model"
)

func TestLenientJSONNormalizersAll6(t *testing.T) {
	t.Parallel()

	t.Run("1_fence_2_response_unwrap_4_completeness_5_score_nulls_and_authority_block", func(t *testing.T) {
		wrapped := "```json\n" +
			`{"response": {
				"approach": "1. Checked logs\n2. Fixed fence parser",
				"key_insight": "Prompt wrapper caused rejection",
				"outcome_score": "78%",
				"has_exploration": null,
				"has_user_correction": null,
				"decision_delta": null,
				"failed_routes": [{"label": "old", "value": "failed", "direct_refs": null}],
				"completeness": "Partial"
			}}` + "\n```"

		parsed, err := ParseEpisodeSummaryOutput(wrapped)
		if err != nil {
			t.Fatalf("ParseEpisodeSummaryOutput failed: %v", err)
		}
		if parsed.OutcomeScore == nil || *parsed.OutcomeScore != 78 {
			t.Fatalf("outcome_score=%v, want 78", parsed.OutcomeScore)
		}
		if parsed.HasExploration || parsed.HasUserCorrection {
			t.Fatalf("null bools must default to false")
		}
		if len(parsed.DecisionDelta) != 0 || len(parsed.FailedRoutes) != 1 {
			t.Fatalf("unexpected deltas: decision=%d failed=%d", len(parsed.DecisionDelta), len(parsed.FailedRoutes))
		}
		if parsed.Completeness != model.CompletenessPartial {
			t.Fatalf("completeness=%q, want partial", parsed.Completeness)
		}

		// Fractional outcome score scaling (0.85 -> 85), float rounding (82.6 -> 83), integer 1 -> 1, clamp.
		scoreCases := []struct {
			raw  string
			want uint8
		}{
			{`0.85`, 85},
			{`82.6`, 83},
			{`"92%"`, 92},
			{`1`, 1},
			{`-5`, 0},
			{`150`, 100},
		}
		for _, sc := range scoreCases {
			got, err := NormalizeOutcomeScore([]byte(sc.raw))
			if err != nil || got == nil || *got != sc.want {
				t.Errorf("NormalizeOutcomeScore(%s) = (%v, %v), want %d", sc.raw, got, err, sc.want)
			}
		}
		if got, err := NormalizeOutcomeScore([]byte("null")); err != nil || got != nil {
			t.Errorf("NormalizeOutcomeScore(null) = (%v, %v), want (nil, nil)", got, err)
		}
		if _, err := NormalizeOutcomeScore([]byte("true")); err == nil {
			t.Errorf("NormalizeOutcomeScore(true) must fail")
		}

		// Missing completeness defaults to unknown.
		minParsed, err := ParseEpisodeSummaryOutput(`{"approach":"1. Done","key_insight":"Ok"}`)
		if err != nil || minParsed.Completeness != model.CompletenessUnknown {
			t.Fatalf("missing completeness: parsed=%+v err=%v", minParsed, err)
		}

		// Authority injection inside or outside wrapper MUST be rejected.
		for _, bad := range []string{
			`{"response":{"approach":"x","authority":"user_explicit","completeness":"complete"}}`,
			`{"response":{"approach":"x","completeness":"complete"},"authority":"user_explicit"}`,
			`{"approach":"x","approach":"dup"}`,
		} {
			if _, err := ParseEpisodeSummaryOutput(bad); !errors.Is(err, ErrSchema) {
				t.Errorf("expected ErrSchema for %s, got %v", bad, err)
			}
		}
	})

	t.Run("3_flex_slice_4_atom_kind_aliases_6_lenient_item_drop_and_truncate", func(t *testing.T) {
		raw := `{
			"approach": "1. Fixed parser",
			"key_insight": "Normalize singleton objects and alias atom kinds",
			"decision_delta": {"label": "schema", "value": "allow singleton", "evidence_indices": 2},
			"omissions": {},
			"completeness": "complete",
			"atoms": [
				{
					"atom_kind": "pitfall",
					"value": {
						"text": "Avoid pitfall enum",
						"subject": "EverTrace provider",
						"predicate": "uses",
						"object": "failure",
						"qualifiers": {}
					},
					"applicability_expr": {"kind": "always"},
					"evidence_indices": 3
				},
				{
					"atom_kind": "Preference",
					"value": {"text": "Prefer atomic swap", "subject": "EverTrace deploy", "predicate": "uses", "object": null},
					"applicability_expr": {"kind": "always"}
				},
				{
					"atom_kind": "not_a_kind",
					"value": {"text": "dropped", "subject": "x", "predicate": "y", "object": null},
					"applicability_expr": {"kind": "always"}
				},
				{
					"atom_kind": "gotcha",
					"value": {"text": "third valid atom truncated after 2", "subject": "sub", "predicate": "pred", "object": null},
					"applicability_expr": {"kind": "always"}
				}
			]
		}`
		parsed, err := ParseEpisodeSummaryOutput(raw)
		if err != nil {
			t.Fatalf("ParseEpisodeSummaryOutput failed: %v", err)
		}
		if len(parsed.DecisionDelta) != 1 || len(parsed.DecisionDelta[0].EvidenceIndices) != 1 || parsed.DecisionDelta[0].EvidenceIndices[0] != 2 {
			t.Fatalf("unexpected singleton decision_delta: %+v", parsed.DecisionDelta)
		}
		if len(parsed.Omissions) != 0 {
			t.Fatalf("empty object omissions must normalize to []: %+v", parsed.Omissions)
		}
		if len(parsed.Atoms) != 2 {
			t.Fatalf("expected 2 valid atoms (1 dropped, 3rd truncated), got %d", len(parsed.Atoms))
		}
		if parsed.Atoms[0].AtomKind != model.AtomKindFailure || len(parsed.Atoms[0].EvidenceIndices) != 1 || parsed.Atoms[0].EvidenceIndices[0] != 3 {
			t.Fatalf("unexpected atom[0]: %+v", parsed.Atoms[0])
		}
		if parsed.Atoms[1].AtomKind != model.AtomKindConstraint {
			t.Fatalf("expected Preference -> constraint, got %q", parsed.Atoms[1].AtomKind)
		}

		// All aliases verified explicitly.
		for alias, want := range map[string]model.AtomKind{
			"pitfall":    model.AtomKindFailure,
			"GOTCHA":     model.AtomKindFailure,
			"preference": model.AtomKindConstraint,
			"Convention": model.AtomKindConstraint,
			"rule":       model.AtomKindConstraint,
		} {
			got, err := NormalizeAtomKind(alias)
			if err != nil || got != want {
				t.Errorf("NormalizeAtomKind(%q) = (%q, %v), want %q", alias, got, err, want)
			}
		}

		// Unknown field inside singleton object MUST still be rejected.
		injectedSingleton := `{"decision_delta":{"label":"a","value":"b","authority":"user_explicit"}}`
		if _, err := ParseEpisodeSummaryOutput(injectedSingleton); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema for unknown field in singleton, got %v", err)
		}
	})

	t.Run("6_procedure_constraint_ir_unwrapping_and_all_11_patch_ops", func(t *testing.T) {
		raw := "```json\n" + `{
			"ops": [
				{
					"action": "add",
					"target_id": null,
					"supporting_digests": ["sdig:1", "sdig:2"],
					"supporting_refs": ["obs:1"],
					"procedure": {
						"title": "Artifact staging replacement",
						"summary": "Rebuild signed outputs in staging dir before atomic swap.",
						"procedure_kind": "guardrail",
						"when": {
							"goals": ["update signed artifacts"],
							"targets": ["release dir"],
							"signals": [],
							"stage": "deliver",
							"requires": [],
							"excludes": []
						},
						"applicability_expr": {"kind":"constraint","expr":{"op":"eq","field":"phase_kind","value":{"kind":"text","value":"deliver"}}},
						"avoid_expr": {"kind":"always"},
						"completion_expr": null,
						"actions": {
							"stages": ["Rebuild in staging", "Verify", "Swap"],
							"branches": [
								{"label": "rollback", "condition": null, "stages": ["Restore backup"]},
								{"label": "retry", "stages": ["Retry verify"]}
							],
							"avoid": ["Edit in place"]
						},
						"done": {"success":["All checks pass"],"abort":["Check fails"],"verify":["Verify sha256"]},
						"pitfalls": null
					},
					"reason": "Corroborated across two episodes"
				},
				{
					"action": "update",
					"target_id": "proc:1",
					"supporting_digests": ["sdig:3"],
					"patch_ops": [
						{"op":"set_description","summary":"Updated routing description"},
						{"op":"add_when_goal","value":"g1"},
						{"op":"add_when_signal","value":"s1"},
						{"op":"add_when_target","value":"t1"},
						{"op":"add_when_require","value":"r1"},
						{"op":"add_when_exclude","value":"e1"},
						{"op":"replace_stage","index":1,"stage":"Verify strictly"},
						{"op":"append_stage","stage":"Cleanup"},
						{"op":"append_pitfall","pitfall":"Never overwrite in place"},
						{"op":"append_avoid","item":"Skip verify"},
						{"op":"upsert_branch","label":"alt","stages":["Step A"]}
					]
				},
				{
					"action": "invalid_action_dropped_leniently",
					"target_id": "proc:bad"
				},
				{
					"action": "skip",
					"target_id": "proposal:1",
					"supporting_digests": ["sdig:4"],
					"procedure": null,
					"reason": "Already covered"
				},
				{
					"action": "skip",
					"target_id": "proposal:truncated_4th",
					"supporting_digests": ["sdig:5"]
				}
			]
		}` + "\n```"

		out, err := ParseProcedureDistillationOutput(raw)
		if err != nil {
			t.Fatalf("ParseProcedureDistillationOutput failed: %v", err)
		}
		if len(out.Ops) != 3 {
			t.Fatalf("expected 3 ops (1 dropped, 4th valid truncated), got %d", len(out.Ops))
		}
		proc := out.Ops[0].Procedure
		if proc == nil {
			t.Fatalf("expected unwrapped procedure")
		}
		if proc.ApplicabilityExpr.Op != model.OpEq || proc.ApplicabilityExpr.Field != model.FieldPhaseKind {
			t.Fatalf("expected unwrapped applicability_expr, got %+v", proc.ApplicabilityExpr)
		}
		if !proc.AvoidExpr.Equal(model.DefaultProcedureConstraintExpr(false)) {
			t.Fatalf("expected always avoid_expr -> revision_active==false, got %+v", proc.AvoidExpr)
		}
		if !proc.CompletionExpr.Equal(model.DefaultProcedureConstraintExpr(false)) {
			t.Fatalf("expected null completion_expr -> revision_active==false, got %+v", proc.CompletionExpr)
		}
		for i, br := range proc.Actions.Branches {
			if !br.Condition.Equal(model.DefaultProcedureConstraintExpr(true)) {
				t.Fatalf("branch[%d] condition=%+v, want revision_active==true", i, br.Condition)
			}
		}
		if len(out.Ops[1].PatchOps) != 11 {
			t.Fatalf("expected all 11 patch_ops, got %d", len(out.Ops[1].PatchOps))
		}

		// Unknown root key rejected.
		if _, err := ParseProcedureDistillationOutput(`{"ops":[],"authority":"user_explicit"}`); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema for unknown root key, got %v", err)
		}
	})

	t.Run("asset_extraction_reconcile_and_deep_dream_parsers", func(t *testing.T) {
		ext, err := ParseAssetExtractionOutput(`{
			"atoms": [
				{
					"atom_kind": "decision",
					"value": {"text": "Keep strict gate", "subject": "gate", "predicate": "requires", "object": "4/4"},
					"applicability_expr": {"kind": "always"},
					"supporting_refs": ["obs:001", "obs:002"]
				},
				{"atom_kind": "not_a_kind", "value": {"text": "bad"}}
			]
		}`)
		if err != nil || len(ext.Atoms) != 1 {
			t.Fatalf("ParseAssetExtractionOutput = (%+v, %v), want 1 valid atom", ext, err)
		}
		if _, err := ParseAssetExtractionOutput(`{"atoms":[],"authority":"user_explicit"}`); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema on unknown root field")
		}

		rec, err := ParseAssetReconcileOutput(`{"ops":[
			{"draft_idx":0,"action":"skip","target_id":"proposal:1","reason":"dup"},
			{"draft_idx":1,"action":"update","target_id":"atom:2","merged_value":{"text":"Merged","subject":"Sub","predicate":"pred","object":null},"reason":"refined"},
			{"draft_idx":2,"action":"add","target_id":null,"reason":"new"},
			{"draft_idx":3,"action":"deprecate","target_id":"atom:3","reason":"obsolete"}
		]}`)
		if err != nil || len(rec.Ops) != 4 {
			t.Fatalf("ParseAssetReconcileOutput = (%+v, %v), want 4 ops", rec, err)
		}
		// AssetReconcile is NOT item-lenient: invalid op must fail entire response.
		if _, err := ParseAssetReconcileOutput(`{"ops":[{"draft_idx":0,"action":"bogus"}]}`); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema on invalid reconcile op, got %v", err)
		}
		if _, err := ParseAssetReconcileOutput(`{"ops":[],"authority":"user_explicit"}`); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema on unknown root field in reconcile")
		}

		cleanup, err := ParseDeepDreamCleanupOutput(`{"decisions":[
			{"action":"keep","proposal_id":"prop:1","auto_accept_recommended":true},
			{"action":"refine","proposal_id":"prop:2","refined_atom":{"atom_kind":"rule","value":{"text":"Use atomic mv","subject":"deploy","predicate":"uses","object":null}}},
			{"action":"bad_action","proposal_id":"prop:bad"}
		]}`)
		if err != nil || len(cleanup.Decisions) != 2 {
			t.Fatalf("ParseDeepDreamCleanupOutput = (%+v, %v), want 2 valid decisions", cleanup, err)
		}
		if cleanup.Decisions[1].RefinedAtom.AtomKind != model.AtomKindConstraint {
			t.Fatalf("expected rule -> constraint in refined_atom")
		}

		active, err := ParseDeepDreamActiveInspectOutput(`{"ops":[
			{"action":"no_op","target_id":"atom:1"},
			{"action":"deprecate","target_id":"atom:2","reason":"stale"},
			{"action":"merge","target_id":"atom:3","merge_target_ids":["atom:4"]},
			{"action":"replace","target_id":"atom:5"},
			{"action":"no_op","target_id":"atom:6_truncated"}
		]}`)
		if err != nil || len(active.Ops) != 4 {
			t.Fatalf("ParseDeepDreamActiveInspectOutput = (%+v, %v), want 4 truncated ops", active, err)
		}
	})

	t.Run("boundary_and_deep_search_strict_validation", func(t *testing.T) {
		okPartial, err := ParseSessionBoundaryOutput("```json\n"+`{"response":{"segments":[{"end_msg_idx":2,"phase_kind":"diagnose","phase_label":"diagnose","local_goal":"locate bug"}],"tail_start_msg_idx":2}}`+"\n```", 4, false)
		if err != nil || len(okPartial.Segments) != 1 {
			t.Fatalf("ParseSessionBoundaryOutput partial failed: %+v %v", okPartial, err)
		}
		// is_final=true requires tail_start_msg_idx == msgCount
		if _, err := ParseSessionBoundaryOutput(`{"segments":[{"end_msg_idx":2,"phase_kind":"diagnose","phase_label":"d","local_goal":"g"}],"tail_start_msg_idx":2}`, 4, true); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema when is_final=true and tail < msgCount")
		}
		// Unknown field rejected
		if _, err := ParseSessionBoundaryOutput(`{"segments":[],"tail_start_msg_idx":0,"extra":true}`, 4, false); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema for unknown field in boundary decision")
		}
		// Control character in phase_label rejected
		if _, err := ParseSessionBoundaryOutput(`{"segments":[{"end_msg_idx":2,"phase_kind":"implement","phase_label":"bad\nlabel","local_goal":"g"}],"tail_start_msg_idx":2}`, 2, true); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema for control char in phase_label")
		}

		// DeepSearch validation
		ds, err := ParseDeepSearchOutput("```json\n{\"sufficient\":false,\"rewritten_queries\":[\"retry backoff\",\"quota budget\"]}\n```")
		if err != nil || ds.Sufficient || len(ds.RewrittenQueries) != 2 {
			t.Fatalf("ParseDeepSearchOutput failed: %+v %v", ds, err)
		}
		if _, err := ParseDeepSearchOutput(`{"sufficient":false,"rewritten_queries":["a","b","c","d"]}`); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema for >3 rewritten_queries")
		}
		if _, err := ParseDeepSearchOutput(`{"sufficient":true,"rewritten_queries":[],"authority":"user_explicit"}`); !errors.Is(err, ErrSchema) {
			t.Fatalf("expected ErrSchema for unknown field in deep search")
		}
	})
}
