package textguard

import (
	"slices"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

func TestConstantsExactCardinality(t *testing.T) {
	if len(PlaceholderValues) != 31 {
		t.Fatalf("PlaceholderValues len = %d, want 31", len(PlaceholderValues))
	}
	if len(SelfDeclaredMarkers) != 13 {
		t.Fatalf("SelfDeclaredMarkers len = %d, want 13", len(SelfDeclaredMarkers))
	}
	if len(SelfDeclaredPrefixes) != 6 {
		t.Fatalf("SelfDeclaredPrefixes len = %d, want 6", len(SelfDeclaredPrefixes))
	}
	if len(OpaqueRefPrefixes) != 11 {
		t.Fatalf("OpaqueRefPrefixes len = %d, want 11", len(OpaqueRefPrefixes))
	}
}

func TestPlaceholderAndWordCountGuards(t *testing.T) {
	if got := ContentWordCount("保持同步写入"); got != 6 {
		t.Fatalf("CJK word count = %d, want 6", got)
	}
	if got := ContentWordCount("Run cargo +1.97.1 test"); got != 6 {
		t.Fatalf("ASCII+version word count = %d, want 6", got)
	}
	if !IsPlaceholderText("TBD", 1) {
		t.Fatal("TBD must be placeholder")
	}
	if !IsPlaceholderText("N/A", 1) {
		t.Fatal("N/A must normalize to 'n a' and be placeholder")
	}
	if !IsPlaceholderText("TODO: fill steps later", 1) {
		t.Fatal("TODO: prefix must be placeholder")
	}
	if !IsPlaceholderText("待补充", 1) {
		t.Fatal("待补充 must be placeholder")
	}
	if !IsPlaceholderText("concise single-line string", 1) {
		t.Fatal("self-declared marker must be placeholder")
	}
	if !IsPlaceholderText("short", 3) {
		t.Fatal("below minWords must be placeholder")
	}
	if IsPlaceholderText("保持同步写入", 3) {
		t.Fatal("substantive CJK text must be accepted")
	}
	if IsPlaceholderText("Run cargo +1.97.1 test", 3) {
		t.Fatal("substantive English text must be accepted")
	}
	// Self-declared marker ignored when ContentWordCount > 20
	longText := "This detailed production incident postmortem explains why the earlier placeholder description in the legacy config template caused unexpected fallback behavior during rolling restarts across twenty one distinct words."
	if ContentWordCount(longText) <= 20 || IsPlaceholderText(longText, 3) {
		t.Fatalf("long substantive text (>20 words) should not trigger self-declared marker")
	}
}

func TestMergeSpecificsAndAnchorExtraction(t *testing.T) {
	old1 := "1. Run cargo +1.97.1 test --lib in crates/evertrace-store/src/writer.rs"
	old2 := "2. Limit concurrency to 4 workers and keep SCHEMA_DICT_V1 with 1,000 rows"
	lossy := "Run cargo tests in evertrace-store with 4096 rows"
	missing := MissingMergeSpecifics([]string{old1, old2}, lossy)

	for _, want := range []string{"crates/evertrace-store/src/writer.rs", "--lib", "4", "schema_dict_v1", "1000"} {
		if !slices.Contains(missing, want) {
			t.Fatalf("expected %q in missing=%v", want, missing)
		}
	}
	if slices.Contains(missing, "1") || slices.Contains(missing, "2") {
		t.Fatalf("leading list markers must be skipped, got missing=%v", missing)
	}

	faithful := "Run `cargo +1.97.1 test --lib` on crates/evertrace-store/src/writer.rs with 4 workers, SCHEMA_DICT_V1, and 1000 rows."
	if got := MissingMergeSpecifics([]string{old1, old2}, faithful); len(got) != 0 {
		t.Fatalf("expected no missing specifics, got %v", got)
	}

	// CJK-adjacent technical tokens
	cjkOld := "在crates/evertrace-engine/src/provider.rs中启用4096并发与deep_dream_v1。"
	cjkNew := "在 crates/evertrace-engine/src/provider.rs 里保持 4096 并发和 deep_dream_v1。"
	if got := MissingMergeSpecifics([]string{cjkOld}, cjkNew); len(got) != 0 {
		t.Fatalf("CJK adjacent specifics mismatch: %v", got)
	}

	// Opaque refs and pure slash alternatives excluded
	specs := ExtractTechnicalSpecifics("Use read/write with obs:abcdef1234 atom:01960000-0000-7000-8000-000000000001 and foo::bar_baz")
	if _, ok := specs["read/write"]; ok {
		t.Fatal("pure slash alternative read/write must be excluded")
	}
	for k := range specs {
		for _, p := range OpaqueRefPrefixes {
			if len(k) >= len(p) && k[:len(p)] == p {
				t.Fatalf("opaque ref %q must be excluded", k)
			}
		}
	}
	if _, ok := specs["foo::bar_baz"]; !ok {
		t.Fatalf("expected foo::bar_baz in %v", specs)
	}
}

func TestAtomRefineAnchorGuard(t *testing.T) {
	oldVal := model.AtomValue{
		Text:      "Use crates/evertrace-engine/src/provider.rs with retry cap 429 and deep_dream_v1.",
		Subject:   "provider retry",
		Predicate: "requires",
	}
	stripped := model.AtomValue{
		Text:      "Handle provider failures gracefully in the background.",
		Subject:   "provider retry",
		Predicate: "requires",
	}
	if !AtomRefineStripsAllAnchors(oldVal, stripped) {
		t.Fatal("expected total anchor loss blocked")
	}
	updated := model.AtomValue{
		Text:      "Use crates/evertrace-engine/src/provider.rs with retry cap 503.",
		Subject:   "provider retry",
		Predicate: "requires",
	}
	if AtomRefineStripsAllAnchors(oldVal, updated) {
		t.Fatal("expected legitimate value update keeping path anchor allowed")
	}
	if !ValidateAtomValueQuality(oldVal) {
		t.Fatal("expected valid atom value quality")
	}
}

func TestProcedureRewriteCollapseGuard(t *testing.T) {
	scope := model.RepositoryScope(model.NewRepositoryID())
	makeDraft := func(stages []string) model.ProcedureDraft {
		return model.ProcedureDraft{
			Scope:   scope,
			Title:   "Atomic daemon release deploy",
			Summary: "Build release binaries and replace ~/.evertrace/bin atomically.",
			Kind:    model.ProcedureKindWorkflow,
			When: model.ProcedureWhen{
				Goals:    codec.NonNilSlice[string]{"deploy daemon"},
				Targets:  codec.NonNilSlice[string]{"evertraced"},
				Signals:  codec.NonNilSlice[string]{"release build"},
				Stage:    "deliver",
				Requires: codec.NonNilSlice[string]{"cargo +1.97.1"},
				Excludes: codec.NonNilSlice[string]{"debug runs"},
			},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintExists(model.FieldToolchain),
			AvoidExpr:          model.ConstraintExists(model.FieldFailureSignature),
			CompletionExpr:     model.ConstraintExists(model.FieldVerifierState),
			Actions: model.ProcedureActions{
				Stages: codec.NonNilSlice[string](stages),
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"systemctl status active"},
				Abort:   codec.NonNilSlice[string]{"build error"},
				Verify:  codec.NonNilSlice[string]{"cargo +1.97.1 test"},
			},
			Pitfalls:     codec.NonNilSlice[string]{"Never overwrite running binary directly"},
			EvidenceRefs: codec.NonNilSlice[string]{"obs:001"},
		}
	}

	oldProc := makeDraft([]string{
		"Run cargo +1.97.1 build --release for evertraced and evertrace-cli",
		"Copy binaries to ~/.evertrace/bin/evertraced.new and mv -f atomically",
		"Restart evertraced.service via systemctl --user restart and check status",
	})
	if !ValidateProcedureContentQuality(oldProc) {
		t.Fatal("expected valid procedure content quality")
	}

	collapsed := makeDraft([]string{"Rebuild and restart service"})
	collapsed.Summary = "Restart service cleanly after code edits."
	collapsed.When.Requires = nil
	collapsed.Done.Verify = codec.NonNilSlice[string]{"check service"}
	if !ProcedureRewriteCollapsesContent(oldProc, collapsed) {
		t.Fatal("expected destructive procedure collapse blocked")
	}

	refined := makeDraft([]string{
		"Run cargo +1.97.1 build --release -p evertraced -p evertrace-cli",
		"Stage to ~/.evertrace/bin/evertraced.new then atomically mv -f into place",
		"Restart evertraced.service via systemctl --user restart and verify active",
	})
	if ProcedureRewriteCollapsesContent(oldProc, refined) {
		t.Fatal("expected faithful procedure refinement allowed")
	}
}

func TestLexicalFeaturesSanitizationAndNormalization(t *testing.T) {
	if !IsCJK('汉') || !IsCJK('あ') || !IsCJK('한') || IsCJK('a') {
		t.Fatal("IsCJK classification mismatch")
	}

	// FeatureSet: ASCII len>=2 lowercased + CJK bigrams (and unigram for len==1).
	feats := FeatureSet("A Go_v2 数据库测试 单")
	if _, ok := feats["a"]; ok {
		t.Fatalf("single ASCII char must be ignored: %v", feats)
	}
	for _, want := range []string{"go_v2", "数据", "据库", "库测", "测试", "单"} {
		if _, ok := feats[want]; !ok {
			t.Fatalf("missing feature %q in %v", want, feats)
		}
	}
	if sim := LexicalSimilarity(feats, feats); sim != 1.0 {
		t.Fatalf("self LexicalSimilarity = %v, want 1.0", sim)
	}
	if sim := LexicalSimilarity(feats, FeatureSet("unrelated")); sim != 0 {
		t.Fatalf("disjoint LexicalSimilarity = %v, want 0", sim)
	}

	// TruncateUTF8 and SanitizeSingleLine never split multi-byte UTF-8 runes.
	if got := TruncateUTF8("a界b", 3); got != "a" {
		t.Fatalf("TruncateUTF8(a界b, 3) = %q, want a", got)
	}
	if got := SanitizeSingleLine("  hi\t\nthere\x00world  ", 9); got != "hi there" {
		t.Fatalf("SanitizeSingleLine(..., 9) = %q, want %q", got, "hi there")
	}
	if got := SanitizeSingleLine("  hi\t\nthere\x00world  ", 10); got != "hi there w" {
		t.Fatalf("SanitizeSingleLine(..., 10) = %q, want %q", got, "hi there w")
	}

	obj := "  target\nobj  "
	av := model.AtomValue{
		Subject:   "sub\t1",
		Predicate: "pred",
		Object:    &obj,
		Text:      "  body\nline  ",
		Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{
			{Name: "b", Value: "2"},
			{Name: "a", Value: "1"},
			{Name: "a", Value: "1"},
			{Name: "   ", Value: "drop"},
		},
	}
	NormalizeAtomValue(&av)
	if av.Subject != "sub 1" || av.Text != "body line" || av.Object == nil || *av.Object != "target obj" {
		t.Fatalf("NormalizeAtomValue unexpected fields: %+v", av)
	}
	if len(av.Qualifiers) != 2 || av.Qualifiers[0].Name != "a" || av.Qualifiers[1].Name != "b" {
		t.Fatalf("NormalizeAtomValue qualifiers not sorted/deduped: %+v", av.Qualifiers)
	}
	if av.CriticalRevisionRefs == nil {
		t.Fatal("NormalizeAtomValue must initialize non-nil CriticalRevisionRefs")
	}
	if got := AtomSearchText(av); got != "sub 1 pred target obj body line" {
		t.Fatalf("AtomSearchText = %q", got)
	}

	pd := model.ProcedureDraft{
		Title:   "  title\n1 ",
		Summary: "sum\tmary",
		Actions: model.ProcedureActions{
			Stages: codec.NonNilSlice[string]{"step 1", "   "},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{
				{Label: "br1", Condition: model.ConstraintExists(model.FieldToolchain), Stages: codec.NonNilSlice[string]{"run"}},
				{Label: "empty", Stages: codec.NonNilSlice[string]{"   "}},
			},
		},
		Pitfalls:          codec.NonNilSlice[string]{"pit 1"},
		ApplicabilityExpr: model.ConstraintExists(model.FieldToolchain),
	}
	NormalizeProcedureDraft(&pd)
	if pd.Title != "title 1" || pd.Summary != "sum mary" || len(pd.Actions.Stages) != 1 || len(pd.Actions.Branches) != 1 {
		t.Fatalf("NormalizeProcedureDraft unexpected fields: %+v", pd)
	}
	if pd.EvidenceRefs == nil || pd.SupportRevisionRefs == nil {
		t.Fatal("NormalizeProcedureDraft must initialize non-nil EvidenceRefs and SupportRevisionRefs")
	}
	if pd.ApplicabilityExpr.Field != model.FieldRevisionActive {
		t.Fatalf("expected non-whitelisted ApplicabilityExpr downgraded to revision_active, got %+v", pd.ApplicabilityExpr)
	}
	if got := ProcedureSearchText(pd); got != "title 1 sum mary step 1 pit 1" {
		t.Fatalf("ProcedureSearchText = %q", got)
	}
}
