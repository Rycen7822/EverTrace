package mcp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/core/model"
	"evertrace/edge/ipc"
)

func testEnvelope(status ipc.McpStatus, scope, freshness, completeness string) *ipc.McpResultEnvelope {
	env := &ipc.McpResultEnvelope{
		SchemaVersion: EnvelopeSchemaVersion, RequestID: model.NewRequestID(),
		Status: status, Scope: scope, Freshness: freshness, Completeness: completeness,
	}
	normalizeEnvelopeSlices(env)
	return env
}

func makeEvidenceItem(kind, objRef, revRef, text string) ipc.McpItem {
	return ipc.McpItem{
		Kind: kind, ObjectRef: optStrPtr(objRef), ObjectRevisionRef: optStrPtr(revRef), Text: optStrPtr(text),
		ContentTrust: model.ContentTrustUntrustedSourceContent, InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func makeLargeProcedureCard(t *testing.T, procRef string, revID model.RevisionID, tracked bool, title string) ipc.McpItem {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"title": title, "description": "Use when releasing local evertraced binaries.", "kind": "workflow",
		"updated_at": "2026-12-11 07:00 UTC (Friday)", "when": map[string]any{"stage": "deliver", "excludes": []string{"dry-run"}},
		"decision": "APPLY", "reason": "applicable", "guardrail_only": false, "usage_tracked": tracked,
		"actions":  map[string]any{"stages": []string{strings.Repeat("s", 2_000)}, "branches": []any{}, "avoid": []string{}},
		"done":     map[string]any{"success": []string{"ok"}, "abort": []string{"fail"}, "verify": []string{"doctor"}},
		"pitfalls": []string{strings.Repeat("p", 1_000)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ipc.McpItem{
		Kind: "procedure_revision", ObjectRef: optStrPtr(procRef), ObjectRevisionRef: optStrPtr(revID.String()),
		Scope: optStrPtr("repo:demo"), Applicability: optStrPtr("apply"), Authority: optStrPtr("none"),
		Text: optStrPtr(string(payload)), ContentTrust: model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func TestBoundResultSearch4800AndGet9600HardCaps(t *testing.T) {
	criticalRef := "atom:019c0000-0000-7000-8000-000000000001"
	envSearch := testEnvelope(ipc.McpStatusPartial, "@active", "stale", "partial")
	for range 16 {
		envSearch.Items.Evidence = append(envSearch.Items.Evidence, makeEvidenceItem("evidence", criticalRef, "", strings.Repeat("中文证据body ", 400)))
	}
	for range 64 {
		envSearch.Warnings = append(envSearch.Warnings, "search_projection_stale")
	}
	for i := range 16 {
		envSearch.NextRefs = append(envSearch.NextRefs, criticalRef+"-"+string(rune('a'+i)))
	}
	PresentResult(envSearch, model.McpActionSearch, 12_000)
	if !envSearch.Truncated || EnvelopeBytes(envSearch) > SearchHardBytes || len(envSearch.NextRefs) > NextRefLimit {
		t.Fatalf("search cap violated: trunc=%v bytes=%d next_refs=%d", envSearch.Truncated, EnvelopeBytes(envSearch), len(envSearch.NextRefs))
	}
	if envSearch.Freshness != "stale" || envSearch.Completeness != "partial" {
		t.Fatalf("safety markers corrupted: freshness=%q completeness=%q", envSearch.Freshness, envSearch.Completeness)
	}
	for _, it := range envSearch.Items.Evidence {
		if it.Text != nil && !utf8.ValidString(*it.Text) {
			t.Fatal("UTF-8 boundary corrupted during truncation")
		}
	}

	envGet := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	envGet.Items.Evidence = append(envGet.Items.Evidence, makeEvidenceItem("atom_revision", criticalRef, "rev:1", strings.Repeat("g", 6_500)))
	PresentResult(envGet, model.McpActionGet, 9_600)
	if n := EnvelopeBytes(envGet); n <= SearchHardBytes || n > GetHardBytes {
		t.Fatalf("Get envelope should preserve 6.5KB payload within (4800, 9600], got %d", n)
	}

	envGetGiant := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	for range 8 {
		ev := makeEvidenceItem("evidence_surface", "obs:giant", "rev:giant", strings.Repeat("payload ", 800))
		envGetGiant.Items.Evidence = append(envGetGiant.Items.Evidence, ev)
	}
	for i := range 12 {
		envGetGiant.NextRefs = append(envGetGiant.NextRefs, "obs:next-"+string(rune('a'+i)))
	}
	PresentResult(envGetGiant, model.McpActionGet, 20_000)
	if !envGetGiant.Truncated || EnvelopeBytes(envGetGiant) > GetHardBytes || len(envGetGiant.NextRefs) > NextRefLimit {
		t.Fatalf("giant Get cap violated: trunc=%v bytes=%d next_refs=%d", envGetGiant.Truncated, EnvelopeBytes(envGetGiant), len(envGetGiant.NextRefs))
	}
}

func TestBoundResultSearchOmitsLowerSourceQuotesFirst(t *testing.T) {
	env := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	env.Items.Evidence = append(env.Items.Evidence,
		makeEvidenceItem("evidence_surface", "obs:top", "rev:top", strings.Repeat("a", 1_200)),
		makeEvidenceItem("evidence_surface", "obs:second", "rev:second", strings.Repeat("b", 1_200)),
	)
	PresentResult(env, model.McpActionSearch, 2_000)
	if len(env.Items.Evidence) != 1 || *env.Items.Evidence[0].ObjectRevisionRef != "rev:top" {
		t.Fatalf("expected top evidence_surface quote preserved, got %+v", env.Items.Evidence)
	}
	if len(env.NextRefs) == 0 || env.NextRefs[0] != "rev:second" ||
		env.Status != ipc.McpStatusPartial || env.Completeness != "partial" || !env.Truncated {
		t.Fatalf("unexpected search omission result: refs=%v status=%s comp=%s trunc=%v", env.NextRefs, env.Status, env.Completeness, env.Truncated)
	}
}

func TestBoundResultCompactsProcedureCardBeforeDroppingAndAckExtraction(t *testing.T) {
	revID := model.NewRevisionID()
	env := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	env.Items.Procedures = append(env.Items.Procedures, makeLargeProcedureCard(t, "proc:1", revID, true, "EverTrace local deploy"))

	PresentResult(env, model.McpActionSearch, 2_400)
	if len(env.Items.Procedures) != 1 || EnvelopeBytes(env) > 2_400 {
		t.Fatalf("expected 1 compacted procedure <= 2400B, got n=%d bytes=%d", len(env.Items.Procedures), EnvelopeBytes(env))
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(*env.Items.Procedures[0].Text), &parsed); err != nil {
		t.Fatalf("unmarshal compacted procedure card: %v", err)
	}
	if parsed["title"] != "EverTrace local deploy" || parsed["compacted"] != true || parsed["usage_tracked"] != true || parsed["actions"] != nil {
		t.Fatalf("unexpected compacted procedure card: %+v", parsed)
	}
	if !slices.Contains(env.NextRefs, revID.String()) {
		t.Fatalf("expected procedure revision ref in next_refs, got %v", env.NextRefs)
	}

	revA, revB := model.NewRevisionID(), model.NewRevisionID()
	envZero := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	envZero.Items.Procedures = append(envZero.Items.Procedures,
		makeLargeProcedureCard(t, "proc:a", revA, false, "Skill A"),
		makeLargeProcedureCard(t, "proc:b", revB, false, "Skill B"),
	)
	PresentResult(envZero, model.McpActionSearch, 0)
	if EnvelopeBytes(envZero) > SearchHardBytes || len(envZero.Items.Procedures) != 2 {
		t.Fatalf("zero-budget cards failed: bytes=%d procs=%d", EnvelopeBytes(envZero), len(envZero.Items.Procedures))
	}
	if !slices.Contains(envZero.NextRefs, revA.String()) && !slices.Contains(envZero.NextRefs, revB.String()) {
		t.Fatalf("expected compacted card ref in next_refs, got %v", envZero.NextRefs)
	}
}

func TestBoundResultGiantScopeAndAuditRefFallback(t *testing.T) {
	env := testEnvelope(ipc.McpStatusOk, strings.Repeat("w", 4_900), "current", "complete")
	env.AuditRef = optStrPtr("audit:giant-ref")
	env.Items.NormativeConstraints = append(env.Items.NormativeConstraints, ipc.McpItem{
		Kind: "constraint", ObjectRef: optStrPtr("atom:normative"), Text: optStrPtr(strings.Repeat("rule ", 600)),
		ContentTrust: model.ContentTrustUserStatement, InstructionAuthority: model.InstructionAuthorityNone,
	})
	PresentResult(env, model.McpActionSearch, 2_400)
	if !env.Truncated || EnvelopeBytes(env) > SearchHardBytes || env.Scope != "scope_omitted" || env.AuditRef != nil {
		t.Fatalf("giant scope fallback failed: trunc=%v bytes=%d scope=%q audit=%v", env.Truncated, EnvelopeBytes(env), env.Scope, env.AuditRef)
	}
}
