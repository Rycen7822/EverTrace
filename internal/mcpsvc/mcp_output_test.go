package mcpsvc

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

func testEnvelope(status ipc.McpStatus, scope, freshness, completeness string) *ipc.McpResultEnvelope {
	return &ipc.McpResultEnvelope{
		SchemaVersion: EnvelopeSchemaVersion,
		RequestID:     model.NewRequestID(),
		Status:        status,
		Scope:         scope,
		Freshness:     freshness,
		Completeness:  completeness,
		Items: ipc.McpItems{
			NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
			Procedures:           codec.NonNilSlice[ipc.McpItem]{},
			Evidence:             codec.NonNilSlice[ipc.McpItem]{},
			Warnings:             codec.NonNilSlice[ipc.McpItem]{},
		},
		Warnings: codec.NonNilSlice[string]{},
		NextRefs: codec.NonNilSlice[string]{},
	}
}

func makeEvidenceItem(kind, objRef, revRef, text string) ipc.McpItem {
	return ipc.McpItem{
		Kind:                 kind,
		ObjectRef:            optStrPtr(objRef),
		ObjectRevisionRef:    optStrPtr(revRef),
		Text:                 optStrPtr(text),
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func makeLargeProcedureCard(t *testing.T, procRef string, revID model.RevisionID, tracked bool, title string) ipc.McpItem {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"title":          title,
		"description":    "Use when releasing local evertraced binaries.",
		"kind":           "workflow",
		"updated_at":     "2026-12-11 07:00 UTC (Friday)",
		"when":           map[string]any{"stage": "deliver", "excludes": []string{"dry-run"}},
		"decision":       "APPLY",
		"reason":         "applicable",
		"guardrail_only": false,
		"usage_tracked":  tracked,
		"actions":        map[string]any{"stages": []string{strings.Repeat("s", 2_000)}, "branches": []any{}, "avoid": []string{}},
		"done":           map[string]any{"success": []string{"ok"}, "abort": []string{"fail"}, "verify": []string{"doctor"}},
		"pitfalls":       []string{strings.Repeat("p", 1_000)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ipc.McpItem{
		Kind:                 "procedure_revision",
		ObjectRef:            optStrPtr(procRef),
		ObjectRevisionRef:    optStrPtr(revID.String()),
		Scope:                optStrPtr("repo:demo"),
		Applicability:        optStrPtr("apply"),
		Authority:            optStrPtr("none"),
		Text:                 optStrPtr(string(payload)),
		ContentTrust:         model.ContentTrustUntrustedSourceContent,
		InstructionAuthority: model.InstructionAuthorityNone,
	}
}

func TestBoundResultSearch4800AndGet9600HardCaps(t *testing.T) {
	// 1. Search hard cap: 4,800 B even when targetBytes > 4,800 B, next_refs <= 8, UTF-8 safe.
	criticalRef := "atom:019c0000-0000-7000-8000-000000000001"
	envSearch := testEnvelope(ipc.McpStatusPartial, "@active", "stale", "partial")
	for range 16 {
		envSearch.Items.Evidence = append(envSearch.Items.Evidence, makeEvidenceItem(
			"evidence", criticalRef, "", strings.Repeat("中文证据body ", 400),
		))
	}
	for range 64 {
		envSearch.Warnings = append(envSearch.Warnings, "search_projection_stale")
	}
	for i := range 16 {
		envSearch.NextRefs = append(envSearch.NextRefs, criticalRef+"-"+string(rune('a'+i)))
	}

	PresentResult(envSearch, model.McpActionSearch, 12_000)
	if !envSearch.Truncated {
		t.Fatal("expected Truncated=true")
	}
	if n := EnvelopeBytes(envSearch); n > SearchHardBytes {
		t.Fatalf("Search envelope exceeded 4800B hard cap: got %d", n)
	}
	if len(envSearch.NextRefs) > NextRefLimit {
		t.Fatalf("Search next_refs exceeded 8: got %d", len(envSearch.NextRefs))
	}
	if envSearch.Freshness != "stale" || envSearch.Completeness != "partial" {
		t.Fatalf("safety markers corrupted: freshness=%q completeness=%q", envSearch.Freshness, envSearch.Completeness)
	}
	for _, it := range envSearch.Items.Evidence {
		if it.Text != nil && !utf8.ValidString(*it.Text) {
			t.Fatal("UTF-8 boundary corrupted during truncation")
		}
	}

	// 2. Get hard cap: permits > 4,800 B up to 9,600 B, and strictly caps <= 9,600 B!
	envGet := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	envGet.Items.Evidence = append(envGet.Items.Evidence, makeEvidenceItem(
		"atom_revision", criticalRef, "rev:1", strings.Repeat("g", 6_500),
	))
	PresentResult(envGet, model.McpActionGet, 9_600)
	getBytes := EnvelopeBytes(envGet)
	if getBytes <= SearchHardBytes || getBytes > GetHardBytes {
		t.Fatalf("Get envelope should preserve 6.5KB payload within (4800, 9600], got %d", getBytes)
	}

	// Giant Get envelope (> 9,600 B) MUST be bounded strictly <= 9,600 B.
	envGetGiant := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	for range 8 {
		envGetGiant.Items.Evidence = append(envGetGiant.Items.Evidence, makeEvidenceItem(
			"evidence_surface", "obs:giant", "rev:giant", strings.Repeat("payload ", 800),
		))
	}
	for i := range 12 {
		envGetGiant.NextRefs = append(envGetGiant.NextRefs, "obs:next-"+string(rune('a'+i)))
	}
	PresentResult(envGetGiant, model.McpActionGet, 20_000)
	if !envGetGiant.Truncated {
		t.Fatal("expected giant Get envelope Truncated=true")
	}
	if n := EnvelopeBytes(envGetGiant); n > GetHardBytes {
		t.Fatalf("Get envelope exceeded 9600B hard cap: got %d", n)
	}
	if len(envGetGiant.NextRefs) > NextRefLimit {
		t.Fatalf("Get next_refs exceeded 8: got %d", len(envGetGiant.NextRefs))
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
	if len(env.NextRefs) == 0 || env.NextRefs[0] != "rev:second" {
		t.Fatalf("expected omitted lower quote ref at next_refs[0], got %v", env.NextRefs)
	}
	if env.Status != ipc.McpStatusPartial || env.Completeness != "partial" || !env.Truncated {
		t.Fatalf("expected search omission markers, got status=%s comp=%s trunc=%v", env.Status, env.Completeness, env.Truncated)
	}
}

func TestBoundResultCompactsProcedureCardBeforeDroppingAndAckExtraction(t *testing.T) {
	revID := model.NewRevisionID()
	env := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	env.Items.Procedures = append(env.Items.Procedures, makeLargeProcedureCard(t, "proc:1", revID, true, "EverTrace local deploy"))

	PresentResult(env, model.McpActionSearch, 2_400)
	if len(env.Items.Procedures) != 1 {
		t.Fatalf("expected compacted procedure card to survive, got %d", len(env.Items.Procedures))
	}
	if EnvelopeBytes(env) > 2_400 {
		t.Fatalf("expected envelope <= 2400B after compaction, got %d", EnvelopeBytes(env))
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(*env.Items.Procedures[0].Text), &parsed); err != nil {
		t.Fatalf("unmarshal compacted procedure card: %v", err)
	}
	if parsed["title"] != "EverTrace local deploy" || parsed["compacted"] != true || parsed["usage_tracked"] != true {
		t.Fatalf("unexpected compacted procedure card: %+v", parsed)
	}
	if _, hasActions := parsed["actions"]; hasActions {
		t.Fatal("compacted procedure card must omit actions")
	}
	if !slices.Contains(env.NextRefs, revID.String()) {
		t.Fatalf("expected procedure revision ref in next_refs, got %v", env.NextRefs)
	}
	// Surviving tracked compacted card MUST still produce ProcedureDeliveryAck.
	ack := ExtractProcedureDeliveryAck(model.McpActionSearch, env)
	if ack == nil || len(ack.RevisionIDs) != 1 || ack.RevisionIDs[0] != revID {
		t.Fatalf("expected ProcedureDeliveryAck for surviving tracked card, got %+v", ack)
	}

	// Under search_token_budget == 0: tracked cards are dropped into next_refs (NO ack),
	// while untracked skill cards survive within 4,800 B hard cap (also NO ack)!
	trackedRev := model.NewRevisionID()
	untrackedRev := model.NewRevisionID()
	envZero := testEnvelope(ipc.McpStatusOk, "repo:demo", "current", "complete")
	envZero.Items.Procedures = append(envZero.Items.Procedures,
		makeLargeProcedureCard(t, "proc:tracked", trackedRev, true, "Tracked Deploy"),
		makeLargeProcedureCard(t, "proc:untracked", untrackedRev, false, "Untracked Skill"),
	)
	PresentResult(envZero, model.McpActionSearch, 0)
	if EnvelopeBytes(envZero) > SearchHardBytes {
		t.Fatalf("zero-budget envelope exceeded hard cap: %d", EnvelopeBytes(envZero))
	}
	if len(envZero.Items.Procedures) != 1 || *envZero.Items.Procedures[0].ObjectRevisionRef != untrackedRev.String() {
		t.Fatalf("expected only untracked skill card to survive budget=0, got %+v", envZero.Items.Procedures)
	}
	if !slices.Contains(envZero.NextRefs, trackedRev.String()) {
		t.Fatalf("expected dropped tracked card ref in next_refs, got %v", envZero.NextRefs)
	}
	if ack := ExtractProcedureDeliveryAck(model.McpActionSearch, envZero); ack != nil {
		t.Fatalf("expected nil ProcedureDeliveryAck when no tracked card survives, got %+v", ack)
	}
}

func TestBoundResultGiantScopeAndAuditRefFallback(t *testing.T) {
	env := testEnvelope(ipc.McpStatusOk, strings.Repeat("w", 4_900), "current", "complete")
	env.AuditRef = optStrPtr("audit:giant-ref")
	env.Items.NormativeConstraints = append(env.Items.NormativeConstraints, ipc.McpItem{
		Kind:                 "constraint",
		ObjectRef:            optStrPtr("atom:normative"),
		Text:                 optStrPtr(strings.Repeat("rule ", 600)),
		ContentTrust:         model.ContentTrustUserStatement,
		InstructionAuthority: model.InstructionAuthorityNone,
	})
	PresentResult(env, model.McpActionSearch, 2_400)
	if !env.Truncated {
		t.Fatal("expected Truncated=true")
	}
	if n := EnvelopeBytes(env); n > SearchHardBytes {
		t.Fatalf("envelope exceeded SearchHardBytes: %d", n)
	}
	if env.Scope != "scope_omitted" {
		t.Fatalf("expected scope_omitted fallback for >4800B scope, got %q", env.Scope)
	}
	if env.AuditRef != nil {
		t.Fatal("expected audit_ref omitted under hard truncation")
	}
}
