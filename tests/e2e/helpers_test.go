//go:build linux

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

func strPtr(s string) *string { return &s }

func revPtr(s string) *model.RevisionID {
	r := model.RevisionID(s)
	return &r
}

func e2eWithStore(t testing.TB, dataDir string, fn func(tx *store.Tx) error) {
	t.Helper()
	st, err := store.OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("store.OpenWriter: %v", err)
	}
	err = st.WithWriteTx(context.Background(), fn)
	closeErr := st.Close()
	if err != nil {
		t.Fatalf("store write tx: %v", err)
	}
	if closeErr != nil {
		t.Fatalf("store close: %v", closeErr)
	}
}

func e2eSeedRepo(tx *store.Tx, repoID, path string, dev, ino, tsUS int64, payloadJSON string) error {
	if payloadJSON == "" {
		payloadJSON = `{"repository_id":"` + repoID + `"}`
	}
	return tx.UpsertRepository(store.Repository{
		RepositoryID:       repoID,
		RepositoryRevision: 1,
		ObjectFormat:       "sha1",
		CommonDirDev:       dev,
		CommonDirIno:       ino,
		CurrentPath:        path,
		RecordedAtUS:       tsUS,
		PayloadJSON:        payloadJSON,
	})
}

func e2eSeedWorktree(tx *store.Tx, wtID, repoID, kind, path string, tsUS int64, payloadJSON string) error {
	if payloadJSON == "" {
		payloadJSON = `{"worktree_id":"` + wtID + `"}`
	}
	return tx.UpsertWorktree(store.Worktree{
		WorktreeID:       wtID,
		WorktreeRevision: 1,
		IsCurrent:        true,
		RepositoryID:     repoID,
		Kind:             kind,
		Lifecycle:        "active",
		CurrentPath:      strPtr(path),
		RecordedAtUS:     tsUS,
		PayloadJSON:      payloadJSON,
	})
}

type e2eAtomSpec struct {
	AtomID       string
	RevID        string
	ParentRevID  string
	IsCurrent    bool
	Kind         model.AtomKind
	Epistemic    model.EpistemicStatus
	Lifecycle    model.AtomLifecycleStatus
	Authority    model.AtomAuthority
	Provenance   model.AtomProvenance
	RepoID       string
	Subject      string
	Predicate    string
	Object       *string
	Text         string
	ObsRef       string
	CreatedUS    int64
	IngestedUS   int64
	IndexDoc     bool
	ContentTrust model.ContentTrust
	SearchText   string
	SearchSeq    int64
}

func e2eSeedAtom(tx *store.Tx, sp e2eAtomSpec) error {
	if sp.Kind == "" {
		sp.Kind = model.AtomKindFact
	}
	if sp.Epistemic == "" {
		sp.Epistemic = model.EpistemicSupported
	}
	if sp.Lifecycle == "" {
		sp.Lifecycle = model.AtomLifecycleActive
	}
	if sp.Authority == "" {
		sp.Authority = model.AuthorityUserExplicit
	}
	if sp.Provenance == "" {
		sp.Provenance = model.ProvenanceUserAsserted
	}
	if sp.IngestedUS == 0 {
		sp.IngestedUS = sp.CreatedUS
	}
	scope := model.GlobalScope()
	scopeKind := "global"
	var repoPtr *string
	if sp.RepoID != "" {
		scope = model.RepositoryScope(model.RepositoryID(sp.RepoID))
		scopeKind = "repository"
		repoPtr = strPtr(sp.RepoID)
	}
	rec := model.Atom{
		AtomID:                  model.AtomID(sp.AtomID),
		RevisionID:              model.RevisionID(sp.RevID),
		Kind:                    sp.Kind,
		EpistemicStatus:         sp.Epistemic,
		LifecycleStatus:         sp.Lifecycle,
		Authority:               sp.Authority,
		Scope:                   scope,
		ConditionIRVersion:      1,
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: sp.CreatedUS},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{sp.Provenance},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(sp.ObsRef)},
		EvidenceRefs:            codec.NonNilSlice[string]{sp.ObsRef},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             sp.CreatedUS,
		Value: model.AtomValue{
			Subject:              sp.Subject,
			Predicate:            sp.Predicate,
			Object:               sp.Object,
			Text:                 sp.Text,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
	}
	raw, err := codec.MarshalCanonical(rec)
	if err != nil {
		return err
	}
	var parentPtr *string
	if sp.ParentRevID != "" {
		parentPtr = strPtr(sp.ParentRevID)
	}
	if err := tx.UpsertAtom(store.Atom{
		RevisionID:       sp.RevID,
		AtomID:           sp.AtomID,
		IsCurrent:        sp.IsCurrent,
		ParentRevisionID: parentPtr,
		Kind:             string(sp.Kind),
		ScopeKind:        scopeKind,
		RepositoryID:     repoPtr,
		LifecycleStatus:  string(sp.Lifecycle),
		EpistemicStatus:  string(sp.Epistemic),
		Authority:        string(sp.Authority),
		Subject:          sp.Subject,
		Predicate:        sp.Predicate,
		Text:             sp.Text,
		CreatedAtUS:      sp.CreatedUS,
		OccurredAtUS:     sp.CreatedUS,
		IngestedAtUS:     sp.IngestedUS,
		PayloadJSON:      string(raw),
	}); err != nil {
		return err
	}
	if !sp.IndexDoc {
		return nil
	}
	trust := sp.ContentTrust
	if trust == "" {
		trust = model.ContentTrustObserved
	}
	searchTxt := sp.SearchText
	if searchTxt == "" {
		searchTxt = sp.Text
	}
	_, err = tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 "obj:" + sp.RevID,
		RowVariant:            "object",
		CandidateID:           strPtr(sp.RevID),
		SourceRef:             strPtr(sp.AtomID),
		ObjectKind:            strPtr("atom_revision"),
		Currentness:           strPtr("current"),
		Lifecycle:             strPtr("active"),
		Epistemic:             strPtr(string(sp.Epistemic)),
		Authority:             strPtr(string(sp.Authority)),
		InstructionAuthority:  string(model.InstructionAuthorityNone),
		ContentTrust:          strPtr(string(trust)),
		CaptureCompleteness:   strPtr("complete"),
		RepositoryID:          repoPtr,
		EventTimeUS:           sp.CreatedUS,
		RecordedAtUS:          sp.IngestedUS,
		SourceSequence:        sp.SearchSeq,
		TimeDomain:            "event_time",
		RetrievalCompleteness: "complete",
		Text:                  searchTxt,
	})
	return err
}

func e2eWriteCodexTrust(t testing.TB, codexHome, repoDir, level string) {
	t.Helper()
	cfg := fmt.Sprintf("[projects.%q]\ntrust_level = %q\n", repoDir, level)
	testkit.WriteFile600(t, filepath.Join(codexHome, "config.toml"), []byte(cfg))
}

func e2eDefaultConfigTOML(t testing.TB, dataDir string) (*config.EffectiveConfig, string) {
	t.Helper()
	baseCfg := config.DefaultEffectiveConfig().Config()
	baseCfg.Runtime.DataDir = dataDir
	baseCfg.Llm.Enabled = false
	eff, err := config.NewEffectiveConfig(baseCfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	src, err := eff.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML: %v", err)
	}
	return eff, src
}

func e2eQueryInt64(dbPath, query string, args ...string) (int64, bool) {
	conn, err := sqlite.OpenReadOnlyNoFollow(dbPath, 500)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return 0, false
	}
	defer stmt.Close()
	for i, a := range args {
		stmt.BindText(i+1, a)
	}
	if !stmt.Step() {
		return 0, false
	}
	return stmt.ColumnInt64(0), true
}

func e2eQueryString(dbPath, query string, args ...string) (string, bool) {
	conn, err := sqlite.OpenReadOnlyNoFollow(dbPath, 500)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		return "", false
	}
	defer stmt.Close()
	for i, a := range args {
		stmt.BindText(i+1, a)
	}
	if !stmt.Step() {
		return "", false
	}
	return stmt.ColumnText(0), true
}

func e2ePollUntil(timeout, interval time.Duration, fn func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(interval)
	}
	return fn()
}

func e2eBindMCPInput(
	t testing.TB,
	harness *testkit.HookHarness,
	cwd, sessionID, agentID, toolUseID, turnID string,
	action, input string,
	refs []string,
) model.McpToolInput {
	t.Helper()
	if refs == nil {
		refs = []string{}
	}
	payload := map[string]any{
		"cwd":             cwd,
		"hook_event_name": "PreToolUse",
		"model":           "gpt-5",
		"permission_mode": "default",
		"session_id":      sessionID,
		"turn_id":         turnID,
		"tool_use_id":     toolUseID,
		"transcript_path": nil,
		"tool_name":       wire.EvertraceToolName,
		"tool_input": map[string]any{
			"action":    action,
			"workspace": "@active",
			"input":     input,
			"refs":      refs,
		},
	}
	if agentID != "" {
		payload["agent_id"] = agentID
	}
	res := harness.InvokeJSON(context.Background(), payload)
	if res.Err != nil || res.ExitCode != 0 {
		t.Fatalf("evertrace-hook bind failed: %+v", res)
	}
	var stamped struct {
		HookSpecificOutput struct {
			UpdatedInput model.McpToolInput `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &stamped); err != nil {
		t.Fatalf("decode hook stdout %q: %v", res.Stdout, err)
	}
	if !strings.HasPrefix(stamped.HookSpecificOutput.UpdatedInput.Workspace, wire.BoundWorkspacePrefix) {
		t.Fatalf("expected @bound:v1: workspace, got %q", stamped.HookSpecificOutput.UpdatedInput.Workspace)
	}
	return stamped.HookSpecificOutput.UpdatedInput
}

func e2eDecodeMCPEnvelope(t testing.TB, resp testkit.McpJSONRPCResponse) (ipc.McpResultEnvelope, bool) {
	t.Helper()
	var body struct {
		StructuredContent ipc.McpResultEnvelope `json:"structuredContent"`
		IsError           bool                  `json:"isError"`
	}
	if err := json.Unmarshal(resp.Result, &body); err != nil {
		t.Fatalf("unmarshal MCP tool result: %v", err)
	}
	return body.StructuredContent, body.IsError
}

func e2eCallMCPOnce(
	t testing.TB,
	env *testkit.TestEnv,
	bin, cwd string,
	input model.McpToolInput,
) ipc.McpResultEnvelope {
	t.Helper()
	drv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{
		Binary:     bin,
		ConfigPath: env.ConfigPath,
		Cwd:        cwd,
	})
	if _, err := drv.Initialize("2025-11-25"); err != nil {
		t.Fatalf("MCP Initialize: %v", err)
	}
	resp, err := drv.CallTool(1, input)
	_ = drv.Close()
	if err != nil || resp.Error != nil {
		t.Fatalf("MCP CallTool failed: resp=%+v err=%v", resp, err)
	}
	envRes, _ := e2eDecodeMCPEnvelope(t, resp)
	return envRes
}

func e2eRunBrokenPipeMCP(t testing.TB, env *testkit.TestEnv, bin, cwd string, input model.McpToolInput) {
	t.Helper()
	drv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{
		Binary:     bin,
		ConfigPath: env.ConfigPath,
		Cwd:        cwd,
	})
	if _, err := drv.Initialize("2025-11-25"); err != nil {
		t.Fatalf("broken-pipe Initialize: %v", err)
	}
	if err := drv.BreakStdoutPipe(); err != nil {
		t.Fatalf("BreakStdoutPipe: %v", err)
	}
	reqBytes, err := codec.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "evertrace", "arguments": input},
	})
	if err != nil {
		t.Fatalf("marshal broken-pipe call: %v", err)
	}
	_ = drv.SendRawLine(string(reqBytes))
	_ = drv.CloseStdin()
	if err := drv.Wait(3 * time.Second); err == nil {
		t.Fatal("expected non-zero exit when stdout pipe is broken")
	}
}

func hookBindAssertZeroSpoolAndCASFiles(t testing.TB, env *testkit.TestEnv) {
	t.Helper()
	for _, ld := range []struct{ label, dir string }{{"spool", env.SpoolDir}, {"cas", env.CasDir}} {
		var files []string
		err := filepath.WalkDir(ld.dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				if os.IsNotExist(walkErr) {
					return nil
				}
				return walkErr
			}
			if !d.IsDir() {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s dir (%s): %v", ld.label, ld.dir, err)
		}
		if len(files) != 0 {
			t.Fatalf("expected 0 %s files created by native hooks, found %d: %v", ld.label, len(files), files)
		}
	}
}
