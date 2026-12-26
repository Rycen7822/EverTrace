package pi_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/edge/wire"
	hwpi "evertrace/edge/wire/pi"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/pi"
)

func writeExec0700(t *testing.T, path string, script []byte) {
	t.Helper()
	mkdirMode0700(t, filepath.Dir(path))
	if err := os.WriteFile(path, script, 0o700); err != nil {
		t.Fatalf("write exec %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod exec %s: %v", path, err)
	}
}

func makeInstallFixture(t *testing.T) (string, adapter.ManagedInstallPaths) {
	t.Helper()
	root := makePrivateTempDir(t)
	bin := filepath.Join(root, "bin")
	agent := filepath.Join(root, "pi-agent")
	mkdirMode0700(t, bin)
	mkdirMode0700(t, agent)

	hostExe := filepath.Join(bin, "pi")
	writeExec0700(t, hostExe, []byte("#!/bin/sh\necho '1.8.0'\n"))
	for _, name := range []string{"evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"} {
		writeExec0700(t, filepath.Join(bin, name), []byte("#!/bin/sh\nexit 0\n"))
	}

	paths := adapter.ManagedInstallPaths{
		DataRoot:       filepath.Join(root, "data"),
		ConfigPath:     filepath.Join(root, "evertrace", "config.toml"),
		HostExecutable: hostExe,
		HostConfigDir:  agent,
		HookBinary:     filepath.Join(bin, "evertrace-hook"),
		McpBinary:      filepath.Join(bin, "evertrace-mcp"),
		DaemonBinary:   filepath.Join(bin, "evertraced"),
	}
	return root, paths
}

func TestCapabilitiesVersionAgentDirAndHostProbe(t *testing.T) {
	for _, good := range []string{"1.8.0", "0.0.1", "2.10.3-rc.1", "1.8.0-beta.2+sha.abcdef", "1.8.0+20261204"} {
		if !pi.ValidVersion(good) {
			t.Errorf("expected valid semver %q", good)
		}
	}
	for _, bad := range []string{"", "v1.8.0", "codex-cli 0.154.0", "1.8", "1.8.0.1", "01.8.0", "1.8.0-01", "1.8.0\n", "1.8.0 extra"} {
		if pi.ValidVersion(bad) {
			t.Errorf("expected invalid semver %q", bad)
		}
	}

	if got, err := pi.DefaultAgentDir("/home/tester", ""); err != nil || got != "/home/tester/.pi/agent" {
		t.Fatalf("default agent dir = (%q, %v)", got, err)
	}
	if got, err := pi.DefaultAgentDir("/home/tester", "~/custom/pi-agent/"); err != nil || got != "/home/tester/custom/pi-agent" {
		t.Fatalf("tilde agent dir = (%q, %v)", got, err)
	}
	if got, err := pi.DefaultAgentDir("/home/tester", "/var/lib/pi-agent"); err != nil || got != "/var/lib/pi-agent" {
		t.Fatalf("abs agent dir = (%q, %v)", got, err)
	}
	for _, bad := range []string{"relative/agent", "~/../escape"} {
		if _, err := pi.DefaultAgentDir("/home/tester", bad); err == nil {
			t.Errorf("expected error for env %q", bad)
		}
	}

	tmp := makePrivateTempDir(t)
	bin := filepath.Join(tmp, "bin")
	realBin := filepath.Join(tmp, "agent", "bin")
	agent := filepath.Join(tmp, "agent")
	mkdirMode0700(t, bin)
	mkdirMode0700(t, realBin)
	mkdirMode0700(t, agent)

	realPi := filepath.Join(realBin, "pi")
	writeExec0700(t, realPi, []byte("#!/bin/sh\necho '1.8.0'\n"))
	linkPi := filepath.Join(bin, "pi")
	if err := os.Symlink(realPi, linkPi); err != nil {
		t.Fatal(err)
	}

	a := pi.New()
	ctx := context.Background()
	for _, candidate := range []string{realPi, linkPi, bin + "/./pi"} {
		probe, err := a.ProbeHost(ctx, candidate, agent)
		if err != nil {
			t.Fatalf("ProbeHost(%s): %v", candidate, err)
		}
		if probe.HostKind != adapter.HostPi || probe.Version != "1.8.0" || !probe.HooksSupported || !probe.HooksEnabled {
			t.Fatalf("unexpected probe(%s): %+v", candidate, probe)
		}
	}
	if _, err := a.ProbeHost(ctx, realPi+"/.", agent); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected ErrInstallInvalidType for trailing /., got %v", err)
	}

	codexBin := filepath.Join(bin, "codex")
	writeExec0700(t, codexBin, []byte("#!/bin/sh\necho 'codex-cli 0.154.0'\n"))
	if _, err := a.ProbeHost(ctx, codexBin, agent); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected codex rejection, got %v", err)
	}
	npmBin := filepath.Join(bin, "npm")
	writeExec0700(t, npmBin, []byte("#!/bin/sh\necho '10.8.2'\n"))
	if _, err := a.ProbeHost(ctx, npmBin, agent); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected npm rejection, got %v", err)
	}
}

func TestProbeHostResolvesVerifiedSiblingJSRuntimeWithoutPATH(t *testing.T) {
	tmp := makePrivateTempDir(t)
	nvmBin := filepath.Join(tmp, "nvm", "v22", "bin")
	pkgDist := filepath.Join(tmp, "nvm", "v22", "lib", "node_modules", "@acme", "pi", "dist")
	agent := filepath.Join(tmp, "agent")
	for _, d := range []string{
		filepath.Join(tmp, "nvm"),
		filepath.Join(tmp, "nvm", "v22"),
		nvmBin,
		filepath.Join(tmp, "nvm", "v22", "lib"),
		filepath.Join(tmp, "nvm", "v22", "lib", "node_modules"),
		filepath.Join(tmp, "nvm", "v22", "lib", "node_modules", "@acme"),
		filepath.Join(tmp, "nvm", "v22", "lib", "node_modules", "@acme", "pi"),
		pkgDist,
		agent,
	} {
		mkdirMode0700(t, d)
	}

	fakeNode := filepath.Join(nvmBin, "node")
	writeExec0700(t, fakeNode, []byte("#!/bin/sh\nif [ \"$2\" = \"--version\" ]; then echo '1.9.2'; exit 0; fi\nexit 1\n"))

	cliJS := filepath.Join(pkgDist, "cli.js")
	writeExec0700(t, cliJS, []byte("#!/usr/bin/env -S node\nconsole.log('WRONG_PATH_NODE');\n"))

	piLink := filepath.Join(nvmBin, "pi")
	if err := os.Symlink(cliJS, piLink); err != nil {
		t.Fatal(err)
	}

	runtimePath, ok := pi.ResolveVerifiedShebangRuntime(piLink, cliJS)
	if !ok || runtimePath != fakeNode {
		t.Fatalf("ResolveVerifiedShebangRuntime = (%q, %v), want %q", runtimePath, ok, fakeNode)
	}

	a := pi.New()
	probe, err := a.ProbeHost(context.Background(), piLink, agent)
	if err != nil {
		t.Fatalf("ProbeHost env node script: %v", err)
	}
	if probe.Version != "1.9.2" || probe.Capabilities["js_runtime"] != fakeNode {
		t.Fatalf("unexpected probe: %+v", probe)
	}
}

func applyPiInstallForTest(ctx context.Context, a *pi.Adapter, paths adapter.ManagedInstallPaths, uninstall bool, post func() error) error {
	if !uninstall {
		agentDir := paths.HostConfigDir
		if filepath.Base(agentDir) == "mcp.json" {
			agentDir = filepath.Dir(agentDir)
		}
		if _, err := a.ProbeHost(ctx, paths.HostExecutable, agentDir); err != nil {
			return err
		}
	}
	plan, err := a.PlanInstall(paths, uninstall)
	if err != nil {
		return err
	}
	var files []*adapter.InstallFile
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	rollback := func() {
		for i := len(files) - 1; i >= 0; i-- {
			_ = files[i].Rollback()
		}
	}
	for _, pf := range plan.Files {
		if !pf.Delete {
			if err := adapter.EnsureInstallParent(filepath.Dir(pf.Path)); err != nil {
				return err
			}
		}
		f, err := adapter.OpenInstallFile(pf.Path)
		if err != nil {
			return err
		}
		if pf.Delete {
			f.SetDelete()
		} else {
			f.SetDesired(pf.Content)
			if pf.Mode != 0 {
				f.SetMode(pf.Mode)
			}
		}
		files = append(files, f)
	}
	for _, f := range files {
		if err := f.Publish(); err != nil {
			rollback()
			return err
		}
	}
	if post != nil {
		if err := post(); err != nil {
			rollback()
			return err
		}
	}
	for _, pf := range plan.Files {
		if pf.Delete && filepath.Base(pf.Path) == "index.ts" && filepath.Base(filepath.Dir(pf.Path)) == "evertrace" {
			_ = os.Remove(filepath.Dir(pf.Path))
		}
	}
	return nil
}

func TestNonDestructiveMCPInstallExposurePreservationAndUninstall(t *testing.T) {
	_, paths := makeInstallFixture(t)
	mcpPath := filepath.Join(paths.HostConfigDir, "mcp.json")
	extPath, err := pi.ManagedExtensionPath(mcpPath)
	if err != nil {
		t.Fatal(err)
	}

	initial := map[string]any{
		"$schema":            "https://pi.dev/schemas/mcp.schema.json",
		"autoEnableCodemode": true,
		"mcpServers": map[string]any{
			"github": map[string]any{"url": "https://mcp.example.com/github"},
		},
	}
	initBytes, _ := json.MarshalIndent(initial, "", "  ")
	writeFile0600(t, mcpPath, append(initBytes, '\n'))

	a := pi.New()
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
		t.Fatalf("Install failed: %v", err)
	}

	for _, p := range []string{mcpPath, extPath} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", p, st.Mode().Perm())
		}
	}

	extBytes, err := os.ReadFile(extPath)
	if err != nil {
		t.Fatal(err)
	}
	extMeta, err := hwpi.ParseManagedExtension(extBytes)
	if err != nil {
		t.Fatalf("ParseManagedExtension: %v", err)
	}
	wantSnap := filepath.Join(paths.DataRoot, wire.SnapshotRelPath)
	if !strings.HasSuffix(wantSnap, "runtime/hook-runtime-v1.json") || extMeta.RuntimeSnapshot != wantSnap {
		t.Fatalf("runtime snapshot = %q, want %q", extMeta.RuntimeSnapshot, wantSnap)
	}

	var parsed map[string]any
	rawMCP, _ := os.ReadFile(mcpPath)
	if err := json.Unmarshal(rawMCP, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["$schema"] != "https://pi.dev/schemas/mcp.schema.json" || parsed["autoEnableCodemode"] != true {
		t.Fatalf("top-level keys clobbered: %+v", parsed)
	}
	servers := parsed["mcpServers"].(map[string]any)
	if servers["github"].(map[string]any)["url"] != "https://mcp.example.com/github" {
		t.Fatalf("sibling server clobbered: %+v", servers)
	}
	et := servers["evertrace"].(map[string]any)
	if et["exposure"] != "deferred" || et["description"] != pi.MCPServerDescription {
		t.Fatalf("unexpected fresh evertrace entry: %+v", et)
	}

	details, err := pi.VerifyWiringDetailed(paths.DataRoot, paths.ConfigPath, mcpPath)
	if err != nil {
		t.Fatalf("VerifyWiringDetailed: %v", err)
	}
	if details.CLI != paths.McpBinary || details.Hook != paths.HookBinary || details.HostExecutable != paths.HostExecutable ||
		details.Exposure != pi.ExposureDeferred || len(details.WiringHash) != 64 || !details.Targets.Verified {
		t.Fatalf("unexpected wiring details: %+v", details)
	}

	delete(et, "exposure")
	updatedBytes, _ := json.MarshalIndent(parsed, "", "  ")
	writeFile0600(t, mcpPath, append(updatedBytes, '\n'))
	if exp, err := pi.InspectMCPExposure(mcpPath); err != nil || exp != pi.ExposureCodemode {
		t.Fatalf("missing exposure got (%v, %v), want ExposureCodemode", exp, err)
	}
	if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, mcpPath); err != nil {
		t.Fatalf("VerifyWiring with missing exposure (codemode default) failed: %v", err)
	}
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
		t.Fatalf("reinstall with missing exposure failed: %v", err)
	}
	var afterCodemode map[string]any
	rawAfter, _ := os.ReadFile(mcpPath)
	_ = json.Unmarshal(rawAfter, &afterCodemode)
	afterET := afterCodemode["mcpServers"].(map[string]any)["evertrace"].(map[string]any)
	if _, hasExp := afterET["exposure"]; hasExp {
		t.Fatalf("reinstall must preserve absent exposure (codemode default), got %+v", afterET)
	}

	afterET["toolExposure"] = map[string]any{"*": "hidden", "evertrace": "direct"}
	bToolExp, _ := json.MarshalIndent(afterCodemode, "", "  ")
	writeFile0600(t, mcpPath, append(bToolExp, '\n'))
	if exp, err := pi.InspectMCPExposure(mcpPath); err != nil || exp != pi.ExposureDirect {
		t.Fatalf("toolExposure.evertrace got (%v, %v), want ExposureDirect", exp, err)
	}

	for _, tc := range []struct {
		field string
		val   any
		want  pi.MCPExposure
	}{
		{"exposure", "hidden", pi.ExposureHidden},
		{"enabled", false, pi.ExposureDisabled},
	} {
		var m map[string]any
		_ = json.Unmarshal(rawMCP, &m)
		entry := m["mcpServers"].(map[string]any)["evertrace"].(map[string]any)
		entry[tc.field] = tc.val
		b, _ := json.MarshalIndent(m, "", "  ")
		writeFile0600(t, mcpPath, append(b, '\n'))

		if exp, err := pi.InspectMCPExposure(mcpPath); err != nil || exp != tc.want {
			t.Fatalf("%s=%v: InspectMCPExposure got (%v, %v), want %v", tc.field, tc.val, exp, err, tc.want)
		}
		if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, mcpPath); !errors.Is(err, adapter.ErrInstallInvalidType) {
			t.Fatalf("%s=%v: VerifyWiring expected ErrInstallInvalidType, got %v", tc.field, tc.val, err)
		}
		if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
			t.Fatalf("%s=%v: reinstall failed: %v", tc.field, tc.val, err)
		}
		var preserved map[string]any
		pb, _ := os.ReadFile(mcpPath)
		_ = json.Unmarshal(pb, &preserved)
		if preserved["mcpServers"].(map[string]any)["evertrace"].(map[string]any)[tc.field] != tc.val {
			t.Fatalf("%s=%v was not preserved across reinstall", tc.field, tc.val)
		}
	}

	writeFile0600(t, mcpPath, rawMCP)
	if !a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, mcpPath) {
		t.Fatal("expected HasRemovableManagedWiring=true")
	}
	if err := applyPiInstallForTest(context.Background(), a, paths, true, nil); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	var afterUninstall map[string]any
	rawPost, _ := os.ReadFile(mcpPath)
	_ = json.Unmarshal(rawPost, &afterUninstall)
	if afterUninstall["$schema"] != "https://pi.dev/schemas/mcp.schema.json" {
		t.Fatalf("$schema lost on uninstall: %+v", afterUninstall)
	}
	postServers := afterUninstall["mcpServers"].(map[string]any)
	if _, stillHas := postServers["evertrace"]; stillHas {
		t.Fatal("evertrace entry was not removed on uninstall")
	}
	if postServers["github"].(map[string]any)["url"] != "https://mcp.example.com/github" {
		t.Fatal("sibling server lost on uninstall")
	}
	if _, err := os.Stat(extPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed extension still exists after uninstall: %v", err)
	}
	if a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, mcpPath) {
		t.Fatal("expected HasRemovableManagedWiring=false after uninstall")
	}
}

func TestInstallSymlinkRejectionUserExtensionProtectionAndRollback(t *testing.T) {
	_, paths := makeInstallFixture(t)
	mcpPath := filepath.Join(paths.HostConfigDir, "mcp.json")
	extPath, err := pi.ManagedExtensionPath(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	a := pi.New()

	realTarget := filepath.Join(paths.HostConfigDir, "real-mcp.json")
	writeFile0600(t, realTarget, []byte("{}\n"))
	if err := os.Symlink(realTarget, mcpPath); err != nil {
		t.Fatal(err)
	}
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected ErrInstallInvalidType on symlink mcp.json, got %v", err)
	}
	_ = os.Remove(mcpPath)

	writeFile0600(t, extPath, []byte("// user custom extension\nexport default function() {}\n"))
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected refusal to overwrite user extension, got %v", err)
	}
	if err := applyPiInstallForTest(context.Background(), a, paths, true, nil); !errors.Is(err, adapter.ErrInstallInvalidType) {
		t.Fatalf("expected refusal to delete user extension, got %v", err)
	}
	if _, err := os.Stat(extPath); err != nil {
		t.Fatalf("user extension disappeared: %v", err)
	}
	_ = os.Remove(extPath)

	original := []byte("{\n  \"mcpServers\": {\n    \"user\": {\"url\": \"https://u.test\"}\n  }\n}\n")
	writeFile0600(t, mcpPath, original)

	boom := errors.New("simulated systemd start failure")
	err = applyPiInstallForTest(context.Background(), a, paths, false, func() error { return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("expected wrapped boom error, got %v", err)
	}
	restored, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(original) {
		t.Fatalf("rollback did not restore original mcp.json:\ngot:  %q\nwant: %q", restored, original)
	}
	if _, err := os.Stat(extPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback did not remove newly created extension: %v", err)
	}
}

func TestInstallNormalizesDotSegmentExecutableAndRemovableWithoutBinaries(t *testing.T) {
	_, paths := makeInstallFixture(t)
	canonicalExe := paths.HostExecutable
	dotExe := filepath.Dir(canonicalExe) + "/./pi"
	paths.HostExecutable = dotExe

	a := pi.New()
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
		t.Fatalf("install with /./ executable failed: %v", err)
	}
	mcpPath := filepath.Join(paths.HostConfigDir, "mcp.json")
	details, err := pi.VerifyWiringDetailed(paths.DataRoot, paths.ConfigPath, mcpPath)
	if err != nil || details.HostExecutable != canonicalExe {
		t.Fatalf("VerifyWiringDetailed = (%+v, %v), want host %q", details, err, canonicalExe)
	}

	_ = os.Remove(paths.McpBinary)
	_ = os.Remove(paths.HookBinary)
	if !a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, mcpPath) {
		t.Fatal("HasRemovableManagedWiring should remain true after binaries are deleted")
	}
}
