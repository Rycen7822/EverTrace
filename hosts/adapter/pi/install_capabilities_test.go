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
	_ = os.Chmod(path, 0o700)
}

func makeInstallFixture(t *testing.T) (string, adapter.ManagedInstallPaths) {
	t.Helper()
	root := makePrivateTempDir(t)
	bin, agent := filepath.Join(root, "bin"), filepath.Join(root, "pi-agent")
	mkdirMode0700(t, bin)
	mkdirMode0700(t, agent)
	hostExe := filepath.Join(bin, "pi")
	writeExec0700(t, hostExe, []byte("#!/bin/sh\necho '1.8.0'\n"))
	for _, name := range []string{"evertrace", "evertrace-mcp", "evertrace-hook", "evertraced"} {
		writeExec0700(t, filepath.Join(bin, name), []byte("#!/bin/sh\nexit 0\n"))
	}
	return root, adapter.ManagedInstallPaths{
		DataRoot: filepath.Join(root, "data"), ConfigPath: filepath.Join(root, "evertrace", "config.toml"),
		HostExecutable: hostExe, HostConfigDir: agent,
		HookBinary: filepath.Join(bin, "evertrace-hook"), McpBinary: filepath.Join(bin, "evertrace-mcp"), DaemonBinary: filepath.Join(bin, "evertraced"),
	}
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
	for _, tc := range []struct{ env, want string }{
		{"", "/home/tester/.pi/agent"}, {"~/custom/pi-agent/", "/home/tester/custom/pi-agent"}, {"/var/lib/pi-agent", "/var/lib/pi-agent"},
	} {
		if got, err := pi.DefaultAgentDir("/home/tester", tc.env); err != nil || got != tc.want {
			t.Fatalf("DefaultAgentDir(%q) = (%q, %v), want %q", tc.env, got, err, tc.want)
		}
	}
	for _, bad := range []string{"relative/agent", "~/../escape"} {
		if _, err := pi.DefaultAgentDir("/home/tester", bad); err == nil {
			t.Errorf("expected error for env %q", bad)
		}
	}

	tmp := makePrivateTempDir(t)
	bin, realBin, agent := filepath.Join(tmp, "bin"), filepath.Join(tmp, "agent", "bin"), filepath.Join(tmp, "agent")
	mkdirMode0700(t, bin)
	mkdirMode0700(t, realBin)
	realPi := filepath.Join(realBin, "pi")
	writeExec0700(t, realPi, []byte("#!/bin/sh\necho '1.8.0'\n"))
	linkPi := filepath.Join(bin, "pi")
	if err := os.Symlink(realPi, linkPi); err != nil {
		t.Fatal(err)
	}

	a, ctx := pi.New(), context.Background()
	for _, candidate := range []string{realPi, linkPi, bin + "/./pi"} {
		if probe, err := a.ProbeHost(ctx, candidate, agent); err != nil || probe.HostKind != adapter.HostPi || probe.Version != "1.8.0" || !probe.HooksSupported || !probe.HooksEnabled {
			t.Fatalf("ProbeHost(%s) = (%+v, %v)", candidate, probe, err)
		}
	}

	codexBin, npmBin := filepath.Join(bin, "codex"), filepath.Join(bin, "npm")
	writeExec0700(t, codexBin, []byte("#!/bin/sh\necho 'codex-cli 0.154.0'\n"))
	writeExec0700(t, npmBin, []byte("#!/bin/sh\necho '10.8.2'\n"))
	for _, bad := range []string{realPi + "/.", codexBin, npmBin} {
		if _, err := a.ProbeHost(ctx, bad, agent); !errors.Is(err, adapter.ErrInstallInvalidType) {
			t.Fatalf("ProbeHost(%s) got %v, want ErrInstallInvalidType", bad, err)
		}
	}
}

func TestProbeHostResolvesVerifiedSiblingJSRuntimeWithoutPATH(t *testing.T) {
	tmp := makePrivateTempDir(t)
	nvmBin := filepath.Join(tmp, "nvm", "v22", "bin")
	pkgDist := filepath.Join(tmp, "nvm", "v22", "lib", "node_modules", "@acme", "pi", "dist")
	agent := filepath.Join(tmp, "agent")
	for _, d := range []string{filepath.Join(tmp, "nvm"), filepath.Join(tmp, "nvm", "v22"), nvmBin, filepath.Join(tmp, "nvm", "v22", "lib"), filepath.Join(tmp, "nvm", "v22", "lib", "node_modules"), filepath.Join(tmp, "nvm", "v22", "lib", "node_modules", "@acme"), filepath.Join(tmp, "nvm", "v22", "lib", "node_modules", "@acme", "pi"), pkgDist, agent} {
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
	if rt, ok := pi.ResolveVerifiedShebangRuntime(piLink, cliJS); !ok || rt != fakeNode {
		t.Fatalf("ResolveVerifiedShebangRuntime = (%q, %v), want %q", rt, ok, fakeNode)
	}
	if probe, err := pi.New().ProbeHost(context.Background(), piLink, agent); err != nil || probe.Version != "1.9.2" || probe.Capabilities["js_runtime"] != fakeNode {
		t.Fatalf("ProbeHost env node script = (%+v, %v)", probe, err)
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

func readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestNonDestructiveMCPInstallExposurePreservationAndUninstall(t *testing.T) {
	_, paths := makeInstallFixture(t)
	mcpPath := filepath.Join(paths.HostConfigDir, "mcp.json")
	extPath, err := pi.ManagedExtensionPath(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	initBytes, _ := json.MarshalIndent(map[string]any{
		"$schema": "https://pi.dev/schemas/mcp.schema.json", "autoEnableCodemode": true,
		"mcpServers": map[string]any{"github": map[string]any{"url": "https://mcp.example.com/github"}},
	}, "", "  ")
	writeFile0600(t, mcpPath, append(initBytes, '\n'))

	a := pi.New()
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	for _, p := range []string{mcpPath, extPath} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("stat %s = (%v, %v), want 0600", p, st, err)
		}
	}
	extBytes, _ := os.ReadFile(extPath)
	extMeta, err := hwpi.ParseManagedExtension(extBytes)
	wantSnap := filepath.Join(paths.DataRoot, wire.SnapshotRelPath)
	if err != nil || !strings.HasSuffix(wantSnap, "runtime/hook-runtime-v1.json") || extMeta.RuntimeSnapshot != wantSnap {
		t.Fatalf("ParseManagedExtension = (%+v, %v)", extMeta, err)
	}

	rawMCP, _ := os.ReadFile(mcpPath)
	parsed := readJSONMap(t, mcpPath)
	servers := parsed["mcpServers"].(map[string]any)
	et := servers["evertrace"].(map[string]any)
	if parsed["$schema"] != "https://pi.dev/schemas/mcp.schema.json" || parsed["autoEnableCodemode"] != true ||
		servers["github"].(map[string]any)["url"] != "https://mcp.example.com/github" ||
		et["exposure"] != "deferred" || et["description"] != pi.MCPServerDescription {
		t.Fatalf("unexpected mcp.json: %+v", parsed)
	}
	if details, err := pi.VerifyWiringDetailed(paths.DataRoot, paths.ConfigPath, mcpPath); err != nil ||
		details.CLI != paths.McpBinary || details.Hook != paths.HookBinary || details.HostExecutable != paths.HostExecutable ||
		details.Exposure != pi.ExposureDeferred || len(details.WiringHash) != 64 || !details.Targets.Verified {
		t.Fatalf("VerifyWiringDetailed = (%+v, %v)", details, err)
	}

	delete(et, "exposure")
	b, _ := json.MarshalIndent(parsed, "", "  ")
	writeFile0600(t, mcpPath, append(b, '\n'))
	if exp, err := pi.InspectMCPExposure(mcpPath); err != nil || exp != pi.ExposureCodemode {
		t.Fatalf("missing exposure = (%v, %v)", exp, err)
	}
	if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, mcpPath); err != nil {
		t.Fatalf("VerifyWiring codemode: %v", err)
	}
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
		t.Fatalf("reinstall codemode: %v", err)
	}
	afterCodemode := readJSONMap(t, mcpPath)
	afterET := afterCodemode["mcpServers"].(map[string]any)["evertrace"].(map[string]any)
	if _, hasExp := afterET["exposure"]; hasExp {
		t.Fatalf("reinstall must preserve absent exposure, got %+v", afterET)
	}

	afterET["toolExposure"] = map[string]any{"*": "hidden", "evertrace": "direct"}
	b, _ = json.MarshalIndent(afterCodemode, "", "  ")
	writeFile0600(t, mcpPath, append(b, '\n'))
	if exp, err := pi.InspectMCPExposure(mcpPath); err != nil || exp != pi.ExposureDirect {
		t.Fatalf("toolExposure.evertrace = (%v, %v), want ExposureDirect", exp, err)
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
		m["mcpServers"].(map[string]any)["evertrace"].(map[string]any)[tc.field] = tc.val
		mb, _ := json.MarshalIndent(m, "", "  ")
		writeFile0600(t, mcpPath, append(mb, '\n'))
		if exp, err := pi.InspectMCPExposure(mcpPath); err != nil || exp != tc.want {
			t.Fatalf("%s=%v: InspectMCPExposure = (%v, %v)", tc.field, tc.val, exp, err)
		}
		if _, err := a.VerifyWiring(paths.DataRoot, paths.ConfigPath, mcpPath); !errors.Is(err, adapter.ErrInstallInvalidType) {
			t.Fatalf("%s=%v: VerifyWiring got %v, want ErrInstallInvalidType", tc.field, tc.val, err)
		}
		if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
			t.Fatalf("%s=%v: reinstall failed: %v", tc.field, tc.val, err)
		}
		if readJSONMap(t, mcpPath)["mcpServers"].(map[string]any)["evertrace"].(map[string]any)[tc.field] != tc.val {
			t.Fatalf("%s=%v not preserved across reinstall", tc.field, tc.val)
		}
	}

	writeFile0600(t, mcpPath, rawMCP)
	if !a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, mcpPath) {
		t.Fatal("expected HasRemovableManagedWiring=true")
	}
	if err := applyPiInstallForTest(context.Background(), a, paths, true, nil); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	afterUninstall := readJSONMap(t, mcpPath)
	postServers := afterUninstall["mcpServers"].(map[string]any)
	if afterUninstall["$schema"] != "https://pi.dev/schemas/mcp.schema.json" ||
		postServers["evertrace"] != nil || postServers["github"].(map[string]any)["url"] != "https://mcp.example.com/github" ||
		a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, mcpPath) {
		t.Fatalf("unexpected post-uninstall state: %+v", afterUninstall)
	}
	if _, err := os.Stat(extPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed extension still exists after uninstall: %v", err)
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
		t.Fatalf("symlink mcp.json got %v, want ErrInstallInvalidType", err)
	}
	_ = os.Remove(mcpPath)

	writeFile0600(t, extPath, []byte("// user custom extension\nexport default function() {}\n"))
	for _, uninstall := range []bool{false, true} {
		if err := applyPiInstallForTest(context.Background(), a, paths, uninstall, nil); !errors.Is(err, adapter.ErrInstallInvalidType) {
			t.Fatalf("user extension (uninstall=%v) got %v, want ErrInstallInvalidType", uninstall, err)
		}
	}
	if _, err := os.Stat(extPath); err != nil {
		t.Fatalf("user extension disappeared: %v", err)
	}
	_ = os.Remove(extPath)

	original := []byte("{\n  \"mcpServers\": {\n    \"user\": {\"url\": \"https://u.test\"}\n  }\n}\n")
	writeFile0600(t, mcpPath, original)
	boom := errors.New("simulated systemd start failure")
	if err := applyPiInstallForTest(context.Background(), a, paths, false, func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}
	if restored, err := os.ReadFile(mcpPath); err != nil || string(restored) != string(original) {
		t.Fatalf("rollback mcp.json = (%q, %v)", restored, err)
	}
	if _, err := os.Stat(extPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback did not remove extension: %v", err)
	}
}

func TestInstallNormalizesDotSegmentExecutableAndRemovableWithoutBinaries(t *testing.T) {
	_, paths := makeInstallFixture(t)
	canonicalExe := paths.HostExecutable
	paths.HostExecutable = filepath.Dir(canonicalExe) + "/./pi"
	a := pi.New()
	if err := applyPiInstallForTest(context.Background(), a, paths, false, nil); err != nil {
		t.Fatalf("install with /./ executable failed: %v", err)
	}
	mcpPath := filepath.Join(paths.HostConfigDir, "mcp.json")
	if details, err := pi.VerifyWiringDetailed(paths.DataRoot, paths.ConfigPath, mcpPath); err != nil || details.HostExecutable != canonicalExe {
		t.Fatalf("VerifyWiringDetailed = (%+v, %v), want host %q", details, err, canonicalExe)
	}
	_ = os.Remove(paths.McpBinary)
	_ = os.Remove(paths.HookBinary)
	if !a.HasRemovableManagedWiring(paths.DataRoot, paths.ConfigPath, mcpPath) {
		t.Fatal("HasRemovableManagedWiring should remain true after binaries are deleted")
	}
}
