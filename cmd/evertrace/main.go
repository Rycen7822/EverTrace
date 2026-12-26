//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/cli"
	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/mcp"
	"evertrace/internal/migrate"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

func main() {
	// Keep stdout strictly free of background library logs across all CLI modes
	// (especially --mcp JSON-RPC stdio and JSON-emitting operational commands).
	log.SetOutput(io.Discard)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))

	os.Exit(run(context.Background(), os.Args[1:], newProductionDeps(os.Stdin, os.Stdout, os.Stderr)))
}

func run(ctx context.Context, args []string, deps cli.Deps) int {
	return cli.Run(ctx, args, deps)
}

// newProductionDeps wires all real EverTrace v2 CLI dependencies:
//   - MigrateRunner -> internal/migrate (read-only Rust v4-v8 -> Go v2)
//   - ExportRunner  -> UDS daemon export with offline internal/governance.OpsService
//     fallback retaining local result.Path in CLI mode
//   - MCPRunner     -> internal/mcp stdio server with SIGPIPE->EPIPE safety
//   - Built-in internal/cli modes -> all 3 host adapters (codex, pi, agy),
//     store, config, ipc, hostwire, systemd, companion version probe, buildinfo.Version
func newProductionDeps(stdin io.Reader, stdout, stderr io.Writer) cli.Deps {
	return newProductionDepsWithEnv(stdin, stdout, stderr, buildinfo.Version, os.LookupEnv)
}

func newProductionDepsWithEnv(
	stdin io.Reader,
	stdout, stderr io.Writer,
	buildVersion string,
	lookupEnv func(string) (string, bool),
) cli.Deps {
	if buildVersion == "" {
		buildVersion = buildinfo.Version
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	return cli.Deps{
		Stdin:          stdin,
		Stdout:         stdout,
		Stderr:         stderr,
		LookupEnv:      lookupEnv,
		Environ:        os.Environ,
		ExecutablePath: os.Executable,
		BuildVersion:   buildVersion,
		MigrateRunner:  runMigrateV2,
		ExportRunner:   newExportRunner(buildVersion, lookupEnv),
		MCPRunner:      newMCPRunner(buildVersion, lookupEnv),
	}
}

func runMigrateV2(ctx context.Context, opts cli.MigrateOptions, stdout, stderr io.Writer) error {
	sourceDir, err := absCleanPath(opts.SourceDir)
	if err != nil {
		return err
	}
	var targetDir string
	if opts.TargetDir != "" {
		targetDir, err = absCleanPath(opts.TargetDir)
		if err != nil {
			return err
		}
	}
	var reportJSONPath string
	if opts.ReportJSONPath != "" {
		reportJSONPath, err = absCleanPath(opts.ReportJSONPath)
		if err != nil {
			return err
		}
	}

	report, err := migrate.Migrate(ctx, migrate.MigrateOptions{
		SourceDataDir:      sourceDir,
		TargetDataDir:      targetDir,
		DryRun:             opts.DryRun,
		IncludeRawEvidence: opts.IncludeRawEvidence,
		ForceVitality:      opts.ForceVitality,
		ReportJSONPath:     reportJSONPath,
	})
	if err != nil {
		return err
	}

	return printMigrationReport(stdout, stderr, report, reportJSONPath)
}

func printMigrationReport(stdout, stderr io.Writer, r *migrate.MigrationReport, reportJSONPath string) error {
	mode := "live"
	if r.DryRun {
		mode = "dry_run"
	}
	target := r.TargetDataDir
	if target == "" {
		target = "none"
	}
	c := r.Counts

	var b strings.Builder
	fmt.Fprintf(&b, "migrate_v2=ok mode=%s source=%s target=%s\n", mode, r.SourceDataDir, target)
	fmt.Fprintf(
		&b,
		"legacy_store: application_id=%s user_version=%d schema_version=%d frontier=%d journal_fallback=%t\n",
		r.LegacyApplicationID,
		r.LegacyUserVersion,
		r.LegacySchemaVersion,
		r.LegacyFrontier,
		r.UsedJournalFallback,
	)
	fmt.Fprintf(
		&b,
		"source_zero_mutation_verified=%t source_evertrace_sha256=%s\n",
		r.SourceZeroMutationVerified,
		r.SourceEvertraceSHA256After,
	)
	fmt.Fprintf(&b, "atoms: active=%d current=%d total=%d\n", c.AtomsActive, c.AtomsCurrent, c.AtomsTotal)
	fmt.Fprintf(&b, "procedures: current=%d total=%d\n", c.ProceduresCurrent, c.ProceduresTotal)
	fmt.Fprintf(
		&b,
		"proposals: distinct=%d accepted=%d pending=%d (atom=%d procedure=%d) deferred=%d rejected=%d suppression_keys=%d\n",
		c.ProposalsDistinct,
		c.ProposalsAccepted,
		c.ProposalsPending,
		c.ProposalsPendingAtom,
		c.ProposalsPendingProcedure,
		c.ProposalsDeferred,
		c.ProposalsRejected,
		c.RejectedSuppressionKeysComputed,
	)
	fmt.Fprintf(
		&b,
		"episodes: closed=%d current=%d total=%d\n",
		c.WorkEpisodesClosed,
		c.WorkEpisodesCurrent,
		c.WorkEpisodesTotal,
	)
	fmt.Fprintf(
		&b,
		"semantic_digests=%d derivation_runs_succeeded=%d\n",
		c.SemanticDigests,
		c.DerivationRunsSucceeded,
	)
	fmt.Fprintf(
		&b,
		"workspace: repositories=%d worktrees=%d worktree_snapshots=%d worktree_transitions=%d tasks=%d workstreams=%d sessions=%d source_watermarks=%d\n",
		c.Repositories,
		c.Worktrees,
		c.WorktreeSnapshots,
		c.WorktreeTransitions,
		c.Tasks,
		c.Workstreams,
		c.Sessions,
		c.SourceWatermarks,
	)
	fmt.Fprintf(&b, "relations=%d source_records=%d\n", c.Relations, c.SourceRecords)
	fmt.Fprintf(
		&b,
		"vitality: present=%t migrated=%t memory_vitality=%d proposal_audits=%d deep_dream_negative_pairs=%d\n",
		c.VitalityPresent,
		c.VitalityMigrated,
		c.MemoryVitality,
		c.ProposalAudits,
		c.DeepDreamNegativePairs,
	)
	fmt.Fprintf(
		&b,
		"skipped: scenarios=%d wiki_pages=%d failed_derivation_runs=%d raw_evidence_rows=%d journal_events=%d\n",
		c.SkippedScenarios,
		c.SkippedWikiPages,
		c.SkippedFailedDerivationRuns,
		c.SkippedRawEvidenceRows,
		c.SkippedJournalEvents,
	)
	fmt.Fprintf(
		&b,
		"verification: search_docs=%d search_fts_docsize=%d fts_parity_ok=%t integrity_check=%s foreign_key_violations=%d\n",
		c.SearchDocs,
		c.SearchFTSDocsize,
		c.FTSParityOK,
		c.IntegrityCheck,
		c.ForeignKeyViolations,
	)
	if len(r.CopiedFiles) > 0 {
		fmt.Fprintf(&b, "copied_files=%s\n", strings.Join(r.CopiedFiles, ","))
	}
	if reportJSONPath != "" {
		fmt.Fprintf(&b, "report_json=%s\n", reportJSONPath)
	}
	fmt.Fprintf(&b, "duration_ms=%d\n", r.DurationMS)

	if _, err := io.WriteString(stdout, b.String()); err != nil {
		return err
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(stderr, "evertrace: warning: %s\n", w)
	}
	return nil
}

func newExportRunner(buildVersion string, lookupEnv func(string) (string, bool)) cli.ExportRunner {
	return func(ctx context.Context, req cli.ExportRequest, stdout, _ io.Writer) error {
		sels := make(codec.NonNilSlice[ipc.HumanExportSelection], len(req.Refs))
		for i, ref := range req.Refs {
			sels[i] = ipc.HumanExportSelection{ObjectRef: ref}
		}
		govReq := &ipc.HumanGovernanceRequest{
			Operation:  ipc.HumanGovernanceExport,
			Selections: sels,
		}
		if !govReq.Validate() {
			return errors.New("invalid export selection")
		}

		// Online daemon path first: respects running single-writer daemon via UDS.
		client, dialErr := ipc.Connect(ctx, req.SocketPath, buildVersion, ipc.ClientCLI, 35*time.Second)
		if dialErr == nil {
			defer client.Close()
			resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind:            ipc.CommandHumanGovernance,
				HumanGovernance: govReq,
			})
			if err != nil {
				return fmt.Errorf("export outcome unknown; inspect %s before retrying: %w", filepath.Join(req.DataDir, "exports"), err)
			}
			if resp.Kind != ipc.ResponseHumanGovernance ||
				resp.HumanGovernance == nil ||
				resp.HumanGovernance.Kind != ipc.HumanGovRespExport ||
				resp.HumanGovernance.Export == nil {
				return errors.New("export outcome unknown; inspect exports before retrying")
			}
			return writeExportResult(stdout, resp.HumanGovernance.Export)
		}

		// Offline fallback via internal/governance.OpsService ONLY when no daemon is
		// listening on the socket AND a native SQLite store already exists at DataDir.
		if !isDaemonUnavailableDialErr(dialErr) {
			return dialErr
		}
		dbPath := filepath.Join(req.DataDir, "store", "evertrace.sqlite")
		if _, statErr := os.Lstat(dbPath); statErr != nil {
			return dialErr
		}

		eff, _, err := cli.LoadEffectiveConfig(req.ConfigPath, lookupEnv)
		if err != nil {
			return err
		}
		st, err := store.OpenWriter(req.DataDir)
		if err != nil {
			return err
		}
		svc, err := governance.NewOpsService(st, governance.OpsServiceOptions{
			Config:        eff,
			ReadAuthority: retainedReadAuthority(lookupEnv),
		})
		if err != nil {
			_ = st.Close()
			return err
		}

		// CLI mode explicitly passes redactPath=false so result.Path retains the
		// local published export directory path.
		res := svc.Export(ctx, []ipc.HumanExportSelection(sels), false)
		closeErr := st.Close()
		if err := writeExportResult(stdout, res); err != nil {
			return err
		}
		return closeErr
	}
}

func writeExportResult(stdout io.Writer, res *ipc.HumanExportResult) error {
	raw, err := codec.MarshalCanonical(*res)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "%s\n", raw); err != nil {
		return err
	}
	if res.Status == ipc.HumanExportPublished {
		return nil
	}
	return errors.New("export did not report durable publication; inspect the reported result before retrying")
}

func isDaemonUnavailableDialErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ECONNREFUSED)
}

func retainedReadAuthority(lookupEnv func(string) (string, bool)) *repo.ReadAuthority {
	if lookupEnv == nil {
		return repo.NewRetainedAuthorityFromEnv()
	}
	get := func(k string) string {
		v, _ := lookupEnv(k)
		return v
	}
	validAbs := func(p string) string {
		if p == "" {
			return ""
		}
		if _, err := security.ValidateLexicalAbsolutePath(p); err != nil {
			return ""
		}
		return p
	}

	home := get("HOME")
	codexDir := get("CODEX_HOME")
	if codexDir == "" && home != "" {
		codexDir = filepath.Join(home, ".codex")
	}
	codexDir = validAbs(codexDir)

	piDir := get("PI_CODING_AGENT_DIR")
	if piDir == "" && home != "" {
		piDir = filepath.Join(home, ".pi", "agent")
	}
	piDir = validAbs(piDir)

	agyBase := get("EVERTRACE_AGY_HOME")
	if agyBase == "" && home != "" {
		agyBase = filepath.Join(home, ".gemini")
	}
	agyDir := ""
	if agyBase != "" {
		agyDir = validAbs(filepath.Join(agyBase, "config"))
	}
	return repo.NewCurrentConfigAuthority(codexDir, piDir, agyDir)
}

func newMCPRunner(buildVersion string, lookupEnv func(string) (string, bool)) cli.MCPRunner {
	return func(ctx context.Context, configPath string, _ *cli.HostLocator, stdin io.Reader, stdout, _ io.Writer) error {
		// Convert broken stdout pipe into EPIPE errors only for --mcp (never
		// leaking SIG_IGN across syscall.Exec in --daemon mode), so deferred UDS
		// cleanup runs and McpReturned is never sent after a failed stdout flush.
		signal.Ignore(syscall.SIGPIPE)

		eff, _, err := cli.LoadEffectiveConfig(configPath, lookupEnv)
		if err != nil {
			return err
		}
		home, _ := lookupEnv("HOME")
		dataDir, err := config.ResolveDataDirWithEnv(eff.Config().Runtime.DataDir, home, lookupEnv)
		if err != nil {
			return err
		}
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		srv := mcp.NewServer(mcp.Options{
			SocketPath:   filepath.Join(dataDir, ipc.SocketRelPath),
			ClientCwd:    cwd,
			BuildVersion: buildVersion,
			FrameTimeout: mcp.FrameTimeout,
		})
		defer srv.Close()
		return srv.Serve(ctx, stdin, stdout)
	}
}

func absCleanPath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}
