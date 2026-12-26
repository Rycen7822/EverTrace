//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"evertrace/internal/buildinfo"
	"evertrace/internal/cli"
	"evertrace/internal/migrate"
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
//   - Built-in internal/cli modes -> online+offline export, MCP stdio with
//     SIGPIPE->EPIPE safety, all 3 host adapters (codex, pi, agy), store,
//     config, ipc, hostwire, systemd, companion version probe, buildinfo.Version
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
	}
}

func runMigrateV2(ctx context.Context, opts cli.MigrateOptions, stdout, stderr io.Writer) error {
	sourceDir, err := filepath.Abs(opts.SourceDir)
	if err != nil {
		return err
	}
	var targetDir string
	if opts.TargetDir != "" {
		targetDir, err = filepath.Abs(opts.TargetDir)
		if err != nil {
			return err
		}
	}
	var reportJSONPath string
	if opts.ReportJSONPath != "" {
		reportJSONPath, err = filepath.Abs(opts.ReportJSONPath)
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
