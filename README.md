# EverTrace

Local-first memory for coding and research agents. Current host adapters target Codex, Pi, and Antigravity (AGY).

English | [简体中文](README.zh-CN.md)

EverTrace retains permitted activity as traceable evidence, produces background summaries, and makes earlier decisions, mistakes and methods available to later sessions. Basic memory does not require the foreground agent to maintain a separate memory file or call a write tool after every task.

**Status: source-build preview for controlled local trials, not a fully validated turnkey release.** The local implementation has automated test coverage; compatibility with your actual host and the quality of your chosen model must still be checked.

The current source is a pure-Go (`CGO_ENABLED=0`) implementation using embedded SQLite (`evertrace.sqlite` with FTS5 lexical search, in-process SQ8 quantized vector search, and unified vitality/recovery tables) with a single daemon writer and an embedded local WebUI served on demand by `evertraced` / `evertrace --web`.

Use the four-program package below and the guarded maintenance commands; do not manually edit live database files.

## What it does

- Capture supported host events and import permitted session records into local storage.
- Produce source-backed summaries with a configured background LLM.
- Independently propose and review reusable methods; expose eligible unaccepted methods as explicitly unverified references.
- Read memory through an MCP tool; inspect evidence, proposals and system state in the local WebUI or CLI.
- Apply repository/worktree scope, source permissions, secret protection and deletion checks.
- Provide backup, restore, export and guarded recovery operations.

Local-first does **not** mean network-free when LLM processing is enabled. Selected protected source content is sent to your configured provider. Start with the LLM-off example if you want to inspect the local setup first.

## Documentation

The guides are bilingual; command blocks are shared between Chinese and English explanations.

| Guide | Contents |
|---|---|
| [Getting started](docs/getting-started.md) | Requirements, build, first launch, host integration |
| [Configuration](docs/configuration.md) | Paths, model credentials, budgets, reload |
| [Usage](docs/usage.md) | Memory workflow, local WebUI, MCP, CLI, session import |
| [Operations and privacy](docs/operations.md) | Data handling, backup, restore, upgrade, uninstall |
| [Troubleshooting](docs/troubleshooting.md) | Missing memory, disabled gates, service and build failures |
| [Architecture and limitations](docs/architecture.md) | Component responsibilities and actual capability boundaries |
| [Development](docs/development.md) | Builds, boundary checks, testing and contribution guidance |

## Quick start

The current implementation targets Linux, including suitable WSL2 Linux environments. Native build prerequisites and systemd caveats are in [Getting started](docs/getting-started.md).

From the repository root (Go 1.27+):

```sh
make build
./bin/evertrace --help
./bin/evertrace --config docs/examples/evertrace.local.toml --config-check
```

Copy the [LLM-off trial configuration](docs/examples/evertrace.local.toml) to your own configuration directory before starting a daemon. Do not overwrite an existing configuration. That example uses a separate trial data directory.

```sh
umask 077
mkdir -p "$HOME/.evertrace"
cp -n docs/examples/evertrace.local.toml "$HOME/.evertrace/config.toml"
./bin/evertrace --config "$HOME/.evertrace/config.toml" --config-show
```

Check that LLM processing is disabled; an existing file was not replaced. Then start the daemon:

```sh
./bin/evertrace --config "$HOME/.evertrace/config.toml" --daemon
```

In a second terminal, run `./bin/evertrace --config "$HOME/.evertrace/config.toml" --doctor` or `./bin/evertrace --config "$HOME/.evertrace/config.toml" --web`.

Follow the [host setup and first-memory walkthrough](docs/getting-started.md) for the full workflow.

### Web architecture

The local WebUI is built into `evertraced` using Go `net/http` and `embed.FS` templates/static assets (`app/web`), with no separate Python runtime or external web package to assemble. The HTTP listener is **lease-gated**: it only binds loopback on demand when `evertrace --web` acquires a lease, and automatically closes the port when `--web` exits.

### Installation package

`make build` produces four zero-CGO statically linked ELF executables in `bin/`:

| Program | Purpose |
|---|---|
| `evertrace` | General CLI, diagnostics, administration, `--migrate-v2`, and `--web` launcher; also provides `--mcp`. |
| `evertrace-mcp` | Dedicated zero-DB stdio MCP transport used by managed host wiring; accepts `--mcp` only. |
| `evertraced` | Daemon, sole SQLite writer, background pipeline scheduler, and on-demand WebUI host. |
| `evertrace-hook` | Synchronous, zero-DB host capture and recovery-barrier entry point. |

Keep **all four** from the same build in the same directory; installation and candidate-package checks require every executable. The thin transports (`evertrace-mcp`, `evertrace-hook`) are isolated from SQLite and `net/http` (enforced by `make check-deps`).

For a **first installation only**, use a stable user-owned directory that is not already an installed package:

```sh
mkdir -p "$HOME/.evertrace/bin"
install -m 755 bin/evertrace bin/evertrace-mcp \
  bin/evertraced bin/evertrace-hook "$HOME/.evertrace/bin/"
```

This only copies programs; it does not configure the host or start a service.

Do not overwrite binaries in an existing installation: use the [guarded upgrade workflow](docs/operations.md).

Do not run the EverTrace installer as root.

Installation changes managed host configuration and may enable a user service; it is a separate, explicit step
(including `--install --host agy` for Antigravity, which installs a standalone native plugin under
`~/.gemini/config/plugins/evertrace/` without editing `config.json`; see [Getting started](docs/getting-started.md)).

## What “available” does and does not mean

Background summaries are useful memory in their own right. Method proposals are separate: a proposal returned as evidence is not an accepted instruction, a proven effective method, or permission to execute anything.

- Enabling an LLM is necessary for new LLM-generated summaries and method suggestions; it is not necessary for all local storage and read operations.
- Ordinary source-backed reads do not require modifying host source code. Trust and source access still apply.
- Without a read request, proactive delivery is not guaranteed.
- Capture completeness, recovery qualification, active recall, strong cross-source normalization and project-policy authority have independent host gates. Installation or one successful probe does not enable all of them.
- **Complete AutoFull qualification and initial automatic acceptance are not delivered.** Full-auto procedure publication is not yet operational.
- General experiment-result verification has service-level implementation, not a verified autonomous path for every normal tool result.
- Real authenticated-host acceptance, model quality, natural method effectiveness and advanced retrieval-quality evaluation are not established by the local test suite.

Use a non-sensitive test project first. Do not treat recovery bundles as your only backup or model-generated memory as authoritative policy. See [limitations](docs/architecture.md) and [privacy precautions](docs/operations.md).

## Development and repository layout

- `cmd/` — thin entrypoints for the four executables (`evertrace`, `evertraced`, `evertrace-mcp`, `evertrace-hook`).
- `core/` — zero-external-layer foundations (`buildinfo`, `canonical`, `codec`, `config`, `model`, `security`).
- `edge/` — zero-DB, zero-HTTP thin edge (`jsonscan`, `semver`, `shelllex`, `wire/{agy,codex,pi}`, `ipc`, `hook`, `mcpstdio`).
- `storage/` — SQLite wrapper, single-writer store, SQ8 vector index, and offline migrator (`sqlite`, `store`, `vector`, `migrate`).
- `hosts/` — host adapters, Git identity/trust, ingestion, importing, and recovery barrier (`repo`, `adapter/{agy,codex,pi}`, `ingest`, `importer`, `recovery`).
- `memory/` — LLM client, 5-stage derivation pipeline, forgetting, procedures, recall, and hybrid search (`llm`, `pipeline/{segment,synthesis,extract,distill,dream,textguard}`, `forgetting`, `procedure`, `recall`, `search`).
- `app/` — application services, daemon, embedded WebUI, and CLI (`governance`, `ops`, `mcp`, `scheduler`, `web`, `daemon`, `cli`).
- `tests/` — shared `testkit` harness plus smoke, e2e, fuzz, integration, and stress suites.
- `config/` — full configuration example; `packaging/` — managed integration templates; `fixtures/` — test inputs & golden parity vectors; `docs/` — public user and contributor guides.

Local design archives under `docs/baseline/`, orchestration records under `.work/`, and agent instruction/state files are intentionally ignored. Do not force-add private notes, model credentials or runtime data.

See [Development](docs/development.md) for build/test commands and boundary checks. Report reproducible failures with the commit, platform, command and sanitized error; never attach raw session archives or credentials.
