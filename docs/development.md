# 开发与验证 / Development and verification

[文档目录 / Documentation](README.md) · [架构 / Architecture](architecture.md)

## 环境与源码入口 / Environment and source map

Rust 精确固定为 `1.97.1`，workspace edition 为 2024；不要用浮动 stable 或依赖的最低 Rust 版本替代。保留 Cargo.lock，正常 build/check/test 使用 `--locked`。构建依赖见[安装指南](getting-started.md)。

Rust is pinned to `1.97.1`, with workspace edition 2024. Do not substitute floating stable or a dependency's MSRV. Preserve Cargo.lock and use `--locked` for builds/checks/tests. See [build prerequisites](getting-started.md).

源码按[架构职责](architecture.md)分包。修改前读调用链和消费者，在原 owner 中修根因。保持代码精简可读，单行不超过 150 字符。

Follow the caller and consumer, then fix the root cause in its existing owner. Keep code readable and lines within 150 characters.

## 独立 Web 工程（迁移中） / Independent Web component (migration)

`webui/` 是独立 Python 3.12+ 管理应用后端，负责页面读模型、HTTP/session、模板和窄 UDS 客户端，HTML/CSS/字体及必要 JavaScript 外置。Rust 保留正常 Agent 内核、领域资格、配置权威、权限/来源/删除门和单 writer；Python 不直开数据库/CAS，不加载 Engine/Store FFI。

The independent Python component owns management read models, HTTP/session, templates and a narrow UDS client. Rust retains the normal Agent core and data/command authority. Python does not open native storage or load Engine/Store FFI.

Web 修改不应要求 Cargo。可在 Conda `test` 中构建 wheel，例如：

```sh
conda run -n test uv build --project webui --wheel --out-dir .work/build/webui-wheel
```

依赖使用 `webui/uv.lock`。构建后按下一步显式组装组件。仓库 Python/uv/pytest 使用 Conda `test`，产品运行不依赖 Conda。

Web edits do not require Cargo. Build in Conda `test`, then assemble the component using its dependency lock. The product itself does not require Conda.

可选组件初次组装（路径为占位参数，目标包需已有同版本 `bin/evertrace` 与 `bin/evertraced`）：

```sh
conda run --no-capture-output -n test python -B webui/assemble.py \
  --bin-dir /absolute/package/bin --python /absolute/python3.12 \
  --wheel /absolute/evertrace_web-0.0.0-py3-none-any.whl
```

开发时用 `--editable` 替代 `--wheel ...`，指向本仓 `webui/` 源码。已存在的组件拒绝覆盖，不应对运行中或真实用户包直接重装；正式用户安装仍是单独授权步骤。

环境位于 `<package>/webui/`，Rust 仅在 `--web` 用该环境的 `bin/python -I bin/evertrace-web`，不执行 shell，不查 PATH；pipe 传已解析上下文后 exec，改源码/模板后单独重启 Web。

指定的基础 Python 3.12+ 必须继续存在；这不是跨机器自包含 Python 分发包。只有显式组装调用 uv/锁定依赖安装，核心/Host 安装与运行入口不调用本工具。

Initial optional assembly above requires matching native binaries and an explicit Python 3.12+ base.

Use `--editable` for source development. Existing environments are not overwritten; this is not authorization to install/reconfigure a live user package. The base Python remains an explicit runtime prerequisite, not a Conda or self-contained/relocatable-Python claim.

Runtime uses only the package's fixed isolated interpreter/managed entry, without shell, PATH search or dependency installation.

仅显式 `--web` 启动一个前台 worker，无 reload/watch/preload；普通 Rust 入口不探测/导入 Web。以未启动、等量真实工作和退出回收三态分别计入 Rust、Python、浏览器的进程/PSS/CPU，不能按二进制大小猜内存。

现有检查覆盖组件组装、只读页面、会话期限、隐藏暂停、断连及兼容重启。来源和独立工作范围有私有 Native/Hook、CLI、浏览器验证。普通宿主、完整负载与长时资源验收仍待完成；逐次结果记在实施笔记，不放本指南。

Only explicit `--web` starts a worker, without reload/watch/preload. Measure Rust, Python and browser processes/PSS/CPU before, during equal completed work and after exit.

Checks cover assembly, read paths, sessions and restart. Private source controls are available; ordinary Host, full-workload and long-run resource acceptance remain pending.

临时互通、浏览器与内存探针留在 `.work/`，不复制进永久 suite。迁移时保留原检查所保护的安全/恢复义务，不为临时探针保留旧 Web fallback；永久测试只保护已接受且值得长期维护的行为。

## 构建与资源 / Build and resource controls

初次构建、链接和集成测试可能较耗内存。一个终端启动一个 Cargo；不要同时让多个 agent 构建。以下环境变量仅影响本次命令/当前 shell，不改永久系统配置：

Initial compilation, linking and integration tests can be expensive. Run one Cargo process group at a time, including across agents. These variables affect the command/current shell rather than permanent system configuration:

```sh
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
export RUST_TEST_THREADS=1
cargo +1.97.1 build --locked -p evertrace-cli -p evertraced -p evertrace-hook
```

单 job 不限制单次链接的内存，也不禁止测试内部创建线程/子进程。有用户 systemd 且资源充足时，可在 transient scope 中明确限制一条命令，例如下列**示例上限**；它不是最低配置要求，也不应该原样套用到只有少量 RAM 的机器：

One job does not cap linker memory or prevent internal test threads/children. With user systemd and enough resources, a transient scope can bound a command. The following **example limits** are not minimum requirements and should not be copied to a small-RAM machine without adjustment:

```sh
systemd-run --user --scope -p CPUQuota=400% -p MemoryHigh=12G -p MemoryMax=16G -p MemorySwapMax=4G nice -n 10 env CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=1 cargo +1.97.1 check --locked --workspace --all-targets
```

预留操作系统和其他任务的资源；碰到 OOM、exit 137 或 WSL 崩溃，先检查实测原因，不自动提高限额。CPU quota 是 CPU 时间配额，不是限制只能创建四个线程。命令 RSS 不代表整个进程组的峰值。无 systemd 时可保留串行策略并使用环境已有的资源约束，不为了跑检查随意改 WSL 全局设置。

Leave headroom for the OS and other work. Investigate OOM/exit 137/WSL crashes before raising limits. CPU quota limits CPU time, not thread count.

A command's RSS is not necessarily the process group's peak. Without systemd, retain serial execution and available platform controls; do not casually change global WSL settings.

## 最小充分验证 / Proportionate verification

先跑最近的现有测试；文档改动先核对命令、配置和链接，不需要重新跑完整数据库压测。下面是不同范围的示例，不是每次修改都必须全部执行的清单：

Run the closest existing tests first. For documentation, check commands/configuration/links rather than rerunning storage stress tests. These are examples at different scopes, not a mandatory checklist for every edit:

```sh
cargo +1.97.1 fmt --all -- --check
cargo +1.97.1 check --locked -p evertrace-domain --all-targets
cargo +1.97.1 test --locked -p evertrace-testkit --test s01_domain_config
```

跨组件变更或交付前需要更广验证时，串行执行： / For cross-component changes or wider delivery checks, run sequentially:

```sh
CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 cargo +1.97.1 check --locked --workspace --all-targets
CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 cargo +1.97.1 clippy --locked --workspace --all-targets --all-features -- -D warnings
CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=1 cargo +1.97.1 test --locked --workspace --all-targets --all-features
```

测试中的故障注入可能刻意启动失败的子进程，包括损坏存储 manifest 的负例。应同时检查父测试结果、完整 suite 和 Cargo 最终退出码；不能因为历史上某条 FAILED 是预期，就忽略新失败。

Fault-injection tests may deliberately launch failing children, including corrupted store-manifest cases. Inspect the parent assertion, complete suite and Cargo exit status. A previously expected FAILED line does not make a new failure acceptable.

运行 ignored 测试前，先准备其列明的输入，包括要求的旧 Hook 二进制。验收 collector 消费已有证据，不属于普通构建步骤。

Run ignored tests only after preparing their stated inputs, including any required old Hook binary. The acceptance collector reads existing evidence and is separate from normal builds.

## 缓存与运行数据 / Caches versus runtime data

```sh
du -sh target
df -h .
```

只有确认没有 Cargo/测试在用、且服务不引用该 target 中的二进制时，才考虑在当前 checkout 执行 `cargo +1.97.1 clean`。它会删除构建产物，下一次需要重建；不要为省空间删除正在使用的二进制，也不要删用户 data root、备份或 CAS 来清“编译缓存”。不要为相同验证复制多份大型 target。

Only consider `cargo +1.97.1 clean` in this checkout after confirming no builds/tests use it and no installed service points into it. It removes build artifacts and requires rebuilding. Runtime data, backups and CAS are not compiler caches. Avoid duplicate large targets for the same verification.

## 文档、隐私与提交 / Documentation, privacy and changes

公开入口是 `README.md`（英文）、`README.zh-CN.md`（中文）和 `docs/` 使用指南。中英文的能力边界与示例必须一致；长文档分段编辑，不写逐轮开发流水账。

Public entry points are the English and Chinese READMEs and `docs/` guides. Keep capabilities/examples consistent across languages; edit long documents in coherent sections rather than adding development journals.

`docs/baseline/` 保存本地私有设计归档，`.work/` 保存开发记录；二者与 AGENTS/状态文件被忽略，不是 clone 后运行的依赖。维护者的私有规范发布工具不属于公共构建前提；设计归档移动不应靠在公开目录创建影子副本或软链接来掩盖。

`docs/baseline/` contains private design archives and `.work/` development records. These and agent/state files are ignored, not clone-time runtime dependencies. Private design-publishing tools are not public build prerequisites; do not hide archive relocations with duplicate trees or symlinks.

若维护者需要执行仓库的 Python 工具，使用 `conda run -n test ...`；普通用户启动程序不需要创建 Conda 环境。提交前查看实际 diff 和 staged 路径，不强制添加 baseline、凭据、运行数据或个人笔记。保留他人未提交修改，不为了“干净”回滚无关文件。

Maintainers running Python repository tools use `conda run -n test ...`; users running binaries do not need Conda. Review the actual diff and staging before committing. Do not force-add private archives, credentials, runtime data or notes, and preserve unrelated work.

优先复用最近的现有检查。一次性探针放 `.work`；长期需要保护的行为才增加永久测试。交付时分开列出修改、验证、commit/push 与发布状态。

Reuse the closest existing checks. Keep one-off probes under `.work`; add permanent tests only for continuing behavior that needs protection.

Report local changes, verification, commit/push and release separately.
