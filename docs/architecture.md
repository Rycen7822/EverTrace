# 架构与能力边界 / Architecture and capability boundaries

[文档目录 / Documentation](README.md) · [使用 / Usage](usage.md) · [开发 / Development](development.md)

本文说明当前纯 Go 分层架构的组件划分、依赖边界、数据流与能力限制。

This document describes the current pure-Go layered architecture, dependency boundaries, data flow, and capability limits.

## 数据流 / Data flow

```text
Supported host events / permitted session records
              |
   edge/ (hook, wire, mcpstdio, ipc — zero-DB, zero-HTTP)
              |
   hosts/ (adapters, repo trust, ingest, importer, recovery)
              |
   storage/ (authoritative SQLite evertrace.sqlite + SQ8 vectors)
              |
   memory/ (llm, 5-stage pipeline, forgetting, procedure, recall, search)
              |
   app/ (governance, ops, mcp, scheduler, embedded web, daemon, cli)
```

`evertrace-hook` 与 `evertrace-mcp` 以及整个 `edge/` 层是同步、零数据库、零 HTTP 的瘦边缘层：不打开 SQLite，不导入 `storage/`、`hosts/`、`memory/` 或 `app/`。`evertraced` 作为唯一写者，负责摄入、后台记忆推导、权限与删除门控、检索、恢复、治理与按需 WebUI 服务。

`evertrace-hook`, `evertrace-mcp`, and the entire `edge/` layer are strictly zero-DB and zero-HTTP. `evertraced` is the sole SQLite writer and owns ingestion, background derivation, authorization/deletion gates, search, recovery, governance, and the lease-gated local WebUI.

后台模型调用统一走 `memory/llm`，显式支持 Chat Completions、Responses、Messages 以及可选的远程/本地 Embedding 与 Rerank 端点，共用 HTTP 客户端、并发信号量、配额账本、断路器与严格 JSON 校验。

## 分层目录与职责 / Layered layout and responsibilities

### 薄入口 / Entrypoints (`cmd/`)

| Package | 职责 / Responsibility |
|---|---|
| `cmd/evertrace` | 统一 CLI、诊断、安装/卸载、离线恢复、`--migrate-v2`、`--web` 与 `--mcp` 入口。 |
| `cmd/evertraced` | 常驻 daemon 入口、信号处理、UDS 服务与按需 WebUI 托管。 |
| `cmd/evertrace-mcp` | 专用零数据库 stdio MCP 传输入口（委托 `edge/mcpstdio`）。 |
| `cmd/evertrace-hook` | 同步零数据库 Hook 入口（委托 `edge/hook`）。 |

### 6 层领域目录 / Six domain layers

| Layer | Directory | Packages | 职责 / Responsibility |
|---|---|---|---|
| Layer 0 | `core/` | `buildinfo`, `canonical`, `codec`, `config`, `model`, `security` | 零外部层依赖的基础包：版本、ETC1 规范编码、严格编解码、领域实体、配置校验与热重载、受限 FD 文件操作/脱敏/设备密钥。 |
| Layer 1a | `edge/` | `jsonscan`, `semver`, `shelllex`, `wire/{agy,codex,pi}`, `ipc`, `hook`, `mcpstdio` | 零-SQLite / 零-HTTP 瘦边缘层：通用解析器、宿主线协议与 `ETRUN001` 运行快照、UDS 帧协议、Hook 运行时、MCP stdio 代理。 |
| Layer 1b | `storage/` | `sqlite`, `store`, `vector`, `migrate` | 零-CGO 只读连接池与语句封装、单写者 SQLite 权威存储（`schema.sql`、FTS5、备份/恢复/遗忘/清库）、SQ8 向量索引、v1→v2 迁移器。 |
| Layer 2a | `hosts/` | `repo`, `adapter/{agy,codex,pi}`, `ingest`, `importer`, `recovery` | Git 仓库身份与宿主信任、三宿主适配器（安装/清单/解析）、确认前缀批量摄入、目录与并发导入、破坏性操作恢复屏障（与 `memory/` 互不依赖）。 |
| Layer 2b | `memory/` | `llm`, `pipeline/{segment,synthesis,extract,distill,dream,textguard}`, `forgetting`, `procedure`, `recall`, `search` | LLM/Embedding/Rerank 客户端与断路器、五阶段后台记忆推导流水线（切分→摘要→抽取→方法蒸馏→AutoDream）、机械遗忘、方法路由、主动召回与混合检索。 |
| Layer 3 | `app/` | `governance`, `ops`, `mcp`, `scheduler`, `web`, `daemon`, `cli` | 提案与人工审核（`governance`）、诊断/维护/预览/导出/人类检索（`ops`，与 `governance` 互不依赖）、Daemon 侧 MCP 服务、后台调度、内嵌 WebUI、Daemon 装配与 CLI。 |

依赖边界由 `make check-deps` 与 [hook_dep_boundary_test.go](../tests/e2e/hook_dep_boundary_test.go) 强制校验：`cmd/evertrace-hook`、`cmd/evertrace-mcp` 与整个 `edge/...` 不得传递依赖 SQLite、`net/http` 或 `storage/`/`hosts/`/`memory/`/`app/`；`edge/wire/*` 各宿主子包之间禁止跨宿主导入。

## Web 呈现边界 / Web presentation boundary

`evertrace --web` 通过受保护 UDS 向 `evertraced` 申请 WebUI 租约，由 `evertraced` 内嵌的 `app/web`（Go `net/http` + `embed.FS` 模板与静态资源）仅在本机回环地址提供服务。未启动 `--web` 时不监听 HTTP 端口；`--web` 退出后自动回收端口并停止监听。所有页面读取与操作复用同一套权限、信任、来源与删除门控。

## 持久化与身份 / Persistence and identity

`evertrace.sqlite`（定义于 [schema.sql](../storage/store/schema.sql)）是唯一权威存储，由单 writer 维护 45 张常规表、1 张 `search_fts` FTS5 虚表与 97 个二级索引，统一涵盖对象修订、关系、来源索引、检索投影、SQ8 向量、活力记录、恢复包与治理审计。客户端统一经 daemon 访问，无需外部数据库服务。

Task、Workstream、Atom 等使用 UUIDv7，来源记录按各自的来源身份规则生成 ID。状态通过不可变 revision 推进并保留历史。

## 记忆、方法与权限 / Memory, methods and authority

来源摘要保存决策、经验、待办和结果，是有价值的记忆，不要求先变成正式 Atom/Procedure。方法提议独立生成，后续根据新的相关来源复核；LLM 不能直接自授发布、删除或策略权限。

区分这些结论： / Keep these conclusions separate:

- “已返回”只证明内容经实际出口送达，不证明 agent 采用。 / Returned content is not proof of adoption.
- 行为相似、时间接近或任务成功，不单独证明某个方法导致成功。 / Similar actions, timing or task success do not alone establish causal method effectiveness.
- 未接受的方法作为 evidence 参考，不是正式 APPLY，也不进入成功计数。 / Unaccepted references are not formal APPLY or success counts.
- 原始记录、README、注释、普通指令文件和检索正文不能自授长期规范性权限。 / Source text and retrieved content cannot grant themselves long-term policy authority.
- 删除、撤销、当前版本、信任和 scope 在读取时仍生效；旧摘要不是绕过这些边界的副本。 / Current deletion, revocation, version, trust and scope checks still apply to derived memory.

## 当前状态 / Current status

| 能力 / Capability | 当前边界 / Current boundary |
|---|---|
| 基本来源记忆 / Basic source memory | 有完整生产路径和本地集成测试；实际效果依赖支持的来源、正文许可、归属和模型。 |
| 五项宿主能力 / Five host capabilities | Capture complete、Recovery complete、active search due、strong normalization、project-policy authority 分开证明；安装不等于全部启用。 |
| 主动送达 / Proactive delivery | 缺 cue/绑定/能力门时不可依赖；无普通读取也不保证送达。 |
| 完整 AutoFull / Complete AutoFull | 完整自动方法发布资格判定仍受保守人工审核门控，尚未默认全面放开。 |
| 真实模型与检索质量 / Real model/retrieval quality | 确定性测试不替代真实模型与自然使用场景下的效果评测。 |
| Recovery | 仅支持明确目标、合法输入和验证链；未知/部分结果必须保留。 |

实现定位入口：[go.mod](../go.mod)、[Makefile](../Makefile)、[schema.sql](../storage/store/schema.sql)、[Daemon](../app/daemon/daemon.go)、[MCP schema](../edge/mcpstdio/schema.go)。
