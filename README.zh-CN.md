# EverTrace

面向 coding agent 和研究型 agent 的本地优先记忆系统。当前宿主适配器面向 Codex、Pi 和 Antigravity（AGY）。

[English](README.md) | 简体中文

EverTrace 将获准采集的活动保存为可追溯的证据，在后台生成摘要，让后续会话能够检索以前的决策、失败经验和方法。基本记忆不要求前台 agent 另外维护记忆文件，也不要求每次任务后调用写入工具记账。

**当前状态：适合受控本地试用的源码预览版，不是已经完成真实环境验证的开箱即用正式版。** 本地实现已有自动化测试，但你的实际宿主兼容性和所选模型的记忆质量仍需试用确认。

当前实现为纯 Go（`CGO_ENABLED=0`）架构：嵌入式 SQLite（`evertrace.sqlite` 统一承载权威状态、FTS5 词法检索、SQ8 量化向量与活力/恢复表），单 daemon 写者，并通过内嵌的 Go `net/http`（按 `--web` 租约按需监听本机端口）提供本机 WebUI，无需独立 Python 运行时或外部 Web 装配。

## 能做什么

- 采集受支持的宿主事件，导入获准读取的会话记录，保存在本地。
- 使用配置好的后台 LLM，从来源记录生成摘要记忆。
- 独立提议、复核可复用的方法；合格的未接受方法可作为明确标注“效果未验证”的参考被检索。
- 通过 MCP 工具读取记忆，在本机 WebUI 或 CLI 中查看证据、提议和系统状态。
- 按仓库、worktree、来源权限和删除状态限制访问，并在保存内容前进行秘密检测与保护。
- 提供备份、恢复、导出，以及受约束的工作区恢复操作。

“本地优先”不等于启用 LLM 后仍完全离线：选中的受保护来源内容会发送给你配置的模型提供方。首次检查本地环境可以使用关闭 LLM 的试用配置。

## 文档导航

以下指南使用中英双语说明，命令示例共用。

| 文档 | 内容 |
|---|---|
| [安装与首次使用](docs/getting-started.md) | 环境要求、编译、首次启动、宿主接入 |
| [配置说明](docs/configuration.md) | 路径、模型凭据、预算、热重载 |
| [使用方法](docs/usage.md) | 记忆流程、本机 WebUI、MCP、CLI、会话导入 |
| [运维与隐私](docs/operations.md) | 数据处理、备份、恢复、升级、卸载 |
| [故障排查](docs/troubleshooting.md) | 没有记忆、能力关闭、服务和编译错误 |
| [架构与能力边界](docs/architecture.md) | 模块职责、证据含义与未交付能力 |
| [开发指南](docs/development.md) | 构建、依赖边界校验、测试与贡献方式 |

## 快速开始

当前实现以 Linux 为目标，也可在满足条件的 WSL2 Linux 环境中试用。环境要求和 systemd 注意事项见[安装指南](docs/getting-started.md)。

在仓库根目录执行（Go 1.27+）：

```sh
make build
./bin/evertrace --help
./bin/evertrace --config docs/examples/evertrace.local.toml --config-check
```

将 [LLM 关闭版试用配置](docs/examples/evertrace.local.toml) 复制到自己的配置目录，再启动 daemon。不要覆盖已有配置；该示例使用独立的试用数据目录。

```sh
umask 077
mkdir -p "$HOME/.evertrace"
cp -n docs/examples/evertrace.local.toml "$HOME/.evertrace/config.toml"
./bin/evertrace --config "$HOME/.evertrace/config.toml" --config-show
```

确认 LLM 已关闭；已有文件不会被替换。然后启动 daemon：

```sh
./bin/evertrace --config "$HOME/.evertrace/config.toml" --daemon
```

另开终端执行 `./bin/evertrace --config "$HOME/.evertrace/config.toml" --doctor` 或 `./bin/evertrace --config "$HOME/.evertrace/config.toml" --web`。核心工作流按[宿主接入和第一条记忆验证](docs/getting-started.md)操作。

### Web 架构说明

本机 WebUI 内嵌于 `evertraced`（基于 Go `net/http` 与 `embed.FS` 模板和静态资源，见 `app/web`），不需要独立 Python 环境或额外组件装配。HTTP 监听受**租约门控**：平时不监听任何端口，只有显式运行 `evertrace --web` 时才按需开启本机回环监听，`--web` 退出后自动释放端口。

### 四程序安装包

`make build` 在 `bin/` 下产出四个零-CGO 静态链接 ELF 可执行文件：

- `evertrace`：统一 CLI、诊断、管理、`--migrate-v2` 与 `--web` 入口（也支持 `--mcp`）；
- `evertrace-mcp`：专用零数据库 stdio MCP 传输程序，供受管宿主接线使用；
- `evertraced`：常驻 daemon、唯一 SQLite 写者、后台调度器与按需 WebUI 宿主；
- `evertrace-hook`：同步、零数据库的宿主 Hook 与恢复屏障入口。

不要以 root 身份运行安装命令。安装会修改受管宿主配置并可能启用用户服务，属于单独一步；接入 Antigravity 时使用 `--install --host agy`，仅写入 `~/.gemini/config/plugins/evertrace/` 原生插件，不修改 `config.json`（详见[安装指南](docs/getting-started.md)）。

## “可用”不意味着所有能力都已验证

后台摘要本身就是可使用的记忆。方法提议与摘要独立：以证据形式返回的方法，不等于正式接受的指令、不等于已经证明有效，更不代表执行许可。

- 新的 LLM 摘要和方法建议需要启用模型；并非所有本地存储和读取都需要模型。
- 普通来源记忆读取不要求修改宿主源码，但必须满足信任和来源访问条件。
- 没有读取请求时，不保证记忆主动送达。
- 采集完整性、恢复资格、主动召回、强跨来源归一和项目策略权限分别有独立的宿主能力门；安装成功或一次探测成功不能全部开启它们。
- **完整 AutoFull 资格判定与首次自动受理尚未交付。** 完整自动方法发布尚未可用。
- 通用实验结果验证已有服务级实现，但尚未验证任意正常工具结果都能自动接入。
- 本地测试不能替代真实认证宿主验收、模型质量、自然使用中的方法有效性和高级检索效果评测。

请先用非敏感测试项目试用。不要把 RecoveryBundle 当成唯一备份，也不要把模型生成的记忆当成规范性策略。详见[能力边界](docs/architecture.md)和[隐私注意事项](docs/operations.md)。

## 开发与仓库结构

- `cmd/`：四个可执行程序的薄入口（`evertrace`、`evertraced`、`evertrace-mcp`、`evertrace-hook`）；
- `core/`：基础领域层（`buildinfo`、`canonical`、`codec`、`config`、`model`、`security`）；
- `edge/`：零数据库、零 HTTP 瘦边缘层（`jsonscan`、`semver`、`shelllex`、`wire/{agy,codex,pi}`、`ipc`、`hook`、`mcpstdio`）；
- `storage/`：SQLite 存储、SQ8 向量与离线迁移层（`sqlite`、`store`、`vector`、`migrate`）；
- `hosts/`：宿主接入与工作区安全层（`repo`、`adapter/{agy,codex,pi}`、`ingest`、`importer`、`recovery`）；
- `memory/`：记忆推导、动态演化与检索层（`llm`、`pipeline/{segment,synthesis,extract,distill,dream,textguard}`、`forgetting`、`procedure`、`recall`、`search`）；
- `app/`：应用服务、调度、内嵌 WebUI、Daemon 与 CLI（`governance`、`ops`、`mcp`、`scheduler`、`web`、`daemon`、`cli`）；
- `tests/`：共享测试夹具（`testkit`）与烟雾、端到端、Fuzz、集成、压测套件；
- `config/` 提供完整配置示例；`packaging/` 包含受管接入模板；`fixtures/` 是测试输入与黄金差分向量；`docs/` 是公开的使用与开发指南。

`docs/baseline/` 下的本地设计归档、`.work/` 下的编排记录以及 agent 指令和状态文件有意被 Git 忽略。使用公开指南不依赖这些文件；不要强制添加私有笔记、模型凭据或运行数据。

验证命令与边界检查见[开发指南](docs/development.md)。反馈问题时提供提交版本、平台、复现命令和脱敏错误，不要附原始会话归档或凭据。
