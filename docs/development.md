# 开发与验证 / Development and verification

[文档目录 / Documentation](README.md) · [架构 / Architecture](architecture.md)

## 环境与构建入口 / Environment and build targets

主仓为纯 Go 实现（Linux / WSL2 ext4 原生 Go 1.27+，`CGO_ENABLED=0` 静态交付）。常用构建与检查目标统一收敛在 [Makefile](../Makefile)：

```sh
make build       # 静态编译 bin/{evertrace,evertraced,evertrace-mcp,evertrace-hook}
make vet         # 全仓 CGO_ENABLED=0 go vet ./...
make check-deps  # 校验瘦二进制零-SQLite / 零-HTTP / 零重型依赖边界
make test        # 全仓 CGO_ENABLED=0 go test ./...
make test-race   # 全仓竞态测试 CGO_ENABLED=1 go test -race -count=1 ./...
```

源码按[架构职责](architecture.md)分包。修改前读调用链和消费者，在原 owner 中修根因。保持代码精简可读，单行不超过 150 字符。

## 最小充分验证 / Proportionate verification

优先运行最窄的受影响包测试，跨包改动或交付前再跑完整边界检查、静态构建与竞态回归：

```sh
# 局部包测试 / Focused package test
CGO_ENABLED=0 go test -count=1 ./app/governance ./app/ops

# 依赖边界与静态构建 / Dependency boundaries and static build
make vet && make check-deps && make build

# 全仓竞态验证 / Full race verification
CGO_ENABLED=1 go test -p 4 -race -count=1 ./...
```

测试目录按领域组织在 `tests/` 下：

- `tests/smoke`：SQLite FTS5 / 基础依赖烟雾检查；
- `tests/e2e`：零数据库依赖边界、静态 ELF 产物、真实 Node.js Pi 扩展、MCP stdio、WebUI 合约、打包与运维测试；
- `tests/fuzz`：`canonical`、`jsonscan`、`shelllex`、`ipc`、`security` 模糊测试；
- `tests/governance`、`tests/ingest`、`tests/memory`、`tests/search`、`tests/storage`、`tests/work`、`tests/stress`：各领域端到端与压力回归套件。

## 缓存与运行数据 / Caches versus runtime data

Go 编译缓存默认位于 `~/.cache/go-build`（可用 `go clean -cache -testcache` 清理），不要删除用户数据根 `~/.evertrace`、备份或恢复材料来充当“清理缓存”。

## 文档、隐私与提交 / Documentation, privacy and changes

公开入口是 `README.md`（英文）、`README.zh-CN.md`（中文）和 `docs/` 使用指南。中英文的能力边界与示例必须一致；长文档分段编辑，不写逐轮开发流水账。

`docs/baseline/` 保存本地私有设计归档，`.work/` 保存开发记录；二者与 `AGENTS.md` 被 Git 忽略，不是 clone 后运行的依赖。提交前核对实际 diff 和 staged 路径，不强制添加私有笔记、凭据或运行数据，保留无关改动。

若维护者需要执行仓库内的 Python 辅助脚本，使用 `conda run -n test ...`（带 `PYTHONDONTWRITEBYTECODE=1`）；普通用户运行 EverTrace 二进制不需要 Python 或 Conda。
