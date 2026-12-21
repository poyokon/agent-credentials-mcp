# 离线安装与回退

使用本机 POSIX 文件系统、Python 3.12 和 uv 0.14.0。包的 Python 下限为 3.9。运行时只依赖标准库，构建器版本固定在 pyproject.toml。指定版本的 uv 可以直接使用内置构建器。提前备好解释器和匹配的 uv，离线失败时检查版本，不放开联网。

在仓库根目录的独立工作副本执行以下命令，确保没有既有 .venv。仅使用管理员提供的干净运行目录和工具路径。

```sh
env -i PATH="$PATH" TMPDIR="$TMPDIR" uv --no-config --no-cache --offline sync --locked --no-editable --no-python-downloads --python "$(command -v python3.12)"
```

启动命令为 `.venv/bin/credentials-mcp`，不接受启动参数。另可通过已安装环境中的 `python -I -B -m agent_credentials_mcp.server` 启动。使用独立管道，每条 UTF-8 JSON-RPC 消息占一行。不要将请求 ID、查询或其他输入用于传递秘密。客户端应同时消费 stdout 和 stderr。

## 一次性离线演示

只启动独立演示进程，不修改现有客户端。以下命令需要已由管理员指定、可写的私有 TMPDIR。不要传入个人环境、用户级 Python 配置或会话。

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"credentials_search","arguments":{"organization_id":"org-a","collection_id":"blue","query":"mail"}}}' \
  | env -i TMPDIR="${TMPDIR:?}" .venv/bin/python -I -B -m agent_credentials_mcp.server
```

预期响应 2 列出六个工具，响应 3 只含一个匹配条目 `one`，审计输出仅含动作及结果。协议依据 [MCP 生命周期](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) 与 [工具规范](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)。不依赖外部 MCP SDK。

## Skill 与回退

需要单独分发时，仅携带 `skills/credentials/`。在隔离演示环境中按宿主约定放置该目录，不覆盖同名 Skill。Skill 自身不安装服务、不修改配置、不获取权限。

回退时关闭 stdin，等待进程退出。必要时发送 SIGTERM，核对任务目录清理。仅移除本次独立安装的环境及 Skill 副本，保留工作树和原有服务。若存在旧独立版本，恢复原启动命令。没有数据库迁移或远端状态需要回滚。
