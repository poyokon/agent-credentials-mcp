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

## 管理员受控入口

安装包同时提供 `credentials-mcp-controlled --config <绝对路径>`，模块为 `agent_credentials_mcp.launcher`。只能传这一对参数。配置无效时退出码为 2，不打印路径或配置内容。每进程只在启动时解析一次，调整配置或撤销授权后需结束旧进程并重新启动。

离线演示可在仓库外的管理员私有目录准备以下 JSON，将占位路径替换为外部策略文件的绝对路径。策略可复制[模拟授权表](../src/agent_credentials_mcp/preview-policy.json)的内容。空数组拒绝全部访问。

```json
{"subject":"fixture-reader","policy_path":"/example/admin/policy.json"}
```

- 主体和组织、集合 ID 使用与工具 ID 相同的字符限制。每条策略仅含匹配该主体的 `subject`、`organization_id`、`collection_id` 及 `actions` 数组。动作去掉工具名前缀，不支持通配符、未知字段或重复 JSON 键。
- 路径均用无符号链接、无 `..` 的绝对路径。配置、策略、可执行文件与可选钥匙链文件须为普通文件，不得允许组或其他人写入。建议配置与策略使用 0600。指定 `runtime_root` 时须为已有 0700 目录。管理员应控制整个父目录链。
- [完整配置示例](controlled-config.example.json)仅用于核对格式，路径和服务均虚构。显式选择 `bitwarden-cli` 时必填 HTTPS 的 `server_url`、`account`、`keychain_service`、`keychain_account` 及可执行的 `bw_bin`、`security_bin`。禁止 URL 用户信息、查询和片段。省略 `keychain_path` 时由系统选择钥匙链搜索范围。不要将口令或会话写入配置。mock 配置拒绝这些 CLI 字段。
- 受控入口的 `timeout` 和 `cleanup_timeout` 均为正数秒，默认分别为 30 和 3，上限为 120 和 10。后者仅用于独立的 CLI 登出。客户端要持续消费输出，并在收到响应后再关闭 stdin。

当前 Preview 只按[测试指南](preview.md)使用自动生成的假程序。不要将示例指向现有工具、账户或缓存。

## Skill 与回退

需要单独分发时，仅携带 `skills/credentials/`。在隔离演示环境中按宿主约定放置该目录，不覆盖同名 Skill。Skill 自身不安装服务、不修改配置、不获取权限。

回退时关闭 stdin，等待进程退出。必要时发送 SIGTERM，核对任务目录清理。恢复无参数的 `credentials-mcp` 即可回到纯模拟入口。仅移除本次独立安装的环境及 Skill 副本，保留工作树和原有服务。切换入口不能吊销外部会话。
