# agent-credentials-mcp

通过独占的 MCP stdio 管道查询指定组织和集合的凭据元数据。运行时仅依赖 Python 标准库，无 HTTP 服务。

```sh
agent-credentials-mcp --config /example/admin/config.json
```

管理员为每个进程绑定一个主体和一份外部策略。配置必须使用绝对路径。缺少参数、传入 `--help` 或配置无效时，进程静音退出，退出码为 2。只有显式配置 `bitwarden-cli` 才会调用钥匙链和 CLI。省略后端或指定 `mock` 时只使用合成数据。

- [安装、配置和授权](docs/install.md) · [CLI 配置示例](docs/config.example.json)
- [安全边界](docs/security.md) · [测试指南](docs/testing.md) · [查询 Skill](skills/credentials/SKILL.md)

## 工具

所有工具都需要精确的 `organization_id` 和 `collection_id`。只接受下表列出的附加字段。所有 ID 只接受 1–64 个小写英文字母、数字、下划线或连字符。

| 工具 | 其他输入 | 成功内容 |
| --- | --- | --- |
| credentials_status | 无 | 本次后端类型和同步状态 |
| credentials_sync | 无 | 强制同步结果，调用结束后释放会话 |
| credentials_list_collections | 无 | 仅返回指定集合的 ID 和公开名称 |
| credentials_search | 可选 query、offset、limit | 按公开标签匹配的条目 ID、标签、可见总数和下一偏移 |
| credentials_get_metadata | item_id | 条目 ID 和公开标签，CLI 另返回 has_password、has_totp、has_notes、uri_hosts |
| credentials_check_access | action，仅 get_metadata 还需 item_id | 同时获得检查权限和目标权限才返回 allowed=true |

`action` 取目标工具去掉 `credentials_` 后的名称，不能检查自身。搜索忽略大小写，query 最长 128 字符，offset 为 0–100000，limit 为 1–20，默认从 0 取 10 项。每次调用独立授权和同步。搜索授权不授予详情权限。仅展示同组织、未删除、去重后仅属指定集合的条目。`uri_hosts` 只含去重排序的 `scheme://host[:port]`。管理员须保证名称、标签和来源可公开。

调用结果见 MCP 的 `content[0].text`，成功时为 JSON 文本。工具失败统一返回 `isError=true` 和 `Unavailable`。不得由此推断目标存在、权限配置或故障原因。
