# agent-credentials-mcp

本地只读凭据元数据 Preview。只提供 Python stdio MCP 和内置合成数据。没有真实凭据适配器、网络监听器、HTTP 健康检查或共享池入口。每个进程固定模拟一个读者，任何可启动此包的人都能看到同一份演示数据。

- [安装、离线演示与回退](docs/install.md)
- [可单独携带的 Skill](skills/credentials/SKILL.md)
- [模拟授权表](src/agent_credentials_mcp/preview-policy.json) · [威胁模型](docs/security.md)
- [测试与 Preview 报告](docs/preview.md)

## 工具

所有工具都需要精确的 `organization_id` 和 `collection_id`。演示值为 `org-a` 和 `blue`。只接受下表列出的附加字段。所有 ID 只接受 1–64 个小写英文字母、数字、下划线或连字符。

| 工具 | 其他输入 | 成功内容 |
| --- | --- | --- |
| credentials_status | 无 | 本次模拟会话同步状态 |
| credentials_sync | 无 | 强制同步结果，调用结束后释放会话 |
| credentials_list_collections | 无 | 仅返回指定集合的 ID 和演示名 |
| credentials_search | 可选 query、offset、limit | 按公开演示标签匹配的条目 ID、标签、可见总数和下一偏移 |
| credentials_get_metadata | item_id | 条目 ID 与公开演示标签 |
| credentials_check_access | action，仅 get_metadata 还需 item_id | 同时获得检查权限和目标权限才返回 allowed=true |

`action` 取目标工具去掉 `credentials_` 后的名称，不能检查自身。搜索忽略大小写，query 最长 128 字符，offset 为 0–100000，limit 为 1–20，默认从 0 取 10 项。每次调用独立授权和同步。搜索授权不授予详情权限。

调用结果见 MCP 的 `content[0].text`，成功时为 JSON 文本。工具失败统一返回 `isError=true` 和 `Unavailable`。不得由此推断目标存在、权限配置或故障原因。
