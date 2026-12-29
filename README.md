# agent-credentials-mcp

通过独占的 MCP stdio 管道查询指定组织和集合的凭据元数据。支持登录、SSH 密钥、安全笔记、银行卡、身份五类记录。管理员逐项启用维护和受控使用。Python 标准库实现，SSH 生成与校验使用系统 OpenSSH，无 HTTP 服务。

```sh
agent-credentials-mcp --config /example/admin/config.json
```

管理员为每个进程绑定一个主体和一份外部策略。配置必须使用绝对路径。缺少参数、传入 `--help` 或配置无效时，进程静音退出，退出码为 2。只有显式配置 `bitwarden-cli` 才会调用钥匙链和 CLI。省略后端或指定 `mock` 时只使用合成数据。

- [安装、配置和授权](docs/install.md) · [CLI 配置示例](docs/config.example.json)
- [安全边界](docs/security.md) · [测试指南](docs/testing.md) · [凭据 Skill](skills/credentials/SKILL.md)

## 五类记录与受控使用

[工具、输入绑定与限制](docs/records.md)涵盖查询、维护、密钥轮换、字段、附件、收藏、文件夹、集合和四类一次性使用。新动作默认关闭。模型仅传公开参数和非秘密引用，私有内容由管理员在进程外准备。库内轮换不更新外部系统。

[从本机导入登录记录](docs/records.md#本机登录导入)支持预授权的目录和单条来源。目录内新增文件可用 `credentials_login_sources` 直接发现。先用 `credentials_login_preview` 查重，再用 `credentials_login_import` 导入并回读，无需逐批复制密码或重载服务。

[通用带密执行](docs/exec.md)通过 `credentials_exec` 将字段注入可信命令的环境、标准输入或一次性文件。独立动作 `exec` 默认关闭，每次需明确批准。授权后可执行任意程序，输出打码有局限。

[可重复的只读任务](docs/read-jobs.md)通过 `credentials_run_job` 运行管理员指定的单文件程序，支持密码或同一登录的账号与密码，返回经过字段校验的统计和业务行。独立授权，默认关闭。

[本机 CDP 浏览器受控填密](docs/browser-login.md)沿用 `use_password` 权限。`credentials_browser_pages` 与 `credentials_browser_fill` 每次都需用户明确授权并传布尔值 `confirmed=true`。可用 `user_approval` 加强确认。填密前校验页面实时来源，密码不进入模型上下文。

[可选个人库](docs/install.md#用户授权与个人库)由 `personal_vault` 单独启用。`credentials_personal_list` 只列出公开元数据，`credentials_personal_move_to_org` 将一条活动记录移入已授权的单个组织集合。两者都要求逐次确认。个人账号独立登录、同步和登出。只有默认账号回读成功才返回 `agent_verified=true`。

[需确认的业务操作](docs/action-jobs.md)由单独授权的 `credentials_run_action` 执行。仅允许预先登记的条目、程序和操作，默认关闭。业务写入需要先取得用户对本次操作的明确确认。

## 从项目名找到集合

1. 调用 `credentials_list_collections({})` 获取当前主体可见的组织、集合、两级 ID 和已配置的用途说明。可传 `query` 按名称或用途筛选，可传 `organization_id` 限定组织。目录查询无需读取条目列表。
2. 调用 `credentials_record_search({"query":"Demo"})` 或 `credentials_search({"query":"Demo"})` 在同时授予目录和对应搜索权限的集合中查询活动条目。命中项附组织和集合的名称与 ID。标题匹配只用于初筛。
3. 根据项目归属、环境和用途选择目标。目录的 `policy_record_search`、`policy_record_create` 表示本地策略允许相应动作，搜索仍可能受条目白名单限制。`login_import_configured` 表示至少一个来源已绑定且有预览和导入授权。`server_write` 根据 CLI 的集合标记返回 allowed、denied 或 unknown，不能保证提交成功。详见[配置说明](docs/install.md#集合目录)。

## 连续查询

可为 Bitwarden CLI 开启[短时只读会话](docs/install.md#短时只读会话)。同一进程复用登录，每次调用都校验身份、同步并按当前授权返回结果。多个进程可以共用登录频率限制，彼此不共享会话。常规查询不需要先调用 status 或 sync。

遇到 `RateLimited` 时，按可用的 `_meta.retryAfterSeconds` 等待再查询。不要通过切换连接连续登录。写入已提交但结果无法确认时仍返回 `Uncertain`，不得自动重试。

## 工具

下表为兼容的原 10 个工具。旧接口若需传入明文，仅限获准的可信非模型客户端。Agent 使用新增引用接口和服务端生成。

下表中除目录和非空关键词搜索外，其他调用都需要精确的 `organization_id` 和 `collection_id`。传集合 ID 时必须同时传组织 ID。所有 ID 只接受 1–64 个小写英文字母、数字、下划线或连字符。

| 工具 | 其他输入 | 成功内容 |
| --- | --- | --- |
| credentials_status | 无 | 本次后端类型和同步状态 |
| credentials_sync | 无 | 显式同步并核对状态，遵循服务端配置的会话策略 |
| credentials_list_collections | 可选 query，传两级 ID 时省略 query | 可选集合目录，传两级 ID 时保留原单集合返回格式 |
| credentials_search | 可选 query、offset、limit | 按公开标签匹配的条目 ID、标签、可见总数和下一偏移 |
| credentials_get_metadata | item_id | 条目 ID、公开标签和 revision_date，可附 has_password、has_totp、has_notes、uri_hosts |
| credentials_check_access | action，查 get_metadata、update、rotate_password、delete 时必须带 item_id，其他动作禁止带 | 同时获得检查权限和目标权限才返回 allowed=true |
| credentials_create | name、username、password，可选 uris、notes | created 和公开元数据 |
| credentials_update | item_id、expected_revision_date，至少一个 name、username、uris、notes | updated 和公开元数据 |
| credentials_rotate_password | item_id、expected_revision_date，二选一传 password 或 generate=true | rotated、item_id、label、revision_date、has_password、generated |
| credentials_delete | item_id、expected_revision_date | trashed 和 item_id，仅移入回收站 |

`action` 取目标工具去掉 `credentials_` 后的名称，不能检查自身。搜索忽略大小写，query 最长 128 字符，offset 为 0–100000，limit 为 1–20，默认从 0 取 10 项。每次调用独立授权和同步。搜索授权不授予详情权限。仅展示同组织、未删除、去重后仅属指定集合的条目。`uri_hosts` 只含去重排序的 `scheme://host[:port]`。管理员须保证名称、标签和来源可公开。

## 原登录工具的维护流程

最后四项默认关闭，旧策略无需修改。只列出主体至少有一项对应授权的写工具，调用时仍按集合核验。仅支持独占集合的活动登录条目。mock 的修改仅在当前进程有效。

1. 对已有条目先调用 `credentials_get_metadata`，把最新 `revision_date` 原样传给 `expected_revision_date`。成功后使用新版本。创建和更新返回 status、item_id、label、revision_date、has_password、has_totp、has_notes 和 uri_hosts。
2. name 为 1–128 个字符，不能全为空白。username 为 1–512 个非空白可打印 UTF-8 字节，password 为 1–4096 字节，notes 最多 8192 字节，均禁止 NUL。uris 最多 10 个 HTTP(S) URL，每个最多 512 字符，可含路径，禁止用户信息、查询、片段、控制字符及反斜杠。保存时使用 match=5（永不匹配）。
3. 更新时省略字段即保留，notes 和 uris 可传 null 清空。禁止更改密码或移动条目。轮换时只有 generate=true 可指定 length（整数 16–128，默认 32）和 uppercase、lowercase、digits、symbols（布尔值，默认全开）。至少启用一类，安全随机生成的密码包含每个启用类别的字符。任何模式均不返回密码。

结果在 MCP 的 `content[0].text` 中，成功为 JSON 文本。失败时 `isError=true`。本地未授权、目标不可见或参数错误仍统一返回 Unavailable。Conflict 表示重复，StaleRevision 需重读版本并重新确认操作。

| 写入结果 | 含义 |
| --- | --- |
| CollectionPermissionsUnknown / ItemPermissionsUnknown | 权限查询缺少证据，或操作遇到格式异常的权限字段、疑似被隐藏的待回写数据。未发写命令 |
| CollectionWriteDenied / ItemWriteDenied / PermissionDenied | 写命令明确拒绝了集合写入、条目修改或当前操作，不回传原始错误 |
| Uncertain | 已启动写命令，无法确认结果。先独立核验，禁止自动重试 |

`credentials_check_access` 是可选查询。CLI 省略权限标记时，查询无法确认可写，目录发现和预览仍可进行。实际写入通过本地授权和数据检查后只提交一次，由服务端裁决，成功后独立同步回读。详见[安全边界](docs/security.md)。
