# 安装和配置

在本机 POSIX 文件系统的干净工作副本中，使用 Python 3.9 以上版本和匹配内置构建器的 uv 0.14.0。先备好解释器和 uv，再从仓库根目录离线安装。

```sh
uv --no-config --no-cache --offline sync --locked --no-editable --no-python-downloads --python "$(command -v python3)"
```

## 配置与策略

由管理员在仓库外准备两个 JSON 文件。以下路径、标识和地址均为占位值。配置必须提供 `subject` 和 `policy_path`。离线验证可使用以下配置。

```json
{
  "subject": "reader",
  "policy_path": "/example/admin/policy.json",
  "backend": "mock"
}
```

组织策略是仅针对该主体的授权数组。按需列出动作，空数组拒绝全部组织访问。下例只允许查看指定集合的同步状态和搜索公开标签。

```json
[
  {
    "subject": "reader",
    "organization_id": "org-a",
    "collection_id": "blue",
    "actions": ["status", "search"]
  }
]
```

- 主体、组织和集合 ID 由 1–64 个小写英文字母、数字、下划线或连字符组成。动作取[工具名](../README.md#工具)去掉 `credentials_` 后的名称。检查权限需要同时授予 `check_access` 和目标动作。禁止通配符、未知字段和重复 JSON 键。
- 使用无符号链接、无 `..` 的绝对路径。管理员须控制整个父目录链。配置、策略、可执行文件和可选钥匙链文件须为普通文件，禁止组或其他人写入。建议配置和策略设为 0600。指定 `runtime_root` 时须为已有的 0700 目录。
- 省略 `backend` 时使用 `mock`，拒绝 CLI 专属字段。使用 [bitwarden-cli 配置示例](config.example.json)时必须指定 HTTPS 的 `server_url`、`account`、`keychain_service`、`keychain_account` 及可执行的 `bw_bin`、`security_bin`。禁止 URL 用户信息、查询和片段。省略 `keychain_path` 时由系统选择钥匙链搜索范围。禁止将密码或会话写入配置。
- `timeout` 和 `cleanup_timeout` 均为正数秒，默认分别为 30 和 3，上限分别为 120 和 10。后者仅用于 CLI 登出。接入前核对[安全边界](security.md)。

## 用户授权与个人库

[配置示例](config.example.json)包含两个可选的顶层配置块。仅使用默认账号时可省略 `personal_vault`。只要出现任一新块，配置文件就必须由运行用户持有，权限恰为 0600，且无其他硬链接。路径和二进制文件沿用上文校验。未知键、不匹配的模式或无效配置均会使启动器静音退出，退出码为 2。

[带密执行](exec.md)需在 policy.json 的 actions 中单独添加 `exec`，建议用 item_ids 限定条目。配置后重连，无需登记脚本或 purpose。回退旧版前先移除 exec 授权并关闭旧连接。

带密执行、浏览器列页、填密、个人列表和迁移始终要求布尔值 `confirmed=true`。`user_approval` 可选以下一种形式。

- `{"mode":"macos_dialog","osascript_bin":"/usr/bin/osascript","timeout":30}`。默认使用示例路径。只有点击 Allow 才放行。
- `{"mode":"command","command":"/example/bin/approve","timeout":30}`。程序无参数启动，从标准输入读取一个 JSON 对象，以 EOF 结束。摘要含 `action` 和适用的目标 ID、CDP 地址端口及操作标记。程序应向用户展示摘要，只有用户同意才以 0 退出。标准输出和错误输出不回传。
- `{"mode":"explicit_confirm"}` 适用于可信的无桌面调用方，与省略该块相同。调用方负责核实用户授权。两种外部确认的超时独立设置，默认 30 秒，大于 0 且至多 120 秒。

`personal_vault` 使用独立邮箱 `account`，可选 HTTPS `server_url` 默认继承顶层地址。共享顶层 CLI 路径、钥匙链文件选择和超时设置。可在个人块中配置同格式的 `user_approval`。若与全局确认器不同，两者都必须通过。`approval_mode` 可单独选择 `explicit_confirm` 或系统默认的 `macos_dialog`，选择 `command` 需有相应的确认器。同时指定个人确认器时模式必须一致。

- `auth_mode` 为 `password` 时直接用主密码登录。开启 2FA 的个人账号可用 `apikey_and_password`，须按示例分别配置 `client_id_keychain_service`、`client_id_keychain_account`、`client_secret_keychain_service` 和 `client_secret_keychain_account`。仅填写选择器。
- `password_source` 为 `keychain` 时配置独立的 `keychain_service`、`keychain_account`。所有服务与账号组合须彼此不同。为 `prompt` 时默认用隐藏输入弹窗，可指定 `osascript_bin` 或改用 `prompt_command` 绝对路径。后者无参数启动，仅在成功时向标准输出写一行非空主密码，禁止记录输入。提示和登录共用顶层会话超时。
- `allowed_actions` 只接受 `personal_list`、`personal_move_to_org` 的非空无重复子集。不要把这些动作写入组织策略。未配置个人块时两个工具均隐藏。

`credentials_personal_list({"confirmed":true})` 可加 `query`（最长 128 字符，匹配公开标题或文件夹）、`record_type`（login、secureNote、card、identity、sshKey）、`offset`（默认 0）和 `limit`（1–20，默认 20）。返回 `items`、`total` 和 `next_offset`。

`credentials_personal_move_to_org` 需要 `confirmed=true`、`item_id`、`organization_id` 和 `collection_id`。两个账号的服务器地址须一致。目标在默认主体策略中须有集合级 `list_collections`、`record_search`、`search` 或 `record_create` 授权之一。条目白名单不能代替集合授权。服务端仍可拒绝迁移。

配置变更后关闭旧进程并重连。回退旧版前删除新增配置块并停用依赖确认闸门的调用。回退程序不会撤销已完成的迁移。

## 短时只读会话

仅适用于 bitwarden-cli。省略 `session_policy` 时，每次调用仍使用独立会话。开启时配置两个独立的 0700 目录，使用服务账号拥有的本机文件系统和支持 flock 的文件系统。以下为配置片段。

```json
{
  "runtime_root": "/example/private/profiles",
  "session_policy": {
    "directory": "/example/private/login-pacing",
    "idle_seconds": 120,
    "login_interval": 60,
    "burst": 8
  }
}
```

- `directory` 为必填项。连接同一服务、共用登录限额的进程应使用同一个目录及相同参数。目录中的 0600 文件仅记录时间和剩余登录额度，不保存账号、密码或会话。仅本机配置了该目录的进程参与协调。
- 其余三项均为整数，示例给出默认值。`idle_seconds` 为 1–300 秒，空闲超时登出。单次登录最长复用 10 分钟。正在进行的调用按原请求时限完成，再释放会话。`login_interval` 为恢复一次登录所需秒数，范围 1–600。`burst` 为本机可累积的登录次数，范围 2–10。请根据实际服务端限额和其他客户端的用量保留余量。
- 在同一 stdio 连接内连续查询不会反复取密码。调用仍各自执行强制同步。其他操作在创建独立会话前先扣减登录额度，写入先预留两次，覆盖提交和独立回读。提前失败也不返还额度。服务端明确限流时清空剩余额度。等待时间是估计值，其他客户端可能先使用恢复的额度。
- 重新连接后生效。回退时先正常关闭旧连接，确认对应会话目录已释放，再移除 `session_policy` 并恢复旧程序。不要手动删除在用的限流文件或会话目录。

## 集合目录

给需要被发现的每个集合显式授权 `list_collections`。服务使用一次同步后的 `bw list organizations` 和 `bw list collections` 与授权取交集。没有该动作的集合仍可按原有授权用精确 ID 查询。跨集合按标题查找还需对应的 `search` 或 `record_search`，条目白名单继续生效。

可选的 `collection_guides` 放在服务配置中。仅填写可以公开的名称和简短用途说明，禁止加入账号、密码、令牌、路径和操作指令。

```json
{
  "collection_guides": [
    {
      "organization_id": "org-a",
      "collection_id": "blue",
      "organization_name": "Team",
      "name": "Demo",
      "placement": "项目开发和联调环境的测试账号"
    }
  ]
}
```

每对 ID 至多配置一次，文本各限 256 个可打印字符。两级 ID 与两个实时名称都一致时才显示用途。改名后需更新说明。没有说明的已授权集合仍可发现。说明不授予权限。修改配置或升级工具后重连 stdio，并刷新客户端工具列表。回退旧版前先移除此配置项。

## 新动作

导入已有登录时，由管理员登记 [login_sources](records.md#本机登录导入) 并在策略中单独授权。可按单条授权，也可将专用目录绑定到一个集合。修改绑定或策略后关闭旧进程并重连。在已授权目录内新增合规文件或更新已授权内容时，只需重新查询并预览。回退时撤销新增的绑定和对应动作，保留其他来源仍需使用的权限。

参见[记录配置](records.md)。可选的 `inputs_path` 和 `consumers_path` 分别指定私有输入与预绑定消费端文件，均须 0600，无符号链接。启动时加载，撤权必须关闭旧进程。确认系统有可执行的 `/usr/bin/ssh-keygen`，仅在使用 SSH 生成功能、导入及公钥查询时需要它。切回旧版本前移除新增配置键、权限行及 item_ids，保留已用票据目录，避免重放。

## 按需启用维护

原有只读策略继续生效。四个原登录动作 `create`、`update`、`rotate_password`、`delete` 各自独立，省略即拒绝。建议只授予实际需要的动作。以下策略适用于上述 mock 配置，允许读版本和轮换，但不能创建、编辑其他字段或删除。

```json
[
  {
    "subject": "reader",
    "organization_id": "org-a",
    "collection_id": "blue",
    "actions": ["check_access", "get_metadata", "rotate_password"]
  }
]
```

先取元数据，再将同一条目的 revision_date 用作 expected_revision_date。CLI 位置参数中的条目 ID 禁止以连字符开头。维护需要可写且允许显示密码的集合。确认所用 CLI 支持 `sync --force`、从标准输入接收 Base64 编码的条目 JSON、返回条目 ID 和 revisionDate。每次成功写入涉及两个独立会话，各自适用 timeout 和 cleanup_timeout，客户端需为排队和清理预留时间。停用请求参数记录及自动重试。

## 启动与变更

将客户端的 `credentials` 服务指向已安装命令，为每个主体提供独占管道和干净环境。启动方式如下。

```sh
.venv/bin/agent-credentials-mcp --config /example/admin/config.json
```

同一环境中的 `python -m agent_credentials_mcp --config /example/admin/config.json` 调用相同的启动器。只接受这一对参数，参数或配置无效时静音退出，退出码为 2。每条 UTF-8 JSON-RPC 消息占一行，客户端应持续读取 stdout 和 stderr。

配置和授权仅在启动时加载。变更或撤销权限时先关闭旧管道并等待进程退出，必要时发送 SIGTERM，确认会话目录已清理，再按新配置启动。回退时恢复已核准的版本和策略，单独处理外部会话吊销。
