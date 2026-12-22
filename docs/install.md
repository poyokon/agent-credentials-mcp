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

策略是仅针对该主体的授权数组。按需列出动作，空数组拒绝全部访问。下例只允许查看指定集合的同步状态和搜索公开标签。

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

## 新动作

参见[记录配置](records.md)。可选的 `inputs_path` 和 `consumers_path` 分别指定私有输入与预绑定消费端文件。两者均须 0600，无符号链接。启动时加载，撤权必须关闭旧进程。确认系统有可执行的 `/usr/bin/ssh-keygen`，仅在使用 SSH 生成功能、导入及公钥查询时需要它。切回旧版本前移除新增配置键、权限行及 item_ids，保留已用票据目录，避免重放。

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
