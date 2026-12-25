# 受控只读任务

`credentials_run_job` 供周期性只读采集使用。旧版 `credentials_use_*` 的单次票据、静默输出和时限保持不变。服务不接收客户端命令、路径、参数、请求地址或字段选择器。

## 接入

1. 管理员审核单文件 Python 程序和依赖，确认它只访问既定目标、拒绝重定向、不读备用认证来源、不持久化秘密，不把异常、原始响应或认证材料写入结果。只给确需运行的主体和条目授予 `run_job` 和 `use_password`。两项授权均支持策略中的 `item_ids`。
2. 在服务配置中指定 `jobs_path`，指向权限 0600 的 JSON 数组。每项定义一个唯一的主体、组织、集合、条目和用途组合。下例须替换解释器、脚本和 SHA-256 摘要。

```json
[{
  "subject": "reader", "organization_id": "org", "collection_id": "team",
  "item_id": "item", "purpose": "report", "fields": "password",
  "python": "/example/runtime/bin/python3", "script": "/example/reports/reader.py",
  "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "timeout": 90, "counts": ["total"], "columns": ["reference"]
}]
```

3. 用新进程加载。客户端只提交 `organization_id`、`collection_id`、`item_id`、`purpose`。每次校验授权、脚本和摘要，强制同步并检查登录条目可见性。只有密码库会话正常结束后才启动程序。操作失败时停下排查，不自动重试或切换凭据。

## 程序约定

解释器须为可信的绝对路径、可执行普通文件，脚本须由当前账号持有，最大 256 KiB，单硬链接，不允许组或其他人写入。路径链拒绝符号链接。服务把已核验的脚本字节放入独立临时目录，通过解释器的 `-IB` 和固定参数 `--vault-read` 执行。环境只保留最小 PATH、临时 HOME、TMPDIR 和原脚本父目录 CREDENTIALS_JOB_DIR。通过标准输入提供一个 JSON 对象。`fields=password` 只含 password，`fields=login` 另含同一记录的 username。无命令行或环境变量传密。

程序须在配置时限内退出，最长 120 秒。标准输出仅允许一个 JSON 对象，例如 `{"counts":{"total":1},"rows":[{"reference":"A1"}]}`。统计字段必须与 counts 完全一致，值为 0 至 100000000 的整数。每行必须与 columns 完全一致，值为最多 256 个可打印字符的字符串。两组字段各至多 20 项，业务行至多 250 条，原始输出至多 128 KiB。检查直接回显、额外字段、重复键及类型。服务不转发 stderr。客户端还需检查业务状态和完整性。

## 信任边界与回归

字段约束和直接回显检查不能阻止恶意程序编码外传数据。隔离解释器不限制文件系统和网络。管理员负责解释器、依赖、网络权限、程序审查和业务数据的接收范围。改动脚本后应复审、更新摘要并重启客户端进程。撤销绑定或策略同样需要结束旧进程。无需修改历史票据。

运行 `python3 -B -m unittest tests.test_jobs -v` 验证非编辑安装、假 CLI、逐次同步、作用域与双重授权、脚本替换、超时和结果校验。实际接入后另用真实只读业务结果验收，不能把离线测试当作线上验收。
