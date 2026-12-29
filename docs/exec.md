# credentials_exec 带密执行

适用于用户逐次批准的本机排障。工具能启动任意程序，可能写入数据或联网。只授权可信调用方，事先核对程序、参数、目录、注入字段、外部目标和副作用。不要在调用参数、模板或程序名中填写任何真实秘密。

## 授权

在管理员的 policy.json 数组中加入最小范围的规则，重新连接使策略生效。

```json
{"subject":"reader","organization_id":"org-a","collection_id":"blue","actions":["exec"],"item_ids":["one"]}
```

省略 item_ids 将授权整个集合。默认隐藏且拒绝调用，use_password 不能代替 exec。仅允许独属指定组织和集合的活动记录。集合隐藏密码、条目禁止查看密码、要求再次验证、已归档或已删除都会阻止执行。

每次必须传布尔值 confirmed=true。读取密码库前先执行[全局审批](install.md#用户授权与个人库)。外部摘要包含 action、三个 ID、command 的程序名、env 和 files 的键名列表及是否使用 stdin。不会展示完整参数、路径或模板。批准后在独立 CLI 目录中强制同步，按需取值，成功登出并移除该目录后才启动命令。

## 调用

下面的示例让本机可信客户端从环境变量和配置文件读取登录信息，并从标准输入读取一次性验证码。

```json
{
  "organization_id":"org-a",
  "collection_id":"blue",
  "item_id":"one",
  "confirmed":true,
  "command":["/example/bin/client","check"],
  "inject":{
    "env":{"CLIENT_USER":"username"},
    "stdin":{"source":"totp"},
    "files":{"CLIENT_CONFIG":{"template":"password={{password}}\nregion={{field:region}}\n"}}
  },
  "timeout":30
}
```

- command 是非空字符串数组，各项非空且不能含 NUL。直接执行 argv，无 shell 展开。按程序 basename 拒绝 env、printenv、export、set。建议使用绝对程序路径。cwd 必须是已存在的绝对目录，省略时使用一次性 0700 目录。timeout 单位为秒，大于 0 且最多 120，默认 30。
- inject 至少引用一个字段。env 和 files 的键为互不重复的 ASCII 环境变量名，禁用 PATH、BW_SESSION。env 的值是字段名，字段内容须可打印。多行数据使用 stdin 或 files。
- stdin 和每个文件可用 {"source":"ssh_private_key"} 或 {"template":"{{username}}:{{password}}"}，也可以直接写字段名或含占位符的字符串。仅作一次文本替换，无转义或表达式求值，UTF-8 写入，不自动补换行。应核对目标格式能否安全容纳字段内容。
- files 在单独的 0700 目录创建 0600 文件，环境变量中传入路径。正常结束、启动失败、超时或取消后清理。字段缺失、空白或同名自定义字段有歧义时中止。

| 记录 | 可引用字段 |
| --- | --- |
| 全部五类 | notes、field:名称 |
| login | username、password、totp（裸 Base32 种子生成的当前六位码）、uri（首条） |
| sshKey | ssh_private_key、ssh_public_key |
| secureNote | 使用通用字段 |
| card | card_number、card_code、card_holder、card_exp_month、card_exp_year |
| identity | username、email、phone |

## 结果

命令结束时读取 content[0].text 中的 JSON。exit_code 非零仍返回结果。stdout 和 stderr 共用 65536 字节预算，优先保留 stdout，超限时 truncated 为 true。duration_ms 为执行阶段耗时。redacted_count 为输出处理时替换为 [REDACTED] 的次数。除公开 username 外，对提取值及去首尾空白后长度至少三字符的形态匹配原文、Base64、URL 编码和 JSON 转义。截断前检查跨界匹配。

参数、权限或审批失败通常返回 Unavailable，命令超时返回 SessionTimeout，密码库错误沿用现有分类。超时、取消或断线后先核验外部状态，避免重复操作。参阅[安全边界](security.md#带密执行)。
