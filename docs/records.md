# 五类记录与受控使用

按[安装说明](install.md)配置独占 stdio。所有调用带 organization_id、collection_id。工具名去掉 `credentials_` 即策略动作。旧授权不包含新增动作，旧 check_access 仍限原动作。开放工具列表仅说明主体在至少一个集合有该授权。实际调用还要检查完整范围。一个主体可有多行授权，按并集生效。

```json
[
  {"subject":"reader","organization_id":"org-a","collection_id":"blue",
   "actions":["record_search","record_detail","use_password"],"item_ids":["one"]}
]
```

item_ids 是非空精确白名单，仅适用于条目动作和两种搜索。先过滤再分页。省略则授权整个集合，同一动作的宽授权不会被窄授权抵消。创建需集合授权。复制和移动会改变其他人可访问的数据，须单独批准。移动须同组织、原集合和目标集合都授权该条目，始终独占单个集合。组织、集合、条目和引用 ID 使用小写字母、数字、下划线或连字符，至多 64 字符。新记录命令中的实体 ID 不以连字符开头。

## 工具

下表中“版本”表示 item_id 和从详情或搜索获得的 expected_revision_date。记录写成功后返回公开 ID、标签、类型、版本、回收站状态及动作。结果中不会返回私有输入。

| 工具 | 参数与语义 |
| --- | --- |
| credentials_record_search | 可选 record_type、公开标签 query、offset、limit 和 trashed。默认活动项，true 仅查回收站 |
| credentials_record_detail | item_id，可选 trashed。返回已设置的字段种类、备注存在性、字段数、附件数和收藏、文件夹标记 |
| credentials_record_create | 公开 name、record_type、input_ref。登录或 SSH 可省略引用以生成密码或密钥 |
| credentials_record_update | 版本，至少提供 name 或 input_ref。只改提供的字段，密码与密钥走专用工具 |
| credentials_record_copy | 版本、新 name。同集合复制，拒绝带附件、密码历史或通行密钥的来源，防止复制缺项 |
| credentials_record_trash | 版本，只移入回收站 |
| credentials_record_restore | 回收站版本，要求仍能核实组织和独占集合 |
| credentials_ssh_import | 版本、input_ref，导入替换 Ed25519 私钥 |
| credentials_ssh_rotate | 版本，生成新 Ed25519 并替换 |
| credentials_ssh_public | item_id，从私钥派生无注释的公钥和 SHA256 指纹，不返回库中任意字符串 |
| credentials_field_set | 版本、input_ref，按唯一字段名新增或同类型更新 |
| credentials_attachment_add | 版本、input_ref，上传 upload.bin，重名拒绝，回读内容必须相同 |
| credentials_favorite_set | 版本、布尔 favorite，作用于服务账号 |
| credentials_folder_set | 版本、input_ref，指定账号内已存在文件夹或解除归档 |
| credentials_collection_move | 版本、目标 destination_id，覆盖条目的集合归属 |
| credentials_use_password | item_id、purpose、ticket，使用登录密码 |
| credentials_use_api_key | 同上，使用管理员指定的唯一隐藏字段 |
| credentials_use_ssh_key | 同上，使用 SSH 私钥 |
| credentials_use_totp | 同上，仅交付当期六位码，支持 Base32 种子、SHA1、30 秒，不解析 URI |

登录密码轮换使用原 credentials_rotate_password 和 generate=true。所有轮换只改变密码库，未验证目标系统或公钥部署。现有超时、版本冲突及不确定写入规则见[故障处理](security.md)。跨进程与外部客户端仍有检查到写入之间的竞争窗口。

## 私有输入

管理员在服务账号专用目录放置 0600 JSON 对象，以非秘密 input_ref 索引。配置 inputs_path 指向它。每项精确绑定 subject、action、两级范围和本次请求提供的 name、record_type、item_id、expected_revision_date。不要在 MCP 参数、环境变量、命令行、聊天、源码或日志放置私有值。示例仅用合成内容。

```json
{
  "demo": {
    "subject":"reader","action":"record_create","organization_id":"org-a",
    "collection_id":"blue","record_type":"secureNote","name":"Demo",
    "value":{"notes":"SYNTHETIC"}
  }
}
```

记录 value 是下表字段组成的平面对象。可含 notes，未传保留，null 清空可空文本，空数组清空 uris。SSH 创建导入仅提供 privateKey，备注可在后续更新。管理员须核对输入真实性，引用随进程加载，使用后及时撤销。引用本身不能替代授权，创建引用可重复使用，应在一次任务后关闭管道。

| record_type / CLI type | 私有值 |
| --- | --- |
| login / 1 | username、password（仅创建，省略生成 32 位）、totp、uris（同旧 URI 限制） |
| secureNote / 2 | notes |
| card / 3 | cardholderName、brand、number、expMonth、expYear、code |
| identity / 4 | title、firstName、middleName、lastName、address1、address2、address3、city、state、postalCode、country、company、email、phone、ssn、username、passportNumber、licenseNumber |
| sshKey / 5 | privateKey 为无口令 OpenSSH Ed25519 文本，含末尾换行。ssh_import 同格式 |

field_set 的 value 为含 name、type、value 的对象。type 取 0 文本、1 隐藏、2 布尔，布尔值用字符串 true 或 false。实测 bw 2026.11.2 更新隐藏字段时会将旧值写入库内密码历史。回读只接受历史未变或在原历史前新增一条与被替换字段相符的记录。历史被截断或改写时返回 Uncertain，须独立核对，不能自动重试。

attachment_add 的 value 为 Base64 字符串，解码后 1 字节至 1 MiB。folder_set 的 value 为管理员指定的文件夹 ID 或 null。mock 的文件夹 ID 为 fixture-folder。仅提供条目归档与集合迁移，不创建、重命名或删除账号文件夹与组织集合，不永久删除附件或条目。

## 一次性使用

配置 consumers_path 指向独立的 0600 JSON。示例票据已过期。每个票据用新的非秘密 ID，expires 为 Unix 秒。API Key 票据额外要求 field 指定隐藏字段名。

```json
{
  "ledger":"/example/private/spent",
  "tickets":{"job1":{
    "subject":"reader","organization_id":"org-a","collection_id":"blue",
    "item_id":"one","action":"use_password","purpose":"demo","expires":1,
    "consumer":"/example/trusted/demo"
  }}
}
```

消费端是管理员审核并预置的固定可执行文件，每个操作固定唯一目标。禁止绑定解释器、命令转发器、可选目标或记录输入的软件。服务完成登录、同步、授权、取值和会话清理后，在空白工作目录、精简环境下无参数启动它。stdin 仅有 UTF-8 字节，以 EOF 结束。消费端必须校验目标、完成操作后静默返回 0。任何输出、超时（5 秒）或非零退出均不返回内容，按 Uncertain 处置。服务无法阻止受信任程序主动泄露、派生后台进程或谎报成功，须由部署侧独立约束网络、文件、日志和系统权限。

ledger 是管理员控制的持久 0700 目录，所有实例共用同一本机文件系统。运行前以独占创建文件占用票据，失败、重启、取消均不释放。禁止清空、回滚或跨主机复制后复用。主机断电、存储回滚或外部系统异常时先撤销旧票。回显拒绝不能撤销消费端已发生的操作。不得自动重试。

## 后端边界

本地核对 bw 2026.11.2 的命令帮助和序列化代码。list items --trash、restore item、edit item-collections、create attachment --file 以及 get attachment --raw 有对应命令。集合列表导出可能省略 readOnly、hidePasswords，缺失时无法据其证明远端权限。部署前必须独立确认专用账号的可写和可见范围，仅在明确授权的隔离集合验证。权限标记显式受限时拒绝相应操作。部分服务端可能不保留回收站集合 ID、限制附件、禁止 SSH 或不回传完整字段。失败以实际回读为准，不能将 CLI 帮助、mock 或假 CLI 通过视为真实 Vaultwarden 能力证明。
