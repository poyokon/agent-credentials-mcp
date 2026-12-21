# 本机 stdio Preview 验收

## 第二期受控入口与隔离适配器

在本机仓库根目录执行。需要 Python 3.9 以上、uv 0.14.0 和可执行测试脚本的私有临时区。无需网络服务或外部账户。

```sh
python3 -m unittest discover -s tests -v
python3 -B -m unittest discover -s tests -v
python3.12 -I -B -m unittest discover -s tests -v
```

工厂宿主实跑第一条命令，退出码 0，25 项通过。另两条分别在 Python 3.9 和 3.12 通过全部 25 项。包含首版 14 项回归和 11 项新增测试。两套管道测试使用锁文件离线构建并非编辑安装，在仓库外调用已安装入口。测试将 `tests/fake_cli.py` 复制为独立可执行的 security 和 bw，使用真实子进程、虚构数据及隔离的默认状态哨兵。

| 验收项 | tests/test_controlled.py 中的验证 | 观察 |
| --- | --- | --- |
| B1 启动与冻结 | test_startup_arguments_and_safe_errors、test_paths_and_modes、test_closed_config_and_grants、test_defaults_and_frozen_policy | 拒绝额外参数、软链、不安全权限、缺项和非法授权。启动后改文件不改变授权，默认入口仍为 mock |
| B2 隔离与命令 | test_six_tools_isolated、test_concurrent | 六工具均按固定顺序执行，并发目录各自独立且为 0700。核对完整 argv、最小环境、只在登录时出现的密码变量及后续会话。默认哨兵未变 |
| B3 范围与脱敏 | test_invisible_items、test_six_tools_isolated | 排除个人、跨组织、跨集合、无集合及软删除数据。重复集合 ID 去重。搜索和分页只计可见项，URI 去除用户信息、路径、查询和片段后去重排序 |
| B4 新鲜度与错误 | test_no_fallback_on_any_failure | 逐阶段失败、前后身份漂移、锁定、空同步时间、损坏输出及登出故障均不可用。记录命令序列，未越过失败点继续读取。工具响应和审计不含虚构秘密或子进程错误 |
| B5 回收 | test_timeout、test_cancel_signals_eof、test_cancel_during_stuck_logout | 挂起的假程序忽略 SIGTERM，验证子进程消失、登出尝试和目录清理。覆盖重复取消、三个退出信号、EOF 和登出期间取消 |

本次没有调用真实钥匙链、密码库、已有脚本或个人 CLI 缓存。未验证真实二进制版本兼容性、账户交互、网络同步、外部吊销、系统级主体认证及不可处理故障后的清理。无 HTTP 入口，未部署、推送或发布。详见[威胁模型](security.md)。

## 首版离线 Preview 验收记录

本报告只覆盖随包合成数据和独立 stdio 管道。无需端口、SSH、容器、共享池或远程健康检查。如果验收平台要求 HTTP 探针，需要先提供离线报告型验收通道。当前服务没有 HTTP 入口。

### 复现

在本地仓库根目录执行。需要 Python、uv 0.14.0 和可写的私有临时目录。

```sh
python3.12 -I -B -m unittest discover -s tests -v
python3 -m unittest discover -s tests -v
```

测试会在新目录中使用当前解释器、空缓存与锁文件离线构建并非编辑安装。安装检查不依赖仓库已有虚拟环境。协议测试从临时目录调用安装后的命令，另用 tests/slow.py 在独立进程注入等待及失败。人工复验见[安装指南](install.md)。

### 实跑结果

工厂宿主运行第二条命令，退出码 0，14 项通过。Python 3.12 隔离模式也通过全部 14 项。另一次临时安装的管道演示协商到 2025-11-25，列出六个只读工具，搜索 mail 只返回 one，下一偏移为空。审计事件仅记录 search 与 ok。

| 验收项 | 证据入口 | 观察 |
| --- | --- | --- |
| A1 安装与协议 | test_stdio.Wire.test_installed_tools | 实际入口握手、发现、六工具成功及拒绝 |
| A2 主体与范围 | test_access.Access、test_no_oracles_or_admin_inputs | 自报身份、错误组织、同名集合、个人项、跨集合及直查 ID 均无越权结果，计数与分页只基于可见项 |
| A3 数据新鲜度 | test_faults_never_reuse_snapshot、test_success_then_failure_no_fallback | 登录、账号、服务器、同步前后、读取和登出故障均关闭读取或丢弃结果，失败不复用前次快照 |
| A4 隔离与清理 | test_concurrent_sessions、test_cancel、test_eof、test_terminate | 并发目录独立且为 0700，模拟默认状态哨兵未变，可处理退出无任务目录残留，单元测试核对登出 |
| A5 脱敏 | test_backend_error_redacted_on_wire、test_access.Access | 模拟密码、URI 参数、异常、输入标记未进入工具结果、错误或审计 |
| A6 强隔离门控 | test_default_deny_and_real_gate、test_installed_tools | 无主体或无授权默认拒绝，仿造环境不能切换真实后端 |

未验证真实主体传递、系统隔离、真实 CLI 或钥匙链、外部客户端兼容性、强杀后清理及远程部署。默认状态使用合成哨兵验证，未读取任何个人客户端状态。无推送、合并、发布或线上切换。
