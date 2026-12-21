# 离线 Preview 验收

本报告只覆盖随包合成数据和独立 stdio 管道。无需端口、SSH、容器、共享池或远程健康检查。如果验收平台要求 HTTP 探针，需要先提供离线报告型验收通道。当前服务没有 HTTP 入口。

## 复现

在本地仓库根目录执行。需要 Python、uv 0.14.0 和可写的私有临时目录。

```sh
python3.12 -I -B -m unittest discover -s tests -v
python3 -m unittest discover -s tests -v
```

测试会在新目录中使用当前解释器、空缓存与锁文件离线构建并非编辑安装。安装检查不依赖仓库已有虚拟环境。协议测试从临时目录调用安装后的命令，另用 tests/slow.py 在独立进程注入等待及失败。人工复验见[安装指南](install.md)。

## 实跑结果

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
