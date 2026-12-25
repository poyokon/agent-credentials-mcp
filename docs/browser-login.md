# 本机 CDP 浏览器受控填密

面向**本机可信环境下的 Agent 自动登录**：**无需修改 `config.json`、无需新增策略开关、无需每站编写脚本或逐次签发 `ticket`**。只要目标集合（或条目白名单）已有 `use_password` 权限，即自动开放 `credentials_browser_fill` 与 `credentials_browser_pages`，固定只连本机 `127.0.0.1:<port>`（默认端口 `9222`），**密码明文不进入 LLM 上下文、工具返回值或审计日志**。

## 启动专用 Chrome Profile

启动一个仅限 Agent 使用的独立 Chrome Profile（不要在日常主力 Chrome 上开启 CDP）：

```sh
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --user-data-dir="$HOME/.local/share/agent-chrome-profile" \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9222
```

## 工具用法

- `credentials_browser_pages(organization_id, collection_id, port=9222)`：只读列出本机 `127.0.0.1:<port>` 浏览器中打开的页面（仅返回 `target_id` 与归一化 `origin`），用于同站点多标签消歧。
- `credentials_browser_fill(organization_id, collection_id, item_id, ...)`：
  - 可选 `port`（1024–65535，默认 `9222`，固定仅连 `127.0.0.1`）。
  - 省略 `target_id` 时自动匹配当前唯一一个 `origin` 命中条目 `uris` 的页面（多于 1 个返回 `Conflict`）。
  - 省略 `username_selector` / `password_selector` 时自动定位页面唯一可见的 `<input type="password">` 及同表单用户名框；两步登录或特殊页面可显式传入选择器，并可传 `totp_selector`（另需 `use_totp` 权限）、`submit_selector` 或 `submit_enter: true`。
  - 只返回公开状态：`{"status": "submitted"|"filled", "origin": "...", "after_origin": "...", "navigated": true|false, "filled": [...]}`。

## 安全校验与边界

- **先登出再连浏览器**：每次调用先走独立 Bitwarden CLI 会话强制同步、核验集合/条目权限并取密，登出销毁临时目录后再连接本机 `127.0.0.1:<port>`。
- **实时同源校验**：直接读取标签页顶层 `window.location.origin`，必须精确命中条目在 Vaultwarden 登记的 `uris`（自动归一化 `:443`/`:80`），拒绝填到错域名或无 URI 条目。
- **输入框与异常边界**：密码目标必须为可见、可编辑的 `<input type="password">`，清空预填值后通过 CDP `Input.insertText` 注入（兼容 React/Vue/原生表单）。写入前失败返回 `Unavailable`/`Conflict`；开始写入后的异常或断连返回 `Uncertain`，禁止自动重试。

运行 `python3 -B -m unittest tests.test_browser_cdp -v` 验证离线 Fake CDP 测试。
