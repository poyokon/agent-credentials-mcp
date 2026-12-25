# 本机 CDP 浏览器受控填密

列页和填密均需 `use_password` 授权及用户对本次操作的明确同意。每次调用必须传布尔值 `confirmed=true`。缺省、字符串、数字和 false 都会被拒绝。列页授权不自动覆盖填密，提交表单和使用 TOTP 也应在用户同意的范围内。

可在 [config.json](install.md#用户授权与个人库) 设置 `user_approval`。外部确认在读取密码库或连接 CDP 之前完成。摘要显示动作、组织和集合 ID、本机地址和端口，以及调用中已有的条目和标签页 ID、提交和 TOTP 标记。此时无法读取页面标题或实时域名。取消、超时或拒绝后停止，不降级。未配置时由调用方负责取得真实授权。

## 启动专用 Chrome Profile

启动一个仅限 Agent 使用的独立 Chrome Profile（不要在日常主力 Chrome 上开启 CDP）：

```sh
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --user-data-dir="$HOME/.local/share/agent-chrome-profile" \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port=9222
```

## 工具用法

- `credentials_browser_pages(organization_id, collection_id, confirmed=true, port=9222)`：只读列出本机 `127.0.0.1:<port>` 浏览器中打开的页面（仅返回 `target_id` 与归一化 `origin`），用于同站点多标签消歧。
- `credentials_browser_fill(organization_id, collection_id, item_id, confirmed=true, ...)`：
  - 可选 `port`（1024–65535，默认 `9222`，固定仅连 `127.0.0.1`）。
  - 省略 `target_id` 时自动匹配当前唯一一个 `origin` 命中条目 `uris` 的页面（多于 1 个返回 `Conflict`）。
  - 省略 `username_selector` / `password_selector` 时自动定位页面唯一可见的 `<input type="password">` 及同表单用户名框；两步登录或特殊页面可显式传入选择器，并可传 `totp_selector`（另需 `use_totp` 权限）、`submit_selector` 或 `submit_enter: true`。
  - 只返回公开状态：`{"status": "submitted"|"filled", "origin": "...", "after_origin": "...", "navigated": true|false, "filled": [...]}`。

## 安全校验与边界

- **先登出再连浏览器**。填密获准后先走独立 Bitwarden CLI 会话强制同步、核验集合/条目权限并取密，登出销毁临时目录后再连接本机 `127.0.0.1:<port>`。列页无需密码库会话。
- **实时同源校验**：直接读取标签页顶层 `window.location.origin`，必须精确命中条目在 Vaultwarden 登记的 `uris`（自动归一化 `:443`/`:80`），拒绝填到错域名或无 URI 条目。
- **输入框与异常边界**：密码目标必须为可见、可编辑的 `<input type="password">`，清空预填值后通过 CDP `Input.insertText` 注入（兼容 React/Vue/原生表单）。写入前失败返回 `Unavailable`/`Conflict`；开始写入后的异常或断连返回 `Uncertain`，禁止自动重试。

运行 `python3 -B -m unittest tests.test_browser_cdp -v` 验证离线 Fake CDP 测试。
