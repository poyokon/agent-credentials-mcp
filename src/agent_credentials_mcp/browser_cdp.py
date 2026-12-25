"""Zero-dependency loopback CDP client for zero-plaintext browser login filling."""
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import struct
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import delivery, maintenance, projection

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HTTP_BYTES = 2 * 1024 * 1024
MAX_WS_BYTES = 4 * 1024 * 1024
ACTIONS = frozenset({"browser_pages", "browser_fill"})


def canonical_origin(value):
    """Normalize an HTTP(S) URL or origin to scheme://host[:non-default-port]."""
    if not isinstance(value, str) or not value or any(ord(c) < 33 or c == "\\" for c in value):
        raise ValueError
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise ValueError
    if parts.username is not None or parts.password is not None:
        raise ValueError
    # Validate authority syntax via projection.origin.
    projection.origin(value)
    host = parts.hostname.lower()
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        formatted = host
    else:
        formatted = f"[{host}]"
    port = parts.port
    default_port = 443 if scheme == "https" else 80
    if port is None or port == default_port:
        return f"{scheme}://{formatted}"
    return f"{scheme}://{formatted}:{port}"


def item_origins(uris):
    """Extract normalized HTTP(S) origins from a Vaultwarden login item's uris."""
    found = set()
    for row in uris or ():
        if not isinstance(row, dict) or not isinstance(row.get("uri"), str):
            continue
        raw = row["uri"]
        if "?" in raw or "#" in raw or "@" in raw:
            continue
        try:
            found.add(canonical_origin(raw))
        except ValueError:
            continue
    return frozenset(found)


def parse_endpoint(value):
    """Accept only http://127.0.0.1:<port> or http://[::1]:<port> (1024-65535)."""
    if (not isinstance(value, str) or not value or "?" in value or "#" in value
            or "@" in value or "\\" in value):
        raise ValueError
    parts = urlsplit(value)
    if parts.scheme != "http" or parts.path not in ("", "/") or not parts.hostname:
        raise ValueError
    addr = ipaddress.ip_address(parts.hostname)
    if not addr.is_loopback:
        raise ValueError
    port = parts.port
    if port is None or not 1024 <= port <= 65535:
        raise ValueError
    host_header = f"[{addr}]:{port}" if addr.version == 6 else f"{addr}:{port}"
    return str(addr), port, host_header


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 9222
    host_header: str = "127.0.0.1:9222"
    timeout: float = 15.0

    @classmethod
    def for_port(cls, port=9222, timeout=15.0):
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ValueError
        return cls("127.0.0.1", port, f"127.0.0.1:{port}", float(timeout))


def _ws_path(ws_url, expected_host, expected_port):
    if not isinstance(ws_url, str) or "?" in ws_url or "#" in ws_url:
        raise ValueError
    parts = urlsplit(ws_url)
    if parts.scheme != "ws" or not parts.hostname or parts.port != expected_port:
        raise ValueError
    addr = ipaddress.ip_address(parts.hostname)
    if not addr.is_loopback or str(addr) != expected_host:
        raise ValueError
    if not parts.path.startswith("/devtools/"):
        raise ValueError
    return parts.path


async def _http_get_json(cfg, path):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(cfg.host, cfg.port), timeout=cfg.timeout)
    try:
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {cfg.host_header}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=cfg.timeout)
        raw = await asyncio.wait_for(reader.read(MAX_HTTP_BYTES + 1), timeout=cfg.timeout)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    if len(raw) > MAX_HTTP_BYTES or b"\r\n\r\n" not in raw:
        raise ValueError
    head, body = raw.split(b"\r\n\r\n", 1)
    lines = head.decode("iso-8859-1").split("\r\n")
    if not lines or " 200 " not in lines[0]:
        raise ConnectionError
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip().lower()
    if headers.get("transfer-encoding") == "chunked":
        body = _decode_chunked(body)
    return json.loads(body.decode("utf-8"))


def _decode_chunked(data):
    out = bytearray()
    pos = 0
    while True:
        end = data.find(b"\r\n", pos)
        if end == -1:
            raise ValueError
        size = int(data[pos:end].split(b";", 1)[0], 16)
        pos = end + 2
        if size == 0:
            return bytes(out)
        if pos + size + 2 > len(data) or len(out) + size > MAX_HTTP_BYTES:
            raise ValueError
        out.extend(data[pos:pos + size])
        pos += size + 2


class CDPConnection:
    """Minimal RFC 6455 client WebSocket over loopback TCP for CDP page commands."""

    def __init__(self, reader, writer, timeout):
        self.reader = reader
        self.writer = writer
        self.timeout = timeout
        self._next_id = 1

    @classmethod
    async def connect(cls, cfg, ws_url):
        path = _ws_path(ws_url, cfg.host, cfg.port)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(cfg.host, cfg.port), timeout=cfg.timeout)
        try:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {cfg.host_header}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=cfg.timeout)
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=cfg.timeout)
            lines = head.decode("iso-8859-1").split("\r\n")
            if not lines or " 101 " not in lines[0]:
                raise ConnectionError
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            expected = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            if headers.get("sec-websocket-accept") != expected:
                raise ConnectionError
            return cls(reader, writer, cfg.timeout)
        except BaseException:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise

    async def close(self):
        try:
            await self._write_frame(0x8, b"")
        except Exception:
            pass
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except Exception:
            pass

    async def _write_frame(self, opcode, payload):
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.writer.write(bytes(header) + masked)
        await asyncio.wait_for(self.writer.drain(), timeout=self.timeout)

    async def _read_frame(self, deadline):
        async def exact(n):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise asyncio.TimeoutError
            return await asyncio.wait_for(self.reader.readexactly(n), timeout=rem)

        b1, b2 = await exact(2)
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", await exact(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", await exact(8))
        if length > MAX_WS_BYTES:
            raise ValueError
        mask = await exact(4) if masked else None
        data = await exact(length) if length else b""
        if mask:
            data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        return fin, opcode, data

    async def _read_message(self, deadline):
        chunks = bytearray()
        while True:
            fin, opcode, data = await self._read_frame(deadline)
            if opcode == 0x9:  # Ping
                await self._write_frame(0xA, data)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                raise EOFError
            if opcode in (0x1, 0x0):
                if len(chunks) + len(data) > MAX_WS_BYTES:
                    raise ValueError
                chunks.extend(data)
                if fin:
                    return json.loads(chunks.decode("utf-8"))
                continue
            raise ValueError

    async def send(self, method, params=None):
        msg_id = self._next_id
        self._next_id += 1
        body = {"id": msg_id, "method": method}
        if params is not None:
            body["params"] = params
        await self._write_frame(0x1, json.dumps(body, separators=(",", ":")).encode("utf-8"))
        deadline = time.monotonic() + self.timeout
        while True:
            msg = await self._read_message(deadline)
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError("cdp error")
                return msg.get("result", {})

    async def eval_json(self, expression):
        res = await self.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": False},
        )
        if res.get("exceptionDetails"):
            raise RuntimeError("eval error")
        return res.get("result", {}).get("value")


PRECHECK_JS = """(function(cfg) {
  function vis(el) {
    if (!el || el.disabled || el.readOnly) return false;
    var r = el.getBoundingClientRect();
    var s = window.getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
  }
  function pickOne(sel) {
    var list = document.querySelectorAll(sel);
    return list.length === 1 ? list[0] : null;
  }
  function isUserInput(el) {
    if (!el || el.tagName !== "INPUT") return false;
    var t = (el.type || "text").toLowerCase();
    return (t === "text" || t === "email" || t === "tel" || t === "username") && vis(el);
  }
  function isOtpInput(el) {
    if (!el || el.tagName !== "INPUT") return false;
    var t = (el.type || "text").toLowerCase();
    return (t === "text" || t === "tel" || t === "number" || t === "password") && vis(el);
  }
  var pw = null;
  if (cfg.want_pw) {
    if (cfg.pw_sel) {
      pw = pickOne(cfg.pw_sel);
      if (!pw || pw.tagName !== "INPUT" || (pw.type || "").toLowerCase() !== "password" || !vis(pw)) {
        return {ok: false, reason: "password"};
      }
    } else {
      var pws = Array.prototype.filter.call(document.querySelectorAll('input[type="password"]'), vis);
      if (pws.length !== 1) return {ok: false, reason: "password_auto"};
      pw = pws[0];
    }
  }
  var un = null;
  if (cfg.want_un) {
    if (cfg.un_sel) {
      un = pickOne(cfg.un_sel);
      if (!isUserInput(un)) return {ok: false, reason: "username"};
    } else {
      var scope = (pw && pw.form) ? pw.form : document;
      var uns = Array.prototype.filter.call(scope.querySelectorAll("input"), isUserInput);
      if (uns.length === 1) un = uns[0];
      else if (uns.length > 1 && pw) {
        var before = uns.filter(function(el) {
          return Boolean(el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
        });
        if (before.length >= 1) un = before[before.length - 1];
      }
      if (!un) return {ok: false, reason: "username_auto"};
    }
  }
  var otp = null;
  if (cfg.otp_sel) {
    otp = pickOne(cfg.otp_sel);
    if (!isOtpInput(otp)) return {ok: false, reason: "totp"};
  }
  var btn = null;
  if (cfg.submit_sel) {
    btn = pickOne(cfg.submit_sel);
    if (!btn || !vis(btn)) return {ok: false, reason: "submit"};
  }
  if (!pw && !un && !otp) return {ok: false, reason: "nothing"};
  window.__credTargets = {un: un, pw: pw, otp: otp, btn: btn};
  return {ok: true, origin: window.location.origin, href: window.location.href};
})"""


FOCUS_TARGET_JS = """(function(key, expectPassword) {
  var bag = window.__credTargets;
  if (!bag || !bag[key]) return false;
  var el = bag[key];
  if (el.disabled || el.readOnly) return false;
  if (expectPassword && (el.tagName !== "INPUT" || (el.type || "").toLowerCase() !== "password")) return false;
  var desc = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
  if (desc && desc.set) desc.set.call(el, "");
  else el.value = "";
  el.dispatchEvent(new Event("input", {bubbles: true}));
  el.dispatchEvent(new Event("change", {bubbles: true}));
  el.focus();
  return document.activeElement === el;
})"""


CLEANUP_JS = """(function() {
  try { delete window.__credTargets; } catch (e) {}
  return {origin: window.location.origin, href: window.location.href};
})()"""


async def list_pages(cfg):
    rows = await _http_get_json(cfg, "/json/list")
    if not isinstance(rows, list):
        raise ValueError
    pages = []
    for row in rows:
        if not isinstance(row, dict) or row.get("type") != "page":
            continue
        tid = row.get("id")
        ws_url = row.get("webSocketDebuggerUrl")
        url = row.get("url")
        if not isinstance(tid, str) or not tid or not isinstance(ws_url, str):
            continue
        try:
            _ws_path(ws_url, cfg.host, cfg.port)
            orig = canonical_origin(url)
        except ValueError:
            continue
        pages.append({"target_id": tid, "origin": orig, "ws_url": ws_url})
    return pages


async def browser_pages(cfg):
    pages = await list_pages(cfg)
    return {"pages": [{"target_id": p["target_id"], "origin": p["origin"]} for p in pages]}


async def browser_fill(cfg, args, data):
    allowed = data["origins"]
    if not allowed:
        raise PermissionError
    pages = await list_pages(cfg)
    if "target_id" in args:
        matches = [p for p in pages if p["target_id"] == args["target_id"]]
        if len(matches) != 1 or matches[0]["origin"] not in allowed:
            raise PermissionError
        target = matches[0]
    else:
        matches = [p for p in pages if p["origin"] in allowed]
        if not matches:
            raise PermissionError
        if len(matches) > 1:
            raise maintenance.Conflict
        target = matches[0]

    if "totp_selector" in args and "username_selector" not in args and "password_selector" not in args:
        want_pw = args.get("fill_password", False)
        want_un = args.get("fill_username", False)
    else:
        want_pw = True if "password_selector" in args else args.get("fill_password", True)
        if "username_selector" in args:
            want_un = True
        elif "fill_username" in args:
            want_un = args["fill_username"]
        else:
            want_un = bool(data.get("username"))
    if want_pw and not data.get("password"):
        raise PermissionError
    if want_un and not data.get("username"):
        raise PermissionError
    totp_code = None
    if "totp_selector" in args:
        if not data.get("totp"):
            raise PermissionError
        totp_code = delivery.totp(data["totp"], time.time())

    conn = await CDPConnection.connect(cfg, target["ws_url"])
    touched = False
    try:
        pre_cfg = json.dumps({
            "want_un": bool(want_un),
            "want_pw": bool(want_pw),
            "un_sel": args.get("username_selector"),
            "pw_sel": args.get("password_selector"),
            "otp_sel": args.get("totp_selector"),
            "submit_sel": args.get("submit_selector"),
        })
        pre = await conn.eval_json(f"{PRECHECK_JS}({pre_cfg})")
        if not isinstance(pre, dict) or pre.get("ok") is not True:
            raise PermissionError
        live_origin = canonical_origin(pre.get("origin", ""))
        if live_origin not in allowed:
            raise PermissionError
        before_href = pre.get("href", "")

        filled = []
        touched = True
        steps = []
        if want_un:
            steps.append(("un", "username", data["username"], False))
        if want_pw:
            steps.append(("pw", "password", data["password"], True))
        if totp_code is not None:
            steps.append(("otp", "totp", totp_code, False))

        for key, label, secret, is_pw in steps:
            ok = await conn.eval_json(
                f"{FOCUS_TARGET_JS}({json.dumps(key)}, {'true' if is_pw else 'false'})"
            )
            if ok is not True:
                raise RuntimeError("focus failed")
            await conn.send("Input.insertText", {"text": secret})
            filled.append(label)

        submitted = False
        if "submit_selector" in args:
            clicked = await conn.eval_json(
                "(function(){ var b = window.__credTargets && window.__credTargets.btn;"
                " if (!b || b.disabled) return false; b.click(); return true; })()"
            )
            if clicked is not True:
                raise RuntimeError("submit click failed")
            submitted = True
        elif args.get("submit_enter"):
            for ev in (
                {
                    "type": "keyDown",
                    "key": "Enter",
                    "code": "Enter",
                    "text": "\r",
                    "windowsVirtualKeyCode": 13,
                    "nativeVirtualKeyCode": 13,
                },
                {
                    "type": "keyUp",
                    "key": "Enter",
                    "code": "Enter",
                    "windowsVirtualKeyCode": 13,
                    "nativeVirtualKeyCode": 13,
                },
            ):
                await conn.send("Input.dispatchKeyEvent", ev)
            submitted = True

        if submitted:
            await asyncio.sleep(0.3)

        after_origin = live_origin
        navigated = False
        try:
            after = await conn.eval_json(CLEANUP_JS)
            if isinstance(after, dict):
                try:
                    after_origin = canonical_origin(after.get("origin", ""))
                except ValueError:
                    pass
                navigated = after.get("href", before_href) != before_href
        except Exception:
            # Page may already be navigating away right after submit.
            navigated = submitted

        return {
            "status": "submitted" if submitted else "filled",
            "origin": live_origin,
            "after_origin": after_origin,
            "navigated": navigated,
            "filled": filled,
        }
    except PermissionError:
        try:
            await conn.eval_json(CLEANUP_JS)
        except Exception:
            pass
        raise
    except (Exception, asyncio.CancelledError):
        if touched:
            raise maintenance.Uncertain from None
        raise
    finally:
        await conn.close()
