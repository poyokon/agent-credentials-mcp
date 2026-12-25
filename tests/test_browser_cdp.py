import base64
import hashlib
import json
import socket
import struct
import sys
import threading
import unittest

if __package__:
    from . import test_controlled as harness
else:
    import test_controlled as harness

from agent_credentials_mcp import browser_cdp


class FakeCDPServer:
    """In-process loopback HTTP + RFC 6455 WebSocket server emulating Chrome CDP."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.stop_event = threading.Event()
        self.targets = []
        self.live_origin = "https://host.invalid"
        self.live_href = "https://host.invalid/other"
        self.after_origin = "https://host.invalid"
        self.after_href = "https://host.invalid/dashboard"
        self.precheck_ok = True
        self.fail_on_insert = False
        self.inserted = []
        self.keys = []
        self.clicked = False
        self.connections = 0
        self.ws_calls = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @property
    def endpoint(self):
        return f"http://127.0.0.1:{self.port}"

    def set_pages(self, *pages):
        self.targets = [
            {
                "id": tid,
                "type": ptype,
                "url": url,
                "webSocketDebuggerUrl": ws or f"ws://127.0.0.1:{self.port}/devtools/page/{tid}",
            }
            for tid, url, ptype, ws in pages
        ]

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _recv_until(self, conn, marker):
        buf = bytearray()
        while marker not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def _recv_exact(self, conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def _send_ws(self, conn, obj):
        payload = json.dumps(obj).encode("utf-8")
        header = bytearray([0x81])
        if len(payload) < 126:
            header.append(len(payload))
        elif len(payload) < 65536:
            header.append(126)
            header.extend(struct.pack("!H", len(payload)))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", len(payload)))
        conn.sendall(bytes(header) + payload)

    def _handle(self, conn):
        conn.settimeout(2.0)
        try:
            head = self._recv_until(conn, b"\r\n\r\n")
            if not head:
                return
            lines = head.decode("iso-8859-1").split("\r\n")
            path = lines[0].split(" ")[1]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if path == "/json/list":
                body = json.dumps(self.targets).encode("utf-8")
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                return
            if headers.get("upgrade", "").lower() != "websocket":
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
                return
            key = headers["sec-websocket-key"]
            accept = base64.b64encode(
                hashlib.sha1((key + browser_cdp.WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            self.ws_calls += 1
            while not self.stop_event.is_set():
                b1, b2 = self._recv_exact(conn, 2)
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                length = b2 & 0x7F
                if length == 126:
                    (length,) = struct.unpack("!H", self._recv_exact(conn, 2))
                elif length == 127:
                    (length,) = struct.unpack("!Q", self._recv_exact(conn, 8))
                mask = self._recv_exact(conn, 4) if masked else None
                data = self._recv_exact(conn, length) if length else b""
                if mask:
                    data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
                if opcode == 0x8:
                    return
                if opcode != 0x1:
                    continue
                msg = json.loads(data.decode("utf-8"))
                mid = msg["id"]
                method = msg["method"]
                if method == "Input.insertText":
                    if self.fail_on_insert:
                        return  # Abruptly drop WS mid-fill
                    self.inserted.append(msg["params"]["text"])
                    self._send_ws(conn, {"id": mid, "result": {}})
                elif method == "Input.dispatchKeyEvent":
                    self.keys.append(msg["params"]["key"])
                    self._send_ws(conn, {"id": mid, "result": {}})
                elif method == "Runtime.evaluate":
                    expr = msg["params"]["expression"]
                    if "__credTargets = {" in expr:
                        val = (
                            {"ok": True, "origin": self.live_origin, "href": self.live_href}
                            if self.precheck_ok
                            else {"ok": False, "reason": "password"}
                        )
                    elif "delete window.__credTargets" in expr:
                        val = {"origin": self.after_origin, "href": self.after_href}
                    elif "b.click()" in expr:
                        self.clicked = True
                        val = True
                    elif "HTMLInputElement" in expr:
                        val = True
                    else:
                        val = None
                    self._send_ws(conn, {"id": mid, "result": {"result": {"value": val}}})
        except Exception:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


class BrowserCdpWire(harness.CliHarness):
    def setUp(self):
        super().setUp()
        self.cdp = FakeCDPServer()
        self.addCleanup(self.cdp.close)

    def call(self, tool, **fields):
        fields.setdefault("confirmed", True)
        return super().call(tool, **fields)

    def test_dialog_requires_allow_response(self):
        self.configure()
        binary = self.root / "dialog"
        binary.write_text(f"#!{sys.executable} -I\n" + """
import sys
from pathlib import Path
assert sys.argv[1] == "-e" and "display dialog" in sys.argv[2]
print(Path(__file__).with_name("answer").read_text())
""")
        binary.chmod(0o700)
        self.config["user_approval"] = dict(mode="macos_dialog", osascript_bin=str(binary))
        self.path.chmod(0o600)
        self.start()
        for answer in ("Cancel", "gave up", "Allow"):
            (self.root / "answer").write_text(answer)
            reply = self.call("credentials_browser_pages", port=self.cdp.port)
            self.assertEqual(reply["isError"], answer != "Allow")
        self.assertEqual(self.cdp.connections, 1)

    def test_approval_before_vault_and_cdp(self):
        self.configure()
        binary = self.root / "approve"
        binary.write_text(f"#!{sys.executable} -I\n" + """
import sys, time
from pathlib import Path
root = Path(__file__).parent
root.joinpath("summary").write_bytes(sys.stdin.buffer.read())
if root.joinpath("slow").exists():
    time.sleep(5)
sys.exit(0 if root.joinpath("allow").exists() else 1)
""")
        binary.chmod(0o700)
        self.config["user_approval"] = dict(mode="command", command=str(binary), timeout=0.4)
        self.path.chmod(0o600)
        self.start()
        summary = self.root / "summary"
        self.cdp.set_pages(("tab", "https://host.invalid/", "page", None))
        for name in ("credentials_browser_pages", "credentials_browser_fill"):
            args = {} if name.endswith("pages") else dict(item_id="one", password_selector="#private")
            for extra in ({}, {"confirmed": False}, {"confirmed": 1}, {"confirmed": "true"}):
                self.assertEqual(super().call(name, **args, **extra), self.denied())
            self.assertFalse(summary.exists())
            for slow in (False, True):
                if slow:
                    (self.root / "slow").touch()
                self.assertEqual(self.call(name, port=self.cdp.port, **args), self.denied())
                self.assertNotIn("private", summary.read_text())
                self.assertEqual(json.loads(summary.read_text())["port"], self.cdp.port)
                summary.unlink()
            (self.root / "slow").unlink()
        self.assertFalse(self.stages())
        self.assertEqual(self.cdp.connections, 0)
        (self.root / "allow").touch()
        for tool in self.rpc("tools/list")["result"]["tools"]:
            if tool["name"].startswith("credentials_browser_"):
                self.assertIn("confirmed", tool["inputSchema"]["required"])
        self.assertFalse(self.call("credentials_browser_pages", port=self.cdp.port)["isError"])
        self.assertFalse(self.call("credentials_browser_fill", port=self.cdp.port, item_id="one")["isError"])

    def configure(self, actions=("use_password",), *, item_ids=None):
        row = dict(self.row, actions=list(actions))
        if item_ids is not None:
            row["item_ids"] = list(item_ids)
        self.policy.write_text(json.dumps([row]))

    def test_auto_fill_and_submit_without_plaintext_leak(self):
        self.cdp.set_pages(
            ("tab-1", "https://host.invalid/other", "page", None),
            ("tab-other", "https://unrelated.invalid/", "page", None),
        )
        self.configure()
        self.start()
        tools = {t["name"]: t for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertIn("credentials_browser_fill", tools)
        self.assertIn("credentials_browser_pages", tools)
        self.assertFalse(tools["credentials_browser_fill"]["annotations"]["readOnlyHint"])
        self.assertTrue(tools["credentials_browser_pages"]["annotations"]["readOnlyHint"])

        # Auto-selects the unique tab matching item's Vaultwarden URI origin (443 normalized).
        reply = self.call("credentials_browser_fill", item_id="one", port=self.cdp.port, submit_enter=True)
        self.assertFalse(reply["isError"])
        body = json.loads(reply["content"][0]["text"])
        self.assertEqual(
            body,
            {
                "status": "submitted",
                "origin": "https://host.invalid",
                "after_origin": "https://host.invalid",
                "navigated": True,
                "filled": ["username", "password"],
            },
        )
        self.assertNotIn(harness.wire.MARK, reply["content"][0]["text"])
        self.assertEqual(self.cdp.inserted, [harness.wire.MARK, harness.wire.MARK])
        self.assertEqual(self.cdp.keys, ["Enter", "Enter"])
        refreshed = ["force" if s == "sync" else s for s in harness.FULL]
        self.assertEqual(self.stages(), refreshed)

    def test_multi_tab_conflict_and_pages_disambiguation(self):
        self.cdp.set_pages(
            ("tab-a", "https://host.invalid/one", "page", None),
            ("tab-b", "https://host.invalid/two", "page", None),
            ("tab-bad-ws", "https://host.invalid/bad", "page", "ws://evil.invalid:9222/devtools/page/x"),
        )
        self.configure(item_ids=["one"])
        self.start()

        # Multiple matching tabs return Conflict before touching WebSocket.
        self.assertEqual(
            self.call("credentials_browser_fill", item_id="one", port=self.cdp.port),
            dict(isError=True, content=[dict(type="text", text="Conflict")]),
        )
        self.assertEqual(self.cdp.ws_calls, 0)

        # credentials_browser_pages lists only valid loopback page targets.
        pages_reply = self.call("credentials_browser_pages", port=self.cdp.port)
        self.assertFalse(pages_reply["isError"])
        self.assertEqual(
            json.loads(pages_reply["content"][0]["text"]),
            {
                "pages": [
                    {"target_id": "tab-a", "origin": "https://host.invalid"},
                    {"target_id": "tab-b", "origin": "https://host.invalid"},
                ]
            },
        )

        # Explicit target_id + submit_selector succeeds.
        reply = self.call(
            "credentials_browser_fill",
            item_id="one",
            port=self.cdp.port,
            target_id="tab-b",
            username_selector="#user",
            password_selector="#pass",
            submit_selector="button[type=submit]",
        )
        self.assertFalse(reply["isError"])
        self.assertTrue(self.cdp.clicked)
        self.assertEqual(json.loads(reply["content"][0]["text"])["status"], "submitted")

    def test_origin_mismatch_precheck_and_uncertain(self):
        self.cdp.set_pages(("tab-1", "https://host.invalid/other", "page", None))
        self.configure()
        self.start()

        # Live origin changed to another site => rejected before any insertText!
        self.cdp.live_origin = "https://phishing.invalid"
        self.assertEqual(self.call("credentials_browser_fill", item_id="one", port=self.cdp.port), self.denied())
        self.assertEqual(self.cdp.inserted, [])

        # DOM precheck failed (e.g. non-password input) => Unavailable, zero writes!
        self.cdp.live_origin = "https://host.invalid"
        self.cdp.precheck_ok = False
        self.assertEqual(self.call("credentials_browser_fill", item_id="one", port=self.cdp.port), self.denied())
        self.assertEqual(self.cdp.inserted, [])

        # Drop WS mid-fill => Uncertain!
        self.cdp.precheck_ok = True
        self.cdp.fail_on_insert = True
        self.assertEqual(
            self.call("credentials_browser_fill", item_id="one", port=self.cdp.port),
            dict(isError=True, content=[dict(type="text", text="Uncertain")]),
        )

    def test_grants_totp_and_port_guards(self):
        self.cdp.set_pages(("tab-1", "https://host.invalid/other", "page", None))
        # Missing use_password hides tools and denies calls.
        self.configure(("record_search",))
        self.start()
        names = {t["name"] for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertNotIn("credentials_browser_fill", names)
        self.assertNotIn("credentials_browser_pages", names)
        self.assertEqual(self.call("credentials_browser_fill", item_id="one", port=self.cdp.port), self.denied())
        self.assertEqual(self.call("credentials_browser_pages", port=self.cdp.port), self.denied())
        self.close()

        # totp_selector requires explicit use_totp grant too; privileged ports rejected.
        self.configure(("use_password",))
        self.start()
        self.assertEqual(
            self.call("credentials_browser_fill", item_id="one", port=self.cdp.port, totp_selector="#otp"),
            self.denied(),
        )
        self.assertEqual(
            self.call("credentials_browser_fill", item_id="one", port=80),
            self.denied(),
        )
        self.close()

        # Non-loopback or bad CDP endpoints rejected.
        for bad in (
            "http://192.168.1.10:9222",
            "http://example.com:9222",
            "https://127.0.0.1:9222",
            "http://127.0.0.1:80",
            "http://127.0.0.1:9222/json",
            "http://user@127.0.0.1:9222",
        ):
            with self.assertRaises(ValueError):
                browser_cdp.parse_endpoint(bad)
        self.assertEqual(
            browser_cdp.parse_endpoint("http://[::1]:9222"),
            ("::1", 9222, "[::1]:9222"),
        )


if __name__ == "__main__":
    unittest.main()
