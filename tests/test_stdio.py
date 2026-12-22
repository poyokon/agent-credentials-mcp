import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import unittest
from importlib.metadata import distributions
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARK = "FAKE-SECRET-MARKER"
BASE = {"organization_id": "org-a", "collection_id": "blue"}
CASES = {
    "credentials_status": {},
    "credentials_sync": {},
    "credentials_search": {"query": "mail"},
    "credentials_get_metadata": {"item_id": "one"},
    "credentials_list_collections": {},
    "credentials_check_access": {"action": "get_metadata", "item_id": "one"},
}


class WireHarness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.env = {"HOME": tmp.name, "TMPDIR": tmp.name, "PATH": os.defpath,
                   "UV_PROJECT_ENVIRONMENT": str(cls.root / ".venv")}
        uv = shutil.which("uv")
        if not uv:
            raise RuntimeError("uv required for offline package check")
        subprocess.run([uv, "--no-config", "--offline", "--no-cache", "sync", "--locked",
                        "--no-editable", "--no-python-downloads", "--python", sys.executable],
                       cwd=ROOT, env=cls.env, check=True, timeout=30)
        cls.bin = cls.root / ".venv" / "bin" / "agent-credentials-mcp"
        cls.module = [cls.bin.with_name("python"), "-I", "-B", "-m", "agent_credentials_mcp"]

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sessions = self.root / "sessions"
        self.sessions.mkdir(mode=0o700)
        self.sentinel = self.root / "fake-default"
        self.sentinel.write_text(MARK)
        self.caller = dict(self.env, BW_SESSION=MARK, BW_RO_PASSWORD=MARK,
                           BITWARDENCLI_APPDATA_DIR=str(self.sentinel),
                           CREDENTIALS_BACKEND="bitwarden-cli", CREDENTIALS_SUBJECT="attacker",
                           CREDENTIALS_POLICY=MARK, EXTRA=MARK)
        self.policy = self.root / "policy"
        self.row = dict(BASE, subject="reader",
                        actions=[k.removeprefix("credentials_") for k in CASES])
        self.policy.write_text(json.dumps([self.row]))
        self.path = self.root / "config"
        self.config = dict(subject="reader", policy_path=str(self.policy),
                           runtime_root=str(self.sessions), backend="mock")

    def start(self, fault=None):
        self.path.write_text(json.dumps(self.config))
        cmd = [self.bin]
        if fault:
            cmd = [self.bin.with_name("python"), "-I", "-B", ROOT / "tests" / "slow.py", fault]
        cmd.extend(["--config", self.path])
        self.proc = subprocess.Popen(cmd, cwd=self.root, env=self.caller, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.addCleanup(self.close)
        self.assertIn("error", self.rpc("tools/list"))
        reply = self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                        "clientInfo": {"name": MARK, "version": "1"}})
        self.assertEqual(reply["result"]["protocolVersion"], "2025-11-25")
        self.send("notifications/initialized", {}, None)

    def close(self):
        if self.proc.stdout.closed:
            return
        if self.proc.poll() is None:
            self.proc.stdin.close()
        try:
            code = self.proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        finally:
            self.proc.stdin.close()
            with self.proc.stdout, self.proc.stderr:
                out, err = self.proc.stdout.read(), self.proc.stderr.read()
        self.assertEqual(code, 0)
        self.assertEqual(out, b"")
        self.assertNotIn(MARK.encode(), err)
        for line in err.splitlines():
            self.assertEqual(set(json.loads(line)), {"action", "outcome"})
        self.assertEqual(self.sentinel.read_text(), MARK)
        self.assertEqual(list(self.sessions.iterdir()), [])

    def send(self, method, params, key=7):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if key is not None:
            msg["id"] = key
        self.proc.stdin.write(json.dumps(msg).encode() + b"\n")

    def receive(self, stream):
        self.assertTrue(select.select([stream], [], [], 4)[0], "stdio timed out")
        line = stream.readline()
        self.assertNotIn(MARK.encode(), line)
        self.assertNotIn(b"token=", line)
        self.assertNotIn(b"Traceback", line)
        return json.loads(line)

    def rpc(self, method, params=None):
        self.send(method, params or {})
        reply = self.receive(self.proc.stdout)
        self.assertEqual(reply["id"], 7)
        self.assertEqual(reply["jsonrpc"], "2.0")
        return reply

    def call(self, tool, **fields):
        return self.rpc("tools/call", {"name": tool, "arguments": {**BASE, **fields},
                                       "_meta": {"subject": MARK}})["result"]

    def denied(self):
        return {"isError": True, "content": [{"type": "text", "text": "Unavailable"}]}


class Wire(WireHarness):
    def test_installed_entry_point(self):
        self.assertTrue(self.bin.is_file() and os.access(self.bin, os.X_OK))
        for name in ("credentials-mcp", "credentials-mcp-controlled"):
            self.assertFalse(os.path.lexists(self.bin.with_name(name)))
        site, = (self.bin.parents[1] / "lib").glob("python*/site-packages")
        dist, = distributions(name="agent-credentials-mcp", path=[str(site)])
        self.assertEqual([(e.group, e.name, e.value) for e in dist.entry_points], [
            ("console_scripts", "agent-credentials-mcp", "agent_credentials_mcp.launcher:main")])
        self.assertEqual(list((site / "agent_credentials_mcp").glob("*.json")), [])

    def test_installed_tools(self):
        self.start()
        tools = self.rpc("tools/list")["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, CASES.keys())
        for tool in tools:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["inputSchema"]["additionalProperties"])
        for name, fields in CASES.items():
            result = self.call(name, **fields)
            self.assertFalse(result["isError"])
            data = json.loads(result["content"][0]["text"])
            if name.endswith(("sync", "status")):
                self.assertEqual(data, {"backend": "mock", "synced": True})
            elif name.endswith("search"):
                self.assertEqual(data["total"], 1)
            elif name.endswith("access"):
                self.assertEqual(data, {"allowed": True})
            elif name.endswith("metadata"):
                self.assertEqual(data, {"item_id": "one", "label": "Demo mail",
                                        "revision_date": "2026-01-01T00:00:00Z"})
            else:
                self.assertEqual(data["collections"], [{**BASE, "name": "Demo"}])
            for bad in ({"subject": MARK}, {"organization_id": "org-b"},
                        {"collection_id": "red"}, {"collection_id": "missing"}):
                self.assertEqual(self.call(name, **fields, **bad), self.denied())

    def test_no_oracles_or_admin_inputs(self):
        self.start()
        for item in ("hidden", "foreign", "absent", "shared", "personal"):
            self.assertEqual(self.call("credentials_get_metadata", item_id=item), self.denied())
            self.assertEqual(self.call("credentials_check_access", item_id=item,
                                       action="get_metadata"), self.denied())
        for field in ("principal", "policy_path", "url", "command", "backend", "selector"):
            self.assertEqual(self.call("credentials_status", **{field: MARK}), self.denied())
        self.assertIn("error", self.rpc("tools/call", {"name": "credentials_export"}))
        self.proc.stdin.write(b'{"id":1,"id":2,"bad":"' + MARK.encode() + b'"}\n')
        self.assertIn("error", self.receive(self.proc.stdout))
        self.assertEqual(self.rpc("ping")["result"], {})

    def test_cancel(self):
        self.start("wait")
        self.begin_slow()
        self.send("notifications/cancelled", {"requestId": 8, "reason": MARK}, None)
        self.assertEqual(self.receive(self.proc.stderr)["outcome"], "cancelled")
        self.assertEqual(self.rpc("ping")["result"], {})

    def test_backend_error_redacted_on_wire(self):
        self.start("fail")
        self.assertEqual(self.call("credentials_search"), self.denied())
        self.assertEqual(self.receive(self.proc.stderr), {"action": "search", "outcome": "denied"})
        self.assertEqual(list(self.sessions.iterdir()), [])

    def begin_slow(self):
        self.send("tools/call", {"name": "credentials_sync", "arguments": BASE}, 8)
        self.assertEqual(self.receive(self.proc.stderr), {"phase": "waiting"})
        self.assertEqual(len(list(self.sessions.iterdir())), 1)

    def test_terminate(self):
        self.start("wait")
        self.begin_slow()
        self.proc.terminate()
        self.assertEqual(self.receive(self.proc.stderr)["outcome"], "cancelled")

    def test_eof(self):
        self.start("wait")
        self.begin_slow()
        self.proc.stdin.close()
        self.assertEqual(self.receive(self.proc.stderr)["outcome"], "cancelled")
