import json
import os
import select
import subprocess
import sys
import tempfile
import unittest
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
        cls.root = Path(tmp.name)
        cls.env = {"HOME": tmp.name, "TMPDIR": tmp.name, "PATH": os.defpath,
                   "UV_PROJECT_ENVIRONMENT": str(cls.root / "venv")}
        import shutil
        uv = shutil.which("uv")
        if not uv:
            raise RuntimeError("uv required for offline package check")
        subprocess.run([uv, "--no-config", "--offline", "--no-cache", "sync", "--locked",
                        "--no-editable", "--no-python-downloads", "--python", sys.executable],
                       cwd=ROOT, env=cls.env, check=True, timeout=30)
        cls.bin = cls.root / "venv" / "bin" / "credentials-mcp"

    def start(self, slow=False, fail=False):
        state = self.root / "fake-default"
        state.write_text(MARK)
        env = dict(self.env, BW_SESSION=MARK, BITWARDENCLI_APPDATA_DIR=str(state),
                   PASEO_AGENT_ID=MARK, CREDENTIALS_BACKEND="real", CREDENTIALS_POLICY=MARK)
        cmd = [str(self.bin)]
        if slow or fail:
            cmd = [str(self.bin.with_name("python")), "-I", "-B", str(ROOT / "tests" / "slow.py")]
            if fail:
                cmd.append("fail")
        self.proc = subprocess.Popen(cmd, cwd=self.root, env=env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.addCleanup(self.close)
        self.assertIn("error", self.rpc("tools/list"))
        reply = self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                        "clientInfo": {"name": MARK, "version": "1"}})
        self.assertEqual(reply["result"]["protocolVersion"], "2025-11-25")
        self.send("notifications/initialized", {}, None)

    def close(self):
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
        self.assertEqual((self.root / "fake-default").read_text(), MARK)
        self.assertEqual(list(self.root.glob("credential-preview-*")), [])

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

    def call(self, name, **fields):
        return self.rpc("tools/call", {"name": name, "arguments": {**BASE, **fields},
                                       "_meta": {"subject": MARK}})["result"]

    def denied(self):
        return {"isError": True, "content": [{"type": "text", "text": "Unavailable"}]}


class Wire(WireHarness):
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
                self.assertEqual(data, {"item_id": "one", "label": "Demo mail"})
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
        self.start(slow=True)
        self.begin_slow()
        self.send("notifications/cancelled", {"requestId": 8, "reason": MARK}, None)
        self.assertEqual(self.receive(self.proc.stderr)["outcome"], "cancelled")
        self.assertEqual(self.rpc("ping")["result"], {})

    def test_backend_error_redacted_on_wire(self):
        self.start(fail=True)
        self.assertEqual(self.call("credentials_search"), self.denied())
        self.assertEqual(self.receive(self.proc.stderr), {"action": "search", "outcome": "denied"})
        self.assertEqual(list(self.root.glob("credential-preview-*")), [])

    def begin_slow(self):
        self.send("tools/call", {"name": "credentials_sync", "arguments": BASE}, 8)
        self.assertEqual(self.receive(self.proc.stderr), {"phase": "waiting"})
        self.assertEqual(len(list(self.root.glob("credential-preview-*"))), 1)

    def test_terminate(self):
        self.start(slow=True)
        self.begin_slow()
        self.proc.terminate()
        self.assertEqual(self.receive(self.proc.stderr)["outcome"], "cancelled")

    def test_eof(self):
        self.start(slow=True)
        self.begin_slow()
        self.proc.stdin.close()
        self.assertEqual(self.receive(self.proc.stderr)["outcome"], "cancelled")
