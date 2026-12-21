import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from . import test_stdio as wire
else:
    import test_stdio as wire

sys.path.insert(0, str(wire.ROOT / "src"))
from agent_credentials_mcp.launcher import load

FULL = ["config", "keychain", "login", "status", "sync", "post",
        "list-collections", "list-items", "logout"]


class Controlled(wire.WireHarness):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.controlled = self.bin.with_name("credentials-mcp-controlled")
        self.sessions = self.root / "sessions"
        self.sessions.mkdir(mode=0o700)
        self.sentinel = self.root / "fake-default"
        self.sentinel.write_text(wire.MARK)
        self.caller = dict(self.env, BW_SESSION=wire.MARK, BW_RO_PASSWORD=wire.MARK,
                           BITWARDENCLI_APPDATA_DIR=str(self.sentinel),
                           CREDENTIALS_BACKEND="bitwarden-cli", PASEO_AGENT_ID="attacker",
                           CREDENTIALS_POLICY=wire.MARK, EXTRA=wire.MARK)
        self.fault = self.root / "fault"
        self.fault.write_text("")
        self.log = self.root / "events"
        self.log.touch()
        source = Path(__file__).with_name("fake_cli.py").read_text()
        for name in ("security", "bw"):
            script = self.root / name
            script.write_text(f"#!{sys.executable} -I\n" + source)
            script.chmod(0o700)
        self.policy = self.root / "policy"
        self.row = dict(wire.BASE, subject="reader",
                        actions=[k.removeprefix("credentials_") for k in wire.CASES])
        self.policy.write_text(json.dumps([self.row]))
        self.path = self.root / "config"
        self.config = dict(subject="reader", policy_path=str(self.policy),
                           runtime_root=str(self.sessions), backend="bitwarden-cli",
                           server_url="https://vault.invalid", account="reader@vault.invalid",
                           keychain_service="fixture", keychain_account="reader",
                           security_bin=str(self.root / "security"), bw_bin=str(self.root / "bw"),
                           timeout=6, cleanup_timeout=1)
        self.path.write_text(json.dumps(self.config))

    def events(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def stages(self):
        return [event for _, event, _ in self.events()]

    def tearDown(self):
        self.assertEqual(list(self.sessions.iterdir()), [])
        self.assertEqual(self.sentinel.read_text(), wire.MARK)
        self.assertNotIn("invalid", self.stages())

    def reject(self, **changes):
        self.path.write_text(json.dumps({**self.config, **changes}))
        with self.assertRaises((ValueError, OSError, KeyError, TypeError)):
            load(str(self.path))

    def test_startup_arguments_and_safe_errors(self):
        for cmd, args in ((self.controlled, []), (self.controlled, ["--config", "config"]),
                          (self.controlled, ["--config", str(self.path), wire.MARK]),
                          (self.controlled, ["--config", str(self.root / wire.MARK)]),
                          (self.bin, ["--config", str(self.path)]), (self.bin, ["--help"])):
            result = subprocess.run([cmd, *args], cwd=self.root, env=self.caller,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=4)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", b""))

    def test_paths_and_modes(self):
        load(str(self.path))
        for file in (self.path, self.policy, self.root / "bw", self.root / "security",
                     self.sessions):
            mode = file.stat().st_mode & 0o777
            for bits in (0o002, 0o020, 0o040 if file == self.sessions else 0o022):
                file.chmod(mode | bits)
                with self.assertRaises(ValueError):
                    load(str(self.path))
            file.chmod(mode)
            target = file.rename(file.with_suffix(".real"))
            file.symlink_to(target)
            with self.assertRaises((ValueError, OSError)):
                load(str(self.path))
            file.unlink()
            target.rename(file)
        alias = self.root / "alias"
        alias.symlink_to(self.root)
        with self.assertRaises((ValueError, OSError)):
            load(str(alias / "config"))
        self.reject(policy_path=str(alias / "policy"))
        self.reject(policy_path=str(self.root))
        self.reject(runtime_root=str(self.policy))
        self.reject(bw_bin="bw")
        self.reject(security_bin=str(self.policy))
        self.reject(keychain_path="relative")
        self.reject(policy_path="policy")

    def test_closed_config_and_grants(self):
        for key in self.config.keys() - {"runtime_root", "timeout", "cleanup_timeout"}:
            self.path.write_text(json.dumps({k: v for k, v in self.config.items() if k != key}))
            with self.assertRaises((ValueError, KeyError)):
                load(str(self.path))
        for bad in ("http://vault.invalid", "https://a@vault.invalid", "https:///",
                    "https://vault.invalid?", "https://vault.invalid#f", "https://a:bad",
                    "https://a\\b", "https://a\nb"):
            self.reject(server_url=bad)
        for changes in (dict(subject="other"), dict(backend="other"), dict(unknown=True),
                        dict(account="--raw"), dict(keychain_account=""), dict(timeout=True),
                        dict(timeout=121), dict(timeout=float("nan")), dict(cleanup_timeout=11),
                        dict(timeout=0), dict(keychain_service=None)):
            self.reject(**changes)
        for row in (dict(self.row, subject="other"), dict(self.row, actions=["*"]),
                    dict(self.row, collection_id="*"), dict(self.row, extra=True)):
            self.policy.write_text(json.dumps([row]))
            self.reject()
        self.policy.write_text("[]")
        self.assertFalse(load(str(self.path)).grants)
        self.path.write_text('{"subject":"bad",' + json.dumps(self.config)[1:])
        with self.assertRaises(ValueError):
            load(str(self.path))

    @contextmanager
    def running(self, default=False):
        self.path.write_text(json.dumps(self.config))
        cmd = [self.bin] if default else [self.controlled, "--config", self.path]
        self.proc = subprocess.Popen(cmd, cwd=self.root, env=self.caller, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            result = self.rpc("initialize", dict(protocolVersion="2025-11-25",
                                                 clientInfo={}, capabilities={}))
            self.assertIn("result", result)
            self.send("notifications/initialized", {}, None)
            yield
        finally:
            self.close()

    def data(self, tool, **fields):
        result = self.call("credentials_" + tool, **fields)
        self.assertFalse(result["isError"])
        text = result["content"][0]["text"]
        for marker in ("reader@", "vault.invalid", str(self.root), "user:", "/path"):
            self.assertNotIn(marker, text)
        return json.loads(text)

    def test_defaults_and_frozen_policy(self):
        self.caller["CREDENTIALS_POLICY"] = str(self.path)
        with self.running(default=True):
            self.assertEqual(self.data("status")["backend"], "mock")
        self.config = dict(subject="reader", policy_path=str(self.policy))
        self.policy.write_text(json.dumps([dict(self.row, actions=["status"])]))
        with self.running():
            self.policy.write_text(json.dumps([self.row]))
            self.path.write_text("invalid")
            self.assertEqual(self.data("status")["backend"], "mock")
            self.assertEqual(self.call("credentials_search"), self.denied())
        self.assertFalse(self.events())

    def test_six_tools_isolated(self):
        ring = self.root / "ring"
        ring.touch()
        self.config["keychain_path"] = str(ring)
        with self.running():
            self.path.write_text("{}")
            self.policy.write_text("[]")
            tools = self.rpc("tools/list")["result"]["tools"]
            self.assertEqual({t["name"] for t in tools}, wire.CASES.keys())
            for tool in tools:
                self.assertEqual(tool["annotations"], dict(readOnlyHint=True, openWorldHint=True))
            for fields in (dict(subject="reader"), dict(backend="mock"), dict(collection_id="red"),
                           dict(policy_path=str(self.policy)), dict(organization_id="org-b")):
                self.assertEqual(self.call("credentials_status", **fields), self.denied())
            self.assertFalse(self.events())
            for action in ("status", "sync"):
                self.assertEqual(self.data(action), dict(backend="bitwarden-cli", synced=True))
            self.assertEqual(self.data("list_collections"), {"collections": [
                dict(wire.BASE, name="Demo")]})
            self.assertEqual(self.data("search", limit=1, offset=1), dict(
                items=[dict(item_id="two", label="Demo build")], total=2, next_offset=None))
            self.assertEqual(self.data("get_metadata", item_id="one"), dict(
                item_id="one", label="Demo mail", has_password=True, has_notes=True,
                has_totp=True, uri_hosts=["http://a.invalid", "https://[::1]:123",
                                         "https://host.invalid:443"]))
            self.assertEqual(self.data("check_access", action="get_metadata", item_id="one"),
                             {"allowed": True})
        self.assertEqual(self.stages(), FULL * 6)
        self.assertEqual(len({home for home, _, _ in self.events()}), 6)

    def test_invisible_items(self):
        with self.running():
            self.assertEqual(self.data("search", query="hidden"),
                             dict(items=[], total=0, next_offset=None))
            for item in ("personal", "mixed", "deleted", "none", "foreign", "red"):
                self.assertEqual(self.call("credentials_get_metadata", item_id=item), self.denied())
            self.assertEqual(self.call("credentials_check_access", item_id="deleted",
                                       action="get_metadata"), self.denied())
        self.assertEqual(self.stages(), FULL * 8)

    def test_no_fallback_on_any_failure(self):
        with self.running():
            self.data("status")
            for fault in (*FULL, "status-account", "status-server", "post-account",
                          "post-server", "locked", "stale", "malformed", "hang-logout"):
                with self.subTest(fault=fault):
                    self.log.write_text("")
                    self.fault.write_text(fault)
                    self.assertEqual(self.call("credentials_search"), self.denied())
                    stop = {"locked": "post", "stale": "post", "malformed": "list-items",
                            "hang-logout": "logout"}.get(fault, fault)
                    if stop.startswith(("post-", "status-")):
                        stop = stop.split("-")[0]
                    self.assertEqual(self.stages(), FULL[:min(FULL.index(stop)+1, 8)] + ["logout"])
                    self.assertFalse(list(self.sessions.iterdir()))
            self.fault.write_text("")
            self.data("status")

    def test_concurrent(self):
        with self.running():
            for key in range(3):
                self.send("tools/call", dict(name="credentials_sync", arguments=wire.BASE), key)
            replies = [self.receive(self.proc.stdout) for _ in range(3)]
            self.assertEqual({r["id"] for r in replies}, {0, 1, 2})
            self.assertFalse(any(r["result"]["isError"] for r in replies))
        groups = {}
        for home, stage, _ in self.events():
            groups.setdefault(home, []).append(stage)
        self.assertEqual(list(groups.values()), [FULL] * 3)

    def test_timeout(self):
        self.config["timeout"] = 1
        self.fault.write_text("hang-sync")
        with self.running():
            self.assertEqual(self.call("credentials_sync"), self.denied())
        self.assert_reaped()

    def assert_reaped(self):
        self.assertEqual(self.stages(), FULL[:4] + ["sync", "logout"])
        with self.assertRaises(ProcessLookupError):
            os.kill(self.events()[-2][-1], 0)
        self.assertFalse(list(self.sessions.iterdir()))

    def test_cancel_signals_eof(self):
        self.fault.write_text("hang-sync")
        for how in ("cancel", "eof", signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(how=how), self.running():
                self.log.write_text("")
                self.send("tools/call", dict(name="credentials_sync", arguments=wire.BASE), 8)
                end = time.monotonic() + 3
                while "sync" not in self.stages():
                    self.assertLess(time.monotonic(), end)
                    time.sleep(0.02)
                if how == "cancel":
                    for _ in range(2):
                        self.send("notifications/cancelled", {"requestId": 8}, None)
                elif how == "eof":
                    self.proc.stdin.close()
                else:
                    self.proc.send_signal(how)
                self.assertEqual(self.receive(self.proc.stderr),
                                 dict(action="sync", outcome="cancelled"))
                self.assert_reaped()
                if how == "cancel":
                    self.assertEqual(self.rpc("ping")["result"], {})

    def test_cancel_during_stuck_logout(self):
        self.fault.write_text("hang-logout")
        with self.running():
            self.send("tools/call", dict(name="credentials_sync", arguments=wire.BASE), 8)
            end = time.monotonic() + 3
            while "logout" not in self.stages():
                self.assertLess(time.monotonic(), end)
                time.sleep(0.02)
            self.send("notifications/cancelled", {"requestId": 8}, None)
            self.proc.stdin.close()
            self.assertEqual(self.receive(self.proc.stderr),
                             dict(action="sync", outcome="cancelled"))
        self.assertEqual(self.stages(), FULL)
        with self.assertRaises(ProcessLookupError):
            os.kill(self.events()[-1][-1], 0)
