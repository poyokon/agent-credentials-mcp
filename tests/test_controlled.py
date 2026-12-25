import json
import os
import signal
import subprocess
import sys
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from . import test_stdio as wire
else:
    import test_stdio as wire

sys.path.insert(0, str(wire.ROOT / "src"))
from agent_credentials_mcp.launcher import load
from agent_credentials_mcp import bitwarden, projection
from agent_credentials_mcp.service import Failure, WriteRejected

FULL = ["config", "keychain", "login", "status", "sync", "post",
        "list-collections", "list-items", "logout"]


class WriteEvidence(unittest.TestCase):
    def test_exact_boolean_permissions(self):
        self.assertTrue(projection.writable(dict(readOnly=False, hidePasswords=False)))
        self.assertFalse(projection.writable({}))
        self.assertIsNone(projection.item_access({}))
        for flag in ("readOnly", "hidePasswords"):
            for val in (None, 0, 1, "false", "", {}, [], True):
                c = dict(readOnly=False, hidePasswords=False)
                c[flag] = val
                self.assertFalse(projection.writable(c))
        for flag in ("edit", "viewPassword"):
            for val in (None, 0, 1, "true", "", {}, [], False):
                item = dict(edit=True, viewPassword=True)
                item[flag] = val
                self.assertIsNot(projection.item_access(item), True)

    def test_defer_only_absent_flags_without_claiming_write_access(self):
        for item, keys, access in ((False, ("readOnly", "hidePasswords"), projection.collection_access),
                                   (True, ("edit", "viewPassword"), projection.item_access)):
            for key in keys:
                with self.subTest(key=key):
                    for partial in ({}, {key: item}):
                        self.assertIsNone(access(partial))
                        with self.assertRaises(projection.UnknownPermissions):
                            projection.require_write(access(partial), item=item)
                        projection.check_write_flags(partial, item=item)
                    self.assertIs(access({key: not item}), False)
                    with self.assertRaises(PermissionError) as denied:
                        projection.check_write_flags({key: not item}, item=item)
                    self.assertNotIsInstance(denied.exception, projection.UnknownPermissions)
                    for invalid in (None, 0, 1, "true", "false", [], {}):
                        with self.assertRaises(projection.UnknownPermissions):
                            projection.check_write_flags({key: invalid}, item=item)

    def test_only_definitive_responses_are_rejections(self):
        message = "No rights to modify the collection"
        denial = dict(success=False, message=message)
        for code, reply in [(0, denial), (2, denial), (-9, denial), (1, dict(denial, success=0)),
                            (1, dict(denial, data={"id": wire.MARK})),
                            (1, dict(denial, message=message + " " + wire.MARK)),
                            (1, dict(denial, debug=wire.MARK)), (1, dict(message=message))]:
            with self.assertRaises(RuntimeError):
                bitwarden.write_response(code, json.dumps(reply).encode())
        for raw in [b"", b"Forbidden", b'{"success":true,"success":false,"message":"Forbidden"}']:
            with self.assertRaises(ValueError):
                bitwarden.write_response(1, raw)
        with self.assertRaises(WriteRejected) as raised:
            bitwarden.write_response(1, b'{"success":false,"message":"Forbidden"}')
        self.assertIs(raised.exception.reason, Failure.FORBIDDEN)


class CliHarness(wire.WireHarness):
    def setUp(self):
        super().setUp()
        self.fault = self.root / "fault"
        self.fault.write_text("")
        self.log = self.root / "events"
        self.log.touch()
        source = Path(__file__).with_name("fake_cli.py").read_text()
        for name in ("security", "bw"):
            script = self.root / name
            script.write_text(f"#!{sys.executable} -I\n" + source)
            script.chmod(0o700)
        self.config.update(backend="bitwarden-cli",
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


class Controlled(CliHarness):
    def test_discovery_wire_and_single_fresh_session(self):
        self.config["collection_guides"] = [dict(wire.BASE, organization_name="Team",
                                                 name="Demo", placement="Public guide")]
        self.fault.write_text("missing-readOnly")
        self.start()
        tools = {t["name"]: t["inputSchema"] for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertEqual(tools["credentials_list_collections"]["required"], [])
        self.assertEqual(tools["credentials_search"]["required"], [])
        self.assertTrue(wire.BASE.keys() <= set(tools["credentials_get_metadata"]["required"]))

        def invoke(name, **args):
            result = self.rpc("tools/call", {"name": "credentials_" + name, "arguments": args})["result"]
            self.assertFalse(result["isError"])
            return json.loads(result["content"][0]["text"])

        listed = invoke("list_collections")
        self.assertEqual(listed["collections"], [
            dict(wire.BASE, organization_name="Team", name="Demo", placement="Public guide",
                 policy_record_create=False, policy_record_search=False, server_write="unknown",
                 login_import_configured=False)])
        stages = FULL[:4] + ["force", "post", "list-collections", "list-organizations"]
        self.assertEqual(self.stages(), stages + ["logout"])
        self.assertEqual(invoke("search", query="hidden")["total"], 0)
        self.assertEqual(self.stages(), stages + ["logout"] + stages + ["list-items", "logout"])
        self.assertEqual(invoke("search", query="mail")["items"], [
            dict(wire.BASE, organization_name="Team", name="Demo", item_id="one", label="Demo mail")])

    def reject(self, **changes):
        self.path.write_text(json.dumps({**self.config, **changes}))
        with self.assertRaises((ValueError, OSError, KeyError, TypeError)):
            load(str(self.path))

    def test_startup_arguments_and_safe_errors(self):
        self.caller["CREDENTIALS_POLICY"] = str(self.path)
        invalid = self.root / "invalid"
        invalid.write_text('{"subject":"bad",' + json.dumps(self.config)[1:])
        for cmd in ([self.bin], self.module):
            for args in ([], ["--help"], ["--config"], ["--config", "config"],
                         ["--config", self.path, wire.MARK], ["--config", self.root / wire.MARK],
                         ["--config", invalid], ["--policy", self.path]):
                with self.subTest(cmd=cmd, args=args):
                    result = subprocess.run([*cmd, *args], cwd=self.root, env=self.caller,
                                            stdin=subprocess.DEVNULL, capture_output=True, timeout=4)
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (2, b"", b""))
        self.assertFalse(self.events())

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
    def running(self, module=False):
        self.path.write_text(json.dumps(self.config))
        cmd = [*(self.module if module else [self.bin]), "--config", self.path]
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
        self.config = dict(subject="reader", policy_path=str(self.policy))
        with self.running(module=True):
            self.assertEqual(self.data("status")["backend"], "mock")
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
                item_id="one", label="Demo mail", revision_date="2026-01-01T00:00:00Z",
                has_password=True, has_notes=True,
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

    def enable_writes(self):
        actions = self.row["actions"] + ["create", "update", "rotate_password", "delete"]
        self.policy.write_text(json.dumps([dict(self.row, actions=actions)]))

    def stored(self, key):
        rows = json.loads((self.root / "synthetic.json").read_text())
        row, = (row for row in rows if row["id"] == key)
        return row

    def test_verified_writes(self):
        self.enable_writes()
        with self.running():
            current = dict(item_id="one", expected_revision_date="2026-01-01T00:00:00Z")
            updated = self.data("update", **current, name="Updated", username="new-" + wire.MARK,
                                uris=["https://a.invalid/" + wire.MARK], notes=None)
            self.assertEqual(updated["status"], "updated")
            self.assertEqual(updated["uri_hosts"], ["https://a.invalid"])
            first = self.stored("one")
            self.assertEqual(first["login"]["password"], wire.MARK)
            self.assertEqual(first["login"]["totp"], wire.MARK)
            self.assertEqual(first["login"]["uris"][0]["match"], 5)
            self.assertEqual(first["fields"][0]["value"], wire.MARK)
            self.assertEqual(first["attachments"][0]["data"], wire.MARK)
            self.assertIsNone(first["notes"])
            current["expected_revision_date"] = updated["revision_date"]
            rotated = self.data("rotate_password", **current, generate=True)
            self.assertTrue(rotated["generated"])
            second = self.stored("one")
            self.assertEqual(len(second["login"]["password"]), 32)
            first["login"]["password"] = second["login"]["password"]
            self.assertEqual(dict(first, revisionDate=rotated["revision_date"]), second)
            created = self.data("create", name="Created", username=wire.MARK, password=wire.MARK,
                                notes="")
            self.assertEqual(created["status"], "created")
            self.assertFalse(created["has_notes"])
            key = created["item_id"]
            self.assertEqual(self.stored(key)["collectionIds"], ["blue"])
            self.assertEqual(self.stored(key)["fields"], [])
            self.assertEqual(self.stored(key)["attachments"], [])
            self.assertIsNone(self.stored(key)["notes"])
            deleted = self.data("delete", item_id=key, expected_revision_date=created["revision_date"])
            self.assertEqual(deleted, dict(item_id=key, status="trashed"))
            self.assertTrue(self.stored(key)["deletedDate"])
        full = ["force" if s == "sync" else s for s in FULL]
        expected = []
        for command in ("edit", "edit", "create", "delete"):
            expected.extend(full[:-1] + [command, "logout"] + full)
        self.assertEqual(self.stages(), expected)
        self.assertEqual(len({h for h, _, _ in self.events()}), 8)

    def test_write_gate(self):
        self.enable_writes()
        with self.running():
            def update(key):
                return self.call("credentials_update", item_id=key, expected_revision_date="old",
                                 name="Demo build")

            self.assertEqual(update("--help"), self.denied())
            self.assertFalse(self.events())
            for key in ("personal", "mixed", "none", "deleted", "foreign", "red", "missing", "two"):
                self.assertEqual(update(key), self.denied())
            for fault in ("login", "sync", "missing-type", "readOnly", "hidePasswords",
                          "absent", "ambiguous"):
                self.fault.write_text(fault)
                self.assertEqual(update("one"), self.denied())
                self.assertEqual(self.call("credentials_check_access", item_id="one",
                                           action="update"), self.denied())
            self.fault.write_text("")
            self.assertEqual(update("one")["content"][0]["text"], "StaleRevision")
            self.assertEqual(self.call("credentials_create", name="Demo mail", username=wire.MARK,
                                       password=wire.MARK)["content"][0]["text"], "Conflict")
        self.assertNotIn("edit", self.stages())
        self.assertNotIn("create", self.stages())

    def test_omitted_flags_defer_only_the_authorized_write(self):
        self.enable_writes()
        with self.running():
            revision = "2026-01-01T00:00:00Z"
            for fault in ("missing-readOnly", "missing-hidePasswords", "missing-edit",
                          "missing-viewPassword", "omit-flags"):
                with self.subTest(fault=fault):
                    self.fault.write_text(fault)
                    expected = ("ItemPermissionsUnknown" if fault in ("missing-edit", "missing-viewPassword")
                                else "CollectionPermissionsUnknown")
                    check = self.call("credentials_check_access", item_id="one", action="update")
                    self.assertTrue(check["isError"])
                    self.assertEqual(check["content"][0]["text"], expected)
                    self.assertEqual(self.data("get_metadata", item_id="one")["revision_date"], revision)
                    updated = self.data("update", item_id="one", name=fault,
                                        expected_revision_date=revision)
                    revision = updated["revision_date"]
                    self.assertEqual(self.stored("one")["login"]["password"], wire.MARK)
            self.assertEqual(self.stages().count("edit"), 5)
            self.assertEqual(self.stages().count("force"), 10)

    def test_omissions_never_override_denial_invalid_flags_or_redaction(self):
        self.enable_writes()
        with self.running():
            target = dict(item_id="one", expected_revision_date="2026-01-01T00:00:00Z")
            for fault, reason in (("invalid-flags", "CollectionPermissionsUnknown"),
                                  ("omit-flags-invalid-item", "ItemPermissionsUnknown"),
                                  ("omit-flags-no-edit", "Unavailable"),
                                  ("omit-flags-no-view", "Unavailable"),
                                  ("omit-flags-redacted", "ItemPermissionsUnknown"),
                                  ("omit-flags-redacted-field", "ItemPermissionsUnknown")):
                with self.subTest(fault=fault):
                    self.fault.write_text(fault)
                    result = self.call("credentials_update", name="New", **target)
                    self.assertTrue(result["isError"])
                    self.assertEqual(result["content"][0]["text"], reason)
            self.fault.write_text("omit-flags")
            self.assertEqual(self.call("credentials_update", **target, name="Demo build")
                             ["content"][0]["text"], "Conflict")
            self.assertEqual(self.call("credentials_update", name="new", item_id="one",
                                       expected_revision_date="stale")["content"][0]["text"], "StaleRevision")
            self.assertEqual(self.call("credentials_update", name="new", **dict(target, item_id="mixed")),
                             self.denied())
        self.assertNotIn("edit", self.stages())

    def test_permissions_omitted_only_on_readback(self):
        self.enable_writes()
        self.fault.write_text("verify-missing-readOnly")
        with self.running():
            created = self.data("create", name="New", username=wire.MARK, password=wire.MARK)
            self.assertEqual(created["status"], "created")
        self.assertEqual(self.stages().count("create"), 1)
        self.assertEqual(self.stages().count("force"), 2)

    def test_explicit_rejection_only_on_write(self):
        self.enable_writes()
        with self.running():
            for fault, expected in (("deny-item", "ItemWriteDenied"),
                                    ("deny-collection", "CollectionWriteDenied"),
                                    ("deny-with-logout-error", "CollectionWriteDenied"),
                                    ("deny-unknown", "Uncertain"), ("deny-ambiguous", "Uncertain"),
                                    ("deny-login", "Unavailable")):
                with self.subTest(fault=fault):
                    self.log.write_text("")
                    self.fault.write_text("omit-flags-" + fault)
                    result = self.call("credentials_delete", item_id="one",
                                       expected_revision_date="2026-01-01T00:00:00Z")
                    self.assertTrue(result["isError"])
                    self.assertEqual(result["content"][0]["text"], expected)
                    self.assertEqual(self.stages().count("delete"), int(fault != "deny-login"))
                    audit = self.receive(self.proc.stderr)
                    expected_audit = {"deny-with-logout-error": "write_rejected_cleanup_failed",
                                      "deny-login": "denied", "deny-item": "write_rejected",
                                      "deny-collection": "write_rejected"}.get(fault, "uncertain")
                    self.assertEqual(audit, dict(action="delete", outcome=expected_audit))
                    self.assertEqual(self.stages().count("login"), 1)
                    self.assertEqual(self.stages().count("logout"), 1)
                    self.assertFalse((self.root / "submitted").exists())

    def test_serial_writes_concurrent_reads(self):
        self.enable_writes()
        with self.running():
            args = dict(wire.BASE, item_id="one", expected_revision_date="2026-01-01T00:00:00Z")
            for key in (1, 2):
                self.send("tools/call", dict(name="credentials_update",
                                             arguments=dict(args, notes=wire.MARK)), key)
            self.send("tools/call", dict(name="credentials_status", arguments=wire.BASE), 3)
            replies = [self.receive(self.proc.stdout) for _ in range(3)]
            by_id = {r["id"]: r["result"] for r in replies}
            self.assertFalse(by_id[3]["isError"])
            self.assertEqual(sorted(by_id[k]["isError"] for k in (1, 2)), [False, True])
            error, = (r for r in by_id.values() if r["isError"])
            self.assertEqual(error["content"][0]["text"], "StaleRevision")
        self.assertEqual(self.stages().count("edit"), 1)
        sessions = {home for home, event, _ in self.events() if event == "force"}
        self.assertEqual(len(sessions), 3)
        writes = [event for home, event, _ in self.events() if home in sessions]
        self.assertEqual([s for s in writes if s in ("config", "logout")], ["config", "logout"] * 3)
        self.assertLess(self.stages().index("sync"), self.stages().index("edit"))

    def test_uncertain(self):
        self.enable_writes()
        for fault in ("edit", "logout", "verify-login", "verify-sync", "verify-logout",
                      "verify-readOnly", "verify-deny-login", "verify-invalid-flags",
                      "wrong-value", "wrong-scope", "wrong-version", "lost",
                      "hang-edit", "hang-logout", "cancel", "cancel-verify"):
            self.config["timeout"] = 2 if fault == "hang-edit" else 6
            with self.subTest(fault=fault), self.running():
                self.log.write_text("")
                (self.root / "synthetic.json").unlink(missing_ok=True)
                (self.root / "submitted").unlink(missing_ok=True)
                mode = {"cancel": "hang-edit", "cancel-verify": "verify-hang-sync"}.get(fault, fault)
                self.fault.write_text(mode)
                args = dict(wire.BASE, item_id="one", expected_revision_date="2026-01-01T00:00:00Z")
                name = "credentials_delete" if fault == "lost" else "credentials_rotate_password"
                if fault != "lost":
                    args["generate"] = True
                self.send("tools/call", dict(name=name, arguments=args), 8)
                if fault.startswith("cancel"):
                    end = time.monotonic() + 4
                    while mode.split("-")[-1] not in self.stages():
                        self.assertLess(time.monotonic(), end)
                        time.sleep(0.02)
                    for _ in range(2):
                        self.send("notifications/cancelled", {"requestId": 8}, None)
                result = self.receive(self.proc.stdout)["result"]
                self.assertEqual(result, dict(isError=True, content=[dict(type="text", text="Uncertain")]))
                self.assertEqual(self.receive(self.proc.stderr),
                                 dict(action=name.removeprefix("credentials_"), outcome="uncertain"))
                self.assertEqual(self.stages().count("edit") + self.stages().count("delete"), 1)
                self.assertFalse(list(self.sessions.iterdir()))
                for _, _, pid in self.events():
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)

    def test_timeout(self):
        self.config["timeout"] = 1
        self.fault.write_text("hang-sync")
        with self.running():
            self.assertEqual(self.call("credentials_sync"),
                             dict(isError=True, content=[dict(type="text", text="SessionTimeout")]))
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
