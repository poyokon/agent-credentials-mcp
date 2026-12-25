import json
import subprocess
import sys

if __package__:
    from . import test_controlled as harness
else:
    import test_controlled as harness

from agent_credentials_mcp.launcher import load

LIST = "credentials_personal_list"
MOVE = "credentials_personal_move_to_org"


class PersonalHarness(harness.CliHarness):
    def setUp(self):
        super().setUp()
        self.path.chmod(0o600)
        self.vault = dict(account="person@vault.invalid", auth_mode="password",
                          keychain_account="person", keychain_service="personal",
                          password_source="keychain",
                          allowed_actions=["personal_list", "personal_move_to_org"])
        self.config["personal_vault"] = self.vault

    def service(self):
        self.path.write_text(json.dumps(self.config))
        return load(str(self.path))

    def invoke(self, tool=LIST, **args):
        return self.rpc("tools/call", dict(name=tool, arguments=args))["result"]


class Configuration(PersonalHarness):
    def test_visibility_and_unchanged_default(self):
        def names():
            svc = self.service()
            self.assertEqual(svc.backend.account, "reader@vault.invalid")
            return {t["name"] for t in svc.tools() if "personal_" in t["name"]}
        self.assertEqual(names(), {LIST, MOVE})
        self.vault["allowed_actions"] = ["personal_list"]
        self.assertEqual(names(), {LIST})
        del self.config["personal_vault"]
        self.assertFalse(names())
        self.start()
        self.assertEqual(self.invoke(confirmed=True), self.denied())
        self.assertFalse(self.events())

    def test_silent_invalid_config(self):
        link = self.root / "alias"
        link.symlink_to(self.root / "bw")

        def reject(**options):
            self.path.write_text(json.dumps(dict(self.config, **options)))
            proc = subprocess.run([self.bin, "--config", self.path], input=b"",
                                  capture_output=True, env=self.caller, timeout=4)
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (2, b"", b""))

        for overrides in [dict(allowed_actions=[]), dict(allowed_actions=["record_search"]),
                          dict(allowed_actions=["personal_list"] * 2), dict(unknown=True),
                          dict(account="bad"), dict(account=self.config["account"]),
                          dict(keychain_service="fixture", keychain_account="reader"),
                          dict(password_source="env"), dict(auth_mode="apikey_and_password"),
                          dict(auth_mode="anonymous"), dict(server_url="http://vault.invalid"),
                          dict(approval_mode="none"), dict(user_approval={"mode": "bypass"})]:
            with self.subTest(keys=list(overrides)):
                reject(personal_vault=dict(self.vault, **overrides))
        for gate in [dict(mode="command", command=str(link)), dict(mode="command", command="x"),
                     dict(mode="macos_dialog", osascript_bin=str(self.policy)),
                     dict(mode="explicit_confirm", allow=True)]:
            reject(user_approval=gate)
        self.path.chmod(0o644)
        reject()
        self.assertFalse(self.events())


class Listing(PersonalHarness):
    def test_public_projection_and_one_profile_per_call(self):
        self.start()
        for args in ({}, dict(confirmed=1), dict(confirmed=False), dict(confirmed=True, limit=0)):
            self.assertEqual(self.invoke(**args), self.denied())
        self.assertFalse(self.events())
        page = json.loads(self.invoke(confirmed=True, limit=1)["content"][0]["text"])
        self.assertEqual((page["total"], page["next_offset"]), (2, 1))
        self.assertEqual(page["items"][0]["record_type"], "secureNote")
        self.assertFalse(list(self.sessions.iterdir()))
        page = json.loads(self.invoke(confirmed=True, record_type="login", query="PERSONAL")
                          ["content"][0]["text"])
        self.assertEqual(page["items"], [dict(
            item_id="mine", label="Demo mail", record_type="login", folder="Personal",
            revision_date="2026-01-01T00:00:00Z", has_username=True, has_password=True,
            has_totp=True, has_notes=True,
            uri_hosts=["http://a.invalid", "https://[::1]:123", "https://host.invalid:443"])])
        self.assertEqual(len({home for home, _, _ in self.events()}), 2)
        self.assertEqual(self.stages(), ["config", "keychain", "login", "status", "force", "post",
                                         "list-items", "list-folders", "logout"] * 2)

    def test_wrong_identity_stops_before_sync(self):
        self.fault.write_text("status-account")
        self.start()
        self.assertEqual(self.invoke(confirmed=True), self.denied())
        self.assertEqual(self.stages()[-2:], ["status", "logout"])
        self.assertFalse(list(self.sessions.iterdir()))

    def test_nested_approval_cannot_weaken_global_gate(self):
        self.config["user_approval"] = dict(mode="command", command="/usr/bin/false")
        self.vault["approval_mode"] = "explicit_confirm"
        self.start()
        self.assertEqual(self.invoke(confirmed=True), self.denied())
        self.assertFalse(self.events())


class Migration(PersonalHarness):
    def move(self, **kwargs):
        return self.invoke(MOVE, **{**harness.wire.BASE, "item_id": "mine", "confirmed": True, **kwargs})

    def test_cli_success_and_no_replay(self):
        self.fault.write_text("moved")
        self.start()
        for args in (dict(collection_id="red"), dict(organization_id="org-b"),
                     dict(confirmed=False), dict(item_id="--help")):
            self.assertEqual(self.move(**args), self.denied())
        self.assertFalse(self.events())
        result = json.loads(self.move()["content"][0]["text"])
        self.assertEqual(result, dict(harness.wire.BASE, status="moved", agent_verified=True,
                                      item_id="mine", label="Demo mail",
                                      revision_date="2026-01-01T00:00:00Z"))
        self.assertEqual(self.stages(), ["config", "keychain", "login", "status", "force", "post",
                                         "list-items", "share", "logout", "config", "keychain",
                                         "login", "status", "force", "post", "list-collections",
                                         "list-items", "logout"])
        self.assertEqual(len({home for home, _, _ in self.events()}), 2)
        self.assertFalse(list(self.sessions.iterdir()))
        self.assertEqual(self.move(), self.denied())
        self.assertEqual(self.stages().count("share"), 1)

    def test_inactive_and_nonpersonal(self):
        self.start()
        for key in ("trash", "org", "missing"):
            self.assertEqual(self.move(item_id=key), self.denied())
        self.assertNotIn("share", self.stages())
        self.assertEqual(self.stages().count("logout"), 3)

    def test_rejection_and_uncertain(self):
        self.start()
        for index, fault in enumerate(("deny-share", "share", "missing-after-share"), 1):
            self.fault.write_text(fault)
            result = self.move()
            self.assertTrue(result["isError"])
            self.assertEqual(result["content"][0]["text"],
                             "PermissionDenied" if index == 1 else "Uncertain")
            self.assertEqual(self.stages().count("share"), index)
            self.assertEqual(self.stages().count("list-collections"), int(index == 3))
            self.assertFalse(list(self.sessions.iterdir()))

    def test_personal_gate_and_server_scope(self):
        self.vault["user_approval"] = dict(mode="command", command="/usr/bin/false")
        self.start()
        self.assertEqual(self.move(), self.denied())
        self.assertEqual(self.invoke(confirmed=True), self.denied())
        self.assertFalse(self.events())
        self.close()
        del self.vault["user_approval"]
        self.vault["server_url"] = "https://other.invalid"
        self.start()
        self.assertEqual(self.move(), self.denied())
        self.assertFalse(self.events())

    def test_concurrent_moves_serialize_through_readback(self):
        self.fault.write_text("moved")
        self.start()
        args = dict(harness.wire.BASE, item_id="mine", confirmed=True)
        for key in (10, 11):
            self.send("tools/call", dict(name=MOVE, arguments=args), key)
        replies = [self.receive(self.proc.stdout)["result"] for _ in range(2)]
        self.assertEqual(sorted(r["isError"] for r in replies), [False, True])
        self.assertEqual(self.stages().count("share"), 1)
        self.assertEqual(self.stages().count("logout"), 3)
        self.assertLess(self.stages().index("list-collections"), len(self.stages()) - 9)

    def test_item_grant_does_not_authorize_collection(self):
        self.policy.write_text(json.dumps([dict(self.row, actions=["record_search"],
                                                item_ids=["mine"])]))
        self.start()
        self.assertEqual(self.move(), self.denied())
        self.assertFalse(self.events())

    def test_mock_move(self):
        self.config = {k: self.config[k] for k in ("subject", "policy_path", "runtime_root",
                                                   "personal_vault")}
        self.start()
        self.assertEqual(json.loads(self.invoke(confirmed=True)["content"][0]["text"])["total"], 1)
        result = self.move(item_id="personal")
        self.assertTrue(json.loads(result["content"][0]["text"])["agent_verified"])
        self.assertEqual(json.loads(self.invoke(confirmed=True)["content"][0]["text"])["total"], 0)


class Authentication(PersonalHarness):
    def api(self):
        self.vault.update(auth_mode="apikey_and_password", client_id_keychain_service="client-id",
                          client_secret_keychain_service="client-secret",
                          client_id_keychain_account="api", client_secret_keychain_account="api")

    def prompt(self, native=False, cancel=False):
        binary = self.root / "prompt"
        binary.write_text(f"#!{sys.executable} -I\n" + """
import os, sys
assert not any(k.startswith("BW_") for k in os.environ)
if len(sys.argv) > 1:
    assert sys.argv[1] == "-e" and "hidden answer" in sys.argv[2]
print("FAKE-SECRET-MARKER-pw")
""" + ("sys.exit(1)" if cancel else ""))
        binary.chmod(0o700)
        self.vault.pop("keychain_service")
        self.vault.pop("keychain_account")
        self.vault["password_source"] = "prompt"
        self.vault["osascript_bin" if native else "prompt_command"] = str(binary)

    def test_api_keychain(self):
        self.api()
        self.start()
        self.assertFalse(self.invoke(confirmed=True)["isError"])
        self.assertEqual(self.stages(), ["config", "keychain", "keychain", "login", "status",
                                         "keychain", "unlock", "status", "force", "post",
                                         "list-items", "list-folders", "logout"])

    def test_api_prompt(self):
        self.api()
        self.prompt()
        self.start()
        self.assertFalse(self.invoke(confirmed=True)["isError"])
        self.assertEqual(self.stages().count("keychain"), 2)
        self.assertEqual(self.stages().count("unlock"), 1)

    def test_api_wrong_account_before_unlock(self):
        self.api()
        self.fault.write_text("status-account")
        self.start()
        self.assertEqual(self.invoke(confirmed=True), self.denied())
        self.assertEqual(self.stages(), ["config", "keychain", "keychain", "login", "status", "logout"])

    def test_hidden_password(self):
        self.prompt(native=True)
        self.start()
        self.assertFalse(self.invoke(confirmed=True)["isError"])
        self.assertNotIn("keychain", self.stages())

    def test_cancel_password(self):
        self.prompt(cancel=True)
        self.start()
        self.assertEqual(self.invoke(confirmed=True), self.denied())
        self.assertEqual(self.stages(), ["config", "logout"])
