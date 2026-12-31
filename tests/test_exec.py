import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_credentials_mcp.backend import MockBackend, CANARY
from agent_credentials_mcp.service import Service, Failure
from agent_credentials_mcp.launcher import policy

NAME = "credentials_exec"
BASE = dict(organization_id="org-a", collection_id="blue", item_id="one",
            confirmed=True, command=[sys.executable, "-c", "pass"], inject={"env":{"TOKEN":"password"}})
GRANT = ("agent", "org-a", "blue", "exec")


class Exec(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.backend = MockBackend()
        self.service = Service("agent", {GRANT}, self.backend)

    async def invoke(self, **kwargs):
        return await self.service.call(NAME, dict(BASE, **kwargs))

    async def test_schema(self):
        tool = next(tool for tool in self.service.tools() if tool["name"] == NAME)
        channels = tool["inputSchema"]["properties"]["inject"]["properties"]
        for spec in (tool, channels["env"], channels["files"], channels["stdin"]):
            for term in ("notes field:<name> secureNote login username password totp uri sshKey "
                         "ssh_private_key ssh_public_key card card_number card_code card_holder "
                         "card_exp_month card_exp_year identity email phone files stdin 0600 "
                         "credentials_use_*").split():
                self.assertIn(term, spec["description"])

    async def test_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy"
            for action, ids in [("use_password", {}), ("exec", {}), ("exec", {"item_ids":["one"]})]:
                path.write_text(json.dumps([dict(subject="agent", organization_id="org-a",
                                                 collection_id="blue", actions=[action], **ids)]))
                path.chmod(0o600)
                grants = policy(str(path.resolve()), "agent")
                self.service = Service("agent", grants, self.backend)
                self.assertEqual(NAME in {t["name"] for t in self.service.tools()}, action == "exec")
                if action == "exec":
                    self.service.authorize("org-a", "blue", action, "one")
                    if not ids:
                        continue
                with patch.object(self.backend, "perform") as perform:
                    self.assertIsNone(await self.invoke(item_id="two" if ids else "one"))
                    perform.assert_not_called()

    async def test_static_validation_after_grant(self):
        bad = dict(BASE, inject={"env": {"TOKEN": "privateKey"}})
        denied = Service("agent", {GRANT + ("other",)}, self.backend)
        with patch.object(self.backend, "perform") as perform, patch(
                "agent_credentials_mcp.service.audit") as audit:
            self.assertIsNone(await denied.call(NAME, bad))
            audit.assert_called_with("exec", "denied")
            for args in (bad, dict(BASE, cwd=1), dict(BASE, action="search"),
                         {k: v for k, v in BASE.items() if k != "command"},
                         {k: v for k, v in BASE.items() if k != "inject"}):
                self.assertEqual(await self.service.call(NAME, args), Failure.INVALID_ARGUMENT)
                audit.assert_called_with("exec", "invalid_argument")
            perform.assert_not_called()

    async def test_field_boundary(self):
        row = dict(id="one", organizationId="org-a", collectionIds=["blue"], type=1,
                   name="one", revisionDate="v1", login={"totp": "!", "uris": []},
                   fields=[dict(name="dup", value=CANARY)] * 2)
        with patch("agent_credentials_mcp.exec_runner.execute") as execute, patch(
                "agent_credentials_mcp.service.audit") as audit:
            for flags in (dict(deletedDate="now"), dict(collectionIds=["blue", "red"]),
                          dict(organizationId="other")):
                self.backend._rows["one"] = dict(row, **flags)
                self.assertIsNone(await self.invoke(inject={"stdin": "ssh_private_key"}))
                audit.assert_called_with("exec", "denied")
            self.assertIsNone(await self.invoke(item_id="unknown"))
            self.backend._rows["one"] = row
            for field in ("notes", "field:missing", "field:dup", "ssh_private_key", "uri", "totp"):
                self.assertEqual(await self.invoke(inject={"stdin": field}), Failure.FIELD_UNAVAILABLE)
                audit.assert_called_with("exec", "field_unavailable")
            for value in ("", "  ", CANARY + "\0", CANARY + "\n", CANARY + "\t"):
                row["login"]["password"] = value
                self.assertEqual(await self.invoke(), Failure.FIELD_UNAVAILABLE)
                audit.assert_called_with("exec", "field_unavailable")
            execute.assert_not_called()

    async def test_approval(self):
        from agent_credentials_mcp.approval import Approval
        with patch.object(self.backend, "perform") as perform:
            for bad in (False, 1, "true", None):
                self.assertIsNone(await self.invoke(confirmed=bad))
            for mode in ("command", "macos_dialog"):
                self.service = Service("agent", {GRANT}, self.backend, approval=Approval(mode, "gate"))
                with patch("agent_credentials_mcp.bitwarden.run", side_effect=PermissionError) as gate:
                    self.assertIsNone(await self.invoke(command=["/bin/tool", "private-argument"]))
                    args, kw = gate.call_args
                    summary = json.loads(kw.get("payload") or args[-2])
                    self.assertEqual(summary, dict(action="exec", organization_id="org-a",
                        collection_id="blue", item_id="one", command="tool", env=["TOKEN"],
                        files=[], stdin=False))
            perform.assert_not_called()


if __package__:
    from . import test_controlled as harness
else:
    import test_controlled as harness


class CLI(harness.CliHarness):
    def test_wire(self):
        self.policy.write_text(json.dumps([dict(self.row, actions=["exec"], item_ids=["one"])]))
        self.start()
        self.assertIn(NAME, {t["name"] for t in self.rpc("tools/list")["result"]["tools"]})
        for field, code in (("privateKey", "InvalidArgument"), ("ssh_private_key", "FieldUnavailable")):
            result = self.call(NAME, **dict(BASE, inject={"stdin": field}))
            self.assertEqual(result, {"isError": True, "content": [{"type": "text", "text": code}]})
            if code == "InvalidArgument":
                self.assertEqual(self.stages(), [])
        self.assertEqual(self.stages()[-1], "logout")
        script = """import os,sys,pathlib
assert not list(pathlib.Path(sys.argv[1]).iterdir())
assert not {'BW_SESSION','BW_RO_PASSWORD','BITWARDENCLI_APPDATA_DIR','EXTRA'} & os.environ.keys()
print(os.environ['TOKEN'])"""
        result = self.call(NAME, **dict(BASE, command=[sys.executable, "-c", script, str(self.sessions)]))
        self.assertFalse(result["isError"])
        output = json.loads(result["content"][0]["text"])
        self.assertEqual(output["exit_code"], 0)
        self.assertEqual(output["stdout"].strip(), "[REDACTED]")
        self.assertEqual(self.stages(), ["force" if s == "sync" else s for s in harness.FULL] * 2)

    def test_logout_boundary(self):
        import asyncio
        self.policy.write_text(json.dumps([dict(self.row, actions=["exec"], item_ids=["one"])]))
        service = harness.load(str(self.path))
        args = {**BASE, **harness.wire.BASE}

        async def observe(args, data):
            return self.stages()[-1] == "logout" and not list(self.sessions.iterdir())

        with patch("agent_credentials_mcp.exec_runner.run", side_effect=observe) as run:
            self.assertTrue(asyncio.run(service.call(NAME, args)))
            self.assertIn("force", self.stages())
            for fault in ("logout", "hidePasswords"):
                self.fault.write_text(fault)
                self.assertIsNone(asyncio.run(service.call(NAME, args)))
            self.assertEqual(run.call_count, 1)


class Commands(unittest.IsolatedAsyncioTestCase):
    async def invoke(self, **kwargs):
        return await Service("agent", {GRANT}, MockBackend()).call(NAME, dict(BASE, **kwargs))

    async def test_command(self):
        script = """import sys,os
assert 'BW_SESSION' not in os.environ
assert os.stat('.').st_mode & 0o777 == 0o700
print(os.getcwd())
print(sys.argv[1],file=sys.stderr)
sys.exit(9)"""
        with patch.dict(os.environ, BW_SESSION="test"):
            result = await self.invoke(command=[sys.executable, "-c", script, "$PATH"])
        self.assertEqual(result["exit_code"], 9)
        self.assertEqual(result["stderr"], "$PATH\n")
        self.assertFalse(Path(result["stdout"].strip()).exists())
        with tempfile.TemporaryDirectory() as tmp:
            result = await self.invoke(command=["/bin/pwd"], cwd=tmp)
            self.assertEqual(Path(result["stdout"].strip()), Path(tmp).resolve())
        self.assertEqual(await self.invoke(command=[sys.executable, "-c", "import time;time.sleep(2)"],
                                           timeout=0.1), Failure.TIMEOUT)

    async def test_invalid(self):
        with patch.object(MockBackend, "perform") as perform:
            for command in ([], "echo", [""], [1], ["x\0"], ["env"], ["/usr/bin/printenv"],
                            ["export"], ["/bin/set"]):
                self.assertEqual(await self.invoke(command=command), Failure.INVALID_ARGUMENT)
            for cwd in ("relative", "/\0", "/missing-dir-exec", sys.executable):
                self.assertEqual(await self.invoke(cwd=cwd), Failure.INVALID_ARGUMENT)
            for timeout in (False, -1, 0, 121):
                self.assertEqual(await self.invoke(timeout=timeout), Failure.INVALID_ARGUMENT)
            perform.assert_not_called()

    async def test_files(self):
        script = """import sys,os,pathlib
p=pathlib.Path(os.environ["CONFIG"])
assert p.stat().st_mode & 0o777 == 0o600 and p.parent.stat().st_mode & 0o777 == 0o700
assert p.parent != pathlib.Path.cwd()
secret=os.environ["TOKEN"]
assert secret not in str(sys.argv)
assert pathlib.Path(os.environ["RAW"]).read_text()==secret
assert p.read_text()==sys.stdin.read()=="one:"+secret
print(p)"""
        inject = dict(env={"TOKEN":"password"}, stdin="{{username}}:{{password}}",
                      files={"CONFIG":{"template":"{{username}}:{{password}}"}, "RAW":{"source":"password"}})
        result = await self.invoke(inject=inject, command=[sys.executable, "-c", script])
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(Path(result["stdout"].strip()).parent.exists())
        from agent_credentials_mcp import exec_runner
        seen = []
        prepare = exec_runner.prepare

        def trace(inject, data, directory):
            seen.append(Path(directory))
            return prepare(inject, data, directory)

        with patch.object(exec_runner, "prepare", trace):
            self.assertIsNone(await self.invoke(inject=inject, command=["/no-such-executable"]))
            self.assertEqual(await self.invoke(inject=inject, command=["/bin/sleep","3"],
                                               timeout=0.05), Failure.TIMEOUT)
        self.assertEqual(len(seen), 2)
        self.assertFalse(any(p.exists() for p in seen))

    async def test_fields(self):
        from agent_credentials_mcp.records import TYPES, EXEC_FIELDS, exec_fields
        for kind, code in TYPES.items():
            body = dict.fromkeys(EXEC_FIELDS[kind].values(), CANARY)
            fields = set(EXEC_FIELDS[kind]) | {"notes", "field:custom"}
            if kind == "login":
                body.update(uris=[{"uri":CANARY}], totp="JBSWY3DPEHPK3PXP")
                fields.add("uri")
            row = dict(type=code, notes=CANARY, fields=[dict(name="custom",value=CANARY)], **{kind:body})
            data = exec_fields(row, fields)
            if kind == "login":
                self.assertRegex(data.pop("totp"), r"^\d{6}$")
            self.assertEqual(data, dict.fromkeys(fields-{"totp"}, CANARY))
        with patch("agent_credentials_mcp.exec_runner.execute") as execute:
            for inject in ({}, {"stdin":"field: "}, {"stdin":"{{bad"},
                           {"stdin":{"template":1}}, {"files":{"X":"{{privateKey}}"}},
                           {"files":{"X":{"source":" "}}}, {"env":{"PATH":"password"}},
                           {"env":{"A\n":"password"}}, {"env":{"BW_SESSION":"password"}}):
                self.assertEqual(await self.invoke(inject=inject), Failure.INVALID_ARGUMENT)
            execute.assert_not_called()

    async def test_cancel(self):
        import asyncio
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "started"
            task = asyncio.create_task(self.invoke(cwd=tmp, inject={"files":{"FILE":"password"}},
                command=[sys.executable, "-c", "import os,pathlib,time; pathlib.Path('started').write_text(os.environ['FILE']); time.sleep(5)"]))
            for _ in range(100):
                if path.exists() and path.stat().st_size:
                    break
                await asyncio.sleep(0.01)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertFalse(Path(path.read_text()).parent.exists())

    async def test_flags_and_empty(self):
        backend = MockBackend()
        service = Service("agent", {GRANT}, backend)
        row, = (r for r in backend._records(await backend.snapshot()) if r["id"] == "one")
        self.assertEqual(row["id"], "one")
        for flags in (dict(viewPassword=False), dict(reprompt=1), dict(archivedDate="date")):
            backend._rows["one"] = dict(row, **flags)
            self.assertIsNone(await service.call(NAME, BASE))
        for value in (" ", "bad\nvalue"):
            backend._rows["one"] = dict(row, login={"password": value})
            self.assertEqual(await service.call(NAME, BASE), Failure.FIELD_UNAVAILABLE)

    async def test_redaction(self):
        from agent_credentials_mcp.exec_runner import patterns, project
        import base64
        from urllib.parse import quote, quote_plus
        value = '  foo "+/中文\\  '
        forms = patterns(dict(username="public", notes=value, totp="123456", card_code="321"))
        for text in (value, value.strip()):
            for variant in (text, quote(text), quote(text,safe=""), quote_plus(text),
                            base64.b64encode(text.encode()).decode(), json.dumps(text)[1:-1]):
                result = project(variant.encode(), variant.encode(), forms)
                self.assertEqual(result, dict(stdout="[REDACTED]", stderr="[REDACTED]",
                                              truncated=False, redacted_count=2))
        self.assertEqual(project(b"public 123456 321", b"", forms)["stdout"],
                         "public [REDACTED] [REDACTED]")
        script = """import sys,os
s=os.environ['TOKEN']
print(s)
print(s,file=sys.stderr)"""
        result = await self.invoke(command=[sys.executable, "-c", script])
        self.assertEqual(result["redacted_count"], 2)
        self.assertNotIn(CANARY, str(result))

    async def test_limit(self):
        script = """import os,sys
sys.stdout.write("x"*65530+os.environ['TOKEN']+"y"*200000)
sys.stderr.write("z"*200000)"""
        result = await self.invoke(command=[sys.executable, "-c", script])
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len((result["stdout"]+result["stderr"]).encode()), 65536)
        self.assertNotIn(CANARY[:4], result["stdout"])
        self.assertEqual(result["redacted_count"], 1)
