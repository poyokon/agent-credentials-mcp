import hashlib
import json
import sys
from pathlib import Path

if __package__:
    from . import test_controlled as harness
else:
    import test_controlled as harness


WORKER = """
import json,os,sys
assert sys.argv[1:] == ["--vault-read"] and sys.flags.isolated
assert not {"EXTRA","BW_SESSION","BW_RO_PASSWORD","BITWARDENCLI_APPDATA_DIR"} & os.environ.keys()
data = json.load(sys.stdin)
assert data["password"] == "FAKE-SECRET-MARKER"
print(json.dumps({"counts":{"hits":len(data)}, "rows":[{"ref":"A1"}]}))
"""


class Jobs(harness.CliHarness):
    args = dict(item_id="one", purpose="report")

    def configure(self, code=WORKER, *, fields="login", actions=("run_job", "use_password"),
                  timeout=3):
        self.policy.write_text(json.dumps([dict(self.row, actions=actions, item_ids=["one"])]))
        self.worker = self.root / "worker.py"
        self.worker.write_text(code)
        self.worker.chmod(0o600)
        job = dict(harness.wire.BASE, **self.args, subject="reader",
                   python=str(Path(sys.executable).resolve()), script=str(self.worker),
                   sha256=hashlib.sha256(code.encode()).hexdigest(), fields=fields,
                   counts=["hits"], columns=["ref"], timeout=timeout)
        manifest = self.root / "jobs"
        manifest.write_text(json.dumps([job]))
        manifest.chmod(0o600)
        self.config["jobs_path"] = str(manifest)

    def test_bound_login_after_logout(self):
        self.configure()
        self.start()
        tools = self.rpc("tools/list")["result"]["tools"]
        job, = [t for t in tools if t["name"] == "credentials_run_job"]
        self.assertTrue(job["annotations"]["openWorldHint"])
        for bad in (dict(item_id="two"), dict(purpose="other"), dict(command="ls"),
                    dict(script="/bad"), dict(url="bad"), dict(fields="login")):
            self.assertEqual(self.call("credentials_run_job", **dict(self.args, **bad)), self.denied())
        self.assertFalse(self.events())
        for _ in range(2):
            reply = self.call("credentials_run_job", **self.args)
            self.assertFalse(reply["isError"])
            self.assertEqual(json.loads(reply["content"][0]["text"]),
                             {"counts":{"hits":2}, "rows":[{"ref":"A1"}]})
        refreshed = ["force" if s == "sync" else s for s in harness.FULL]
        self.assertEqual(self.stages(), refreshed * 2)
        self.worker.write_text("raise SystemExit(0)")
        self.assertEqual(self.call("credentials_run_job", **self.args), self.denied())
        self.assertEqual(self.stages(), refreshed * 2)

    def test_password_only_and_denials(self):
        self.configure(fields="password")
        self.start()
        self.assertEqual(json.loads(self.call("credentials_run_job", **self.args)
                                    ["content"][0]["text"])["counts"], {"hits":1})
        self.fault.write_text("hidePasswords")
        self.assertEqual(self.call("credentials_run_job", **self.args), self.denied())
        self.close()
        self.fault.write_text("")
        for action in ("run_job", "use_password"):
            self.configure(actions=[action])
            self.start()
            self.assertEqual(self.call("credentials_run_job", **self.args), self.denied())
            self.close()

    def test_consumer_output_boundary(self):
        for code in (
            WORKER.replace('"A1"', 'data["password"]'),
            WORKER.replace('"ref"', '"unknown"'),
            WORKER.replace("len(data)", "True"),
            WORKER + "print('extra')",
            WORKER + "import time; time.sleep(5)",
        ):
            self.configure(code, timeout=0.5)
            self.start()
            self.assertEqual(self.call("credentials_run_job", **self.args), self.denied())
            self.close()

    def actions(self, suffix=""):
        worker = WORKER.replace("--vault-read", "--vault-action").replace(
            'data = json.load(sys.stdin)', '''request = json.load(sys.stdin)
assert request["confirmed"] == (request["operation"] == "publish")
assert request["parameters"] == ["--ticket=T1"]
data = request["credentials"]''')
        self.configure(worker + suffix, actions=("run_action", "use_password"))
        path = Path(self.config.pop("jobs_path"))
        row, = json.loads(path.read_text())
        row["operations"] = {"publish": "write", "inspect": "read"}
        path.write_text(json.dumps([row]))
        self.config["action_jobs_path"] = str(path)
        self.start()
        return dict(self.args, operation="publish", confirmed=True, parameters=["--ticket=T1"])

    def test_action_gates_before_login(self):
        args = self.actions()
        tools = {t["name"]: t for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertNotIn("credentials_run_job", tools)
        hints = tools["credentials_run_action"]["annotations"]
        self.assertFalse(hints["readOnlyHint"] or hints["idempotentHint"])
        self.assertTrue(hints["openWorldHint"] and hints["destructiveHint"])
        for bad in (dict(item_id="two"), dict(operation="delete"), dict(confirmed=False),
                    dict(operation="inspect"), dict(confirmed=1), dict(parameters=[{}]),
                    dict(parameters=["x"*8193]), dict(url="bad"), dict(script="bad")):
            self.assertEqual(self.call("credentials_run_action", **dict(args, **bad)), self.denied())
        self.assertEqual(self.call("credentials_run_job", **self.args), self.denied())
        self.worker.write_text("pass")
        self.assertEqual(self.call("credentials_run_action", **args), self.denied())
        self.assertFalse(self.events())

    def test_action_pinned_execution(self):
        args = self.actions()
        for params in (args, dict(args, operation="inspect", confirmed=False)):
            reply = self.call("credentials_run_action", **params)
            self.assertFalse(reply["isError"])
            self.assertEqual(json.loads(reply["content"][0]["text"])["rows"], [{"ref": "A1"}])

    def test_action_uncertain_on_invalid_output(self):
        args = self.actions("print(data['password'])")
        result = self.call("credentials_run_action", **args)
        self.assertEqual(result, dict(isError=True, content=[dict(type="text", text="Uncertain")]))

    def test_action_denies_unscoped_policy(self):
        from agent_credentials_mcp.launcher import policy
        self.policy.write_text(json.dumps([dict(self.row, actions=["run_action"])]))
        with self.assertRaises(ValueError):
            policy(str(self.policy), "reader")
