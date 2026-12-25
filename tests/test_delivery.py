import asyncio
import base64
import json
import sys
import time

if __package__:
    from . import test_controlled as harness
else:
    import test_controlled as harness

from agent_credentials_mcp import delivery, ssh

# The fixture consumer independently checks the bytes and records only success.
CONSUMER = '''
import base64, hashlib, hmac, os, sys, time
from pathlib import Path
assert len(sys.argv) == 1 and "BW_SESSION" not in os.environ
binary = Path(__file__)
data = sys.stdin.buffer.read()
if binary.name == "use_totp":
    def otp(t):
        digest = hmac.new(b"12345678901234567890", t.to_bytes(8,"big"), hashlib.sha1).digest()
        i = digest[-1] & 15
        return ("%06d" % ((int.from_bytes(digest[i:i+4],"big") & 2147483647) % 1000000)).encode()
    now = int(time.time()) // 30
    assert data in [otp(now), otp(now-1)]
elif binary.name == "use_ssh_key":
    import subprocess
    key = Path("fixture")
    key.write_bytes(data)
    key.chmod(0o600)
    subprocess.run(["/usr/bin/ssh-keygen", "-y", "-P", "", "-f", "fixture"],
                   stdout=subprocess.DEVNULL, check=True)
else:
    assert data == b"FAKE-SECRET-MARKER" + (b"-api" if binary.name == "use_api_key" else b"")
if binary.name == "echo":
    sys.stderr.buffer.write(data)
    sys.stdout.buffer.write(data)
else:
    with binary.with_name("success").open("a") as f:
        f.write(binary.name+"\\n")
'''


class Delivery(harness.CliHarness):
    def test_check_both_collections_before_move(self):
        self.policy.write_text(json.dumps([dict(self.row, collection_id=key, actions=["collection_move"])
                                           for key in ("blue", "green")]))
        self.start()
        args = dict(item_id="one", destination_id="green", expected_revision_date="2026-01-01T00:00:00Z")
        self.fault.write_text("readonly-destination")
        self.assertEqual(self.call("credentials_collection_move", **args), self.denied())
        self.assertNotIn("list-items", self.stages())
        self.assertNotIn("edit", self.stages())
        self.fault.write_text("missing-destination")
        reply = self.call("credentials_collection_move", **args)
        self.assertFalse(reply["isError"])
        self.assertEqual(self.stages().count("edit"), 1)
        rows = json.loads((self.root / "synthetic.json").read_text())
        moved, = (row for row in rows if row["id"] == "one")
        self.assertEqual(moved["collectionIds"], ["green"])

    def test_silent_delivery(self):
        self.assertEqual(delivery.totp(base64.b32encode(b"12345678901234567890").decode(), 59),
                         "287082")
        actions = sorted(delivery.ACTIONS)
        self.policy.write_text(json.dumps([dict(self.row, actions=actions)]))
        mark = harness.wire.MARK
        login = dict(username="demo", password=mark,
                     totp=base64.b32encode(b"12345678901234567890").decode())
        common = dict(name="public", collectionIds=["blue"], organizationId="org-a", revisionDate="r")
        rows = [dict(common, id="one", type=1, login=login,
                     fields=[dict(type=1, name="api", value=mark+"-api")]),
                dict(common, id="two", type=5, sshKey=asyncio.run(ssh.material(self.sessions)))]
        (self.root / "synthetic.json").write_text(json.dumps(rows))
        ledger = self.root / "ledger"
        ledger.mkdir(mode=0o700)
        tickets = {}
        for name in actions + ["echo"]:
            path = self.root / name
            path.write_text(f"#!{sys.executable} -I\n"+CONSUMER)
            path.chmod(0o700)
            tickets[name] = dict(harness.wire.BASE, subject="reader", purpose="test",
                                 item_id="two" if name == "use_ssh_key" else "one",
                                 action=name if name != "echo" else "use_password",
                                 consumer=str(path), expires=int(time.time())+600)
        tickets["use_api_key"]["field"] = "api"
        config = self.root / "consumers"
        config.write_text(json.dumps(dict(ledger=str(ledger), tickets=tickets)))
        config.chmod(0o600)
        self.config["consumers_path"] = str(config)
        args = dict(item_id="one", purpose="test", ticket="use_password")
        self.start()
        for changes in (dict(purpose="bad"), dict(item_id="two"), dict(command="bad"),
                        dict(target="bad"), dict(url="bad"), dict(path="bad"), dict(ticket="no")):
            self.assertEqual(self.call("credentials_use_password", **dict(args, **changes)), self.denied())
        self.assertFalse(self.events())
        for action in actions:
            params = dict(args, item_id=tickets[action]["item_id"], ticket=action)
            result = self.call("credentials_"+action, **params)
            self.assertEqual(result["content"][0]["text"], '{"status": "consumed"}')
        self.assertEqual((self.root/"success").read_text().splitlines(), actions)
        result = self.call("credentials_use_password", **dict(args, ticket="echo"))
        self.assertEqual(result["content"][0]["text"], "Uncertain")
        self.close()
        self.start()
        for ticket in ("echo", "use_password"):
            self.assertEqual(self.call("credentials_use_password", **dict(args, ticket=ticket)), self.denied())
        self.assertEqual((self.root/"success").read_text().splitlines(), actions)

    def test_typed_cli_and_uncertain(self):
        from agent_credentials_mcp.records import ACTIONS
        self.policy.write_text(json.dumps([dict(self.row, actions=sorted(ACTIONS - {"run_action"})),
                                           dict(self.row, collection_id="green",
                                                actions=["collection_move"])]))
        inputs = self.root / "inputs"
        self.config["inputs_path"] = str(inputs)
        mark = harness.wire.MARK

        def call(action, value=None, **params):
            if value is not None:
                binding = dict(harness.wire.BASE, subject="reader", action=action, value=value, **params)
                inputs.write_text(json.dumps(dict(ref=binding)))
                inputs.chmod(0o600)
                params["input_ref"] = "ref"
            self.start()
            try:
                result = self.call("credentials_"+action, **params)
                self.assertFalse(result["isError"], action)
                data = json.loads(result["content"][0]["text"])
                return dict(item_id=data["item_id"], expected_revision_date=data["revision_date"])
            finally:
                self.close()

        self.fault.write_text("omit-flags")
        v = call("record_create", dict(code=mark, number=mark), record_type="card", name="card")
        v = call("record_update", dict(brand="Visa"), **v)
        source = v["item_id"]
        v = call("record_copy", name="copy", **v)
        v = call("record_trash", **v)
        v = call("record_restore", **v)
        v = call("field_set", dict(name="private", type=1, value=mark), **v)
        v = call("folder_set", "fixture-folder", **v)
        v = call("attachment_add", base64.b64encode(mark.encode()).decode(), **v)
        v = call("favorite_set", favorite=True, **v)
        self.fault.write_text("drop-data")
        self.start()
        before = self.stages().count("edit")
        result = self.call("credentials_record_update", name="new", **v)
        self.assertEqual(result["content"][0]["text"], "Uncertain")
        self.assertEqual(self.stages().count("edit"), before+1)
        self.close()
        self.fault.write_text("")
        rows = json.loads((self.root / "synthetic.json").read_text())
        row, = (r for r in rows if r["id"] == source)
        self.assertTrue(row["card"]["code"] == mark)
        call("collection_move", destination_id="green", item_id=row["id"],
             expected_revision_date=row["revisionDate"])
