import asyncio
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_credentials_mcp.backend import MockBackend, CANARY
from agent_credentials_mcp.service import Service, Failure
from agent_credentials_mcp import projection, records

BASE = dict(organization_id="org-a", collection_id="blue")


def version(data):
    return dict(item_id=data["item_id"], expected_revision_date=data["revision_date"])


class Records(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.adapter = MockBackend()
        self.inputs = {}
        self.grants = {("agent", "org-a", "blue", op) for op in records.ACTIONS}
        self.service = Service("agent", self.grants, self.adapter, self.inputs)

    async def call(self, action, value=None, **args):
        params = dict(BASE, **args)
        if value is not None:
            self.inputs["ref"] = dict(params, action=action, subject="agent", value=value)
            params["input_ref"] = "ref"
        result = await self.service.call("credentials_" + action, params)
        self.assertNotIn(CANARY, json.dumps(result, default=str))
        return result

    async def test_lifecycle(self):
        for key, value in {
            "card": dict(number=CANARY, code=CANARY),
            "identity": dict(firstName=CANARY, ssn=CANARY),
            "login": dict(username=CANARY, totp=CANARY, password=CANARY),
            "secureNote": dict(notes=CANARY),
            "sshKey": None
        }.items():
            with self.subTest(key):
                created = await self.call("record_create", value, name=key, record_type=key)
                found = await self.call("record_search", query=key.upper(), record_type=key)
                self.assertEqual(found["items"][0]["item_id"], created["item_id"])
                updated = await self.call("record_update", name="new-"+key, **version(created))
                copied = await self.call("record_copy", name="copy-"+key, **version(updated))
                deleted = await self.call("record_trash", **version(copied))
                self.assertTrue(deleted["trashed"])
                self.assertIsNone(await self.call("record_detail", item_id=copied["item_id"]))
                trash = await self.call("record_search", trashed=True, record_type=key)
                restored = await self.call("record_restore", **version(trash["items"][0]))
                info = await self.call("record_detail", item_id=restored["item_id"])
                self.assertFalse(info["trashed"])
                self.assertEqual(info["record_type"], key)
                raw = self.adapter._rows[restored["item_id"]]
                for field, wanted in (value or self.adapter._rows[created["item_id"]][key]).items():
                    self.assertTrue((raw if field == "notes" else raw[key])[field] == wanted)

    async def test_keys_and_password(self):
        key = await self.call("record_create", name="key", record_type="sshKey")
        get = dict(item_id=key["item_id"])
        original = await self.call("ssh_public", **get)
        private = self.adapter._rows[key["item_id"]]["sshKey"]["privateKey"]
        self.assertNotIn(private, str(original))
        rotated = await self.call("ssh_rotate", **version(key))
        self.assertFalse(rotated["external_updated"])
        new = await self.call("ssh_public", **get)
        self.assertNotEqual(original["fingerprint"], new["fingerprint"])
        self.assertIsNone(await self.call("ssh_import", dict(privateKey=CANARY), **version(rotated)))
        imported = await self.call("ssh_import", dict(privateKey=private), **version(rotated))
        self.assertFalse(imported["external_updated"])
        self.assertEqual((await self.call("ssh_public", **get))["public_key"], original["public_key"])
        login = await self.call("record_create", name="auto", record_type="login")
        before = self.adapter._rows[login["item_id"]]["login"]["password"]
        self.assertEqual(len(before), 32)
        self.service = Service("agent", self.grants | {("agent", "org-a", "blue", "rotate_password")},
                               self.adapter)
        reply = await self.call("rotate_password", generate=True, **version(login))
        self.assertTrue(reply["generated"])
        self.assertTrue(self.adapter._rows[login["item_id"]]["login"]["password"] != before)

    async def test_omitted_visibility_never_serializes_a_redacted_record(self):
        row = dict(id="one", type=1, name="public", revisionDate="v1",
                   organizationId="org-a", collectionIds=["blue"])
        args = dict(BASE, item_id="one", expected_revision_date="v1")
        for fields in (dict(login={}), dict(login={"password": None, "totp": None}),
                       dict(login={"password": ""}), dict(login={"password": CANARY},
                                                          fields=[dict(type=1, value=None)])):
            for action in ("record_update", "record_copy", "favorite_set"):
                with self.subTest(action=action), self.assertRaises(projection.UnknownPermissions):
                    op = records.Operation(action, dict(args, name="new", favorite=True))
                    await op.prepare([dict(row, **fields)], None)
        # The trash command sends only the ID. A visible passwordless login is also safe.
        empty = dict(row, login={"password": None})
        await records.Operation("record_trash", args).prepare([empty], None)
        update = records.Operation("record_update", dict(args, name="new"))
        await update.prepare([dict(empty, viewPassword=True)], None)
        self.assertIsNone(update.expected["login"]["password"])
        with self.assertRaises(PermissionError):
            await records.Operation("record_trash", args).prepare([dict(empty, edit=False)], None)

    async def test_hidden_field_history(self):
        prior = dict(password="earlier", lastUsedDate="before")
        old = dict(id="one", name="label", type=1, login={}, revisionDate="v1",
                   edit=True, viewPassword=True,
                   organizationId="org-a", collectionIds=["blue"], passwordHistory=[prior],
                   fields=[dict(name="api", type=1, value=CANARY)])
        op = records.Operation("field_set", dict(BASE, item_id="one", expected_revision_date="v1"),
                               dict(name="api", type=1, value="replacement"))
        await op.prepare([old], None)
        entry = dict(password="api: " + CANARY, lastUsedDate="now")
        for history in ([prior], [entry, prior]):
            result = op.verify([dict(op.expected, revisionDate="v2", passwordHistory=history)])
            self.assertNotIn(CANARY, str(result))
        for history in ([], [entry], [dict(entry, password="wrong"), prior],
                        [entry, dict(prior, password="changed")], [entry, entry, prior]):
            with self.assertRaises(ValueError):
                op.verify([dict(op.expected, revisionDate="v2", passwordHistory=history)])

    async def test_associated(self):
        import base64
        row = await self.call("record_create", name="item", record_type="login")
        for op, value, extra in [
            ("field_set", dict(name="key", type=1, value=CANARY), {}),
            ("field_set", dict(name="key", type=1, value=CANARY+"2"), {}),
            ("favorite_set", None, dict(favorite=True)),
            ("folder_set", "fixture-folder", {}),
            ("attachment_add", base64.b64encode(CANARY.encode()).decode(), {}),
            ("collection_move", None, dict(destination_id="red")),
        ]:
            with self.subTest(op):
                self.service = Service("agent", self.grants - {("agent", "org-a", "blue", op)},
                                       self.adapter, self.inputs)
                self.assertIsNone(await self.call(op, value, **extra, **version(row)))
                self.service = Service("agent", self.grants, self.adapter, self.inputs)
                if op == "collection_move":
                    self.assertIsNone(await self.call(op, **extra, **version(row)))
                    self.service = Service("agent", self.grants | {("agent", "org-a", "red", op)},
                                           self.adapter)
                row = await self.call(op, value, **extra, **version(row))
                self.assertIsInstance(row, dict)
        stored = self.adapter._rows[row["item_id"]]
        self.assertEqual(stored["collectionIds"], ["red"])
        self.assertTrue(stored["favorite"])
        self.assertEqual(stored["folderId"], "fixture-folder")
        self.assertTrue(stored["attachments"][0]["data"] == CANARY.encode())
        self.assertTrue(stored["fields"][0]["value"] == CANARY+"2")
        self.assertIsNone(await self.call("record_detail", item_id=row["item_id"]))

    async def test_scope_and_concurrency(self):
        from agent_credentials_mcp.launcher import policy
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "policy"
            actions = ["record_search", "record_update", "search", "get_metadata"]
            path.write_text(json.dumps([dict(BASE, subject="agent", actions=actions, item_ids=["one"])]))
            grants = policy(str(path), "agent")
        self.service = Service("agent", grants, self.adapter)
        for action in ("search", "record_search"):
            found = await self.call(action)
            self.assertEqual(found["total"], 1)
            self.assertEqual(found["items"][0]["item_id"], "one")
        self.assertIsNone(await self.call("get_metadata", item_id="two"))
        self.assertIsNone(await self.call("record_detail", item_id="one"))
        self.assertIsNone(await self.call("use_password", ticket="fake", purpose="test", item_id="one"))
        current = version(await self.call("get_metadata", item_id="one"))
        self.assertIsNone(await self.call("record_update", name="no", **dict(current, item_id="two")))
        replies = await asyncio.gather(*(self.call("record_update", name=name, **current)
                                         for name in ("a", "b")))
        self.assertEqual(replies.count(Failure.STALE), 1)
        self.assertEqual(sum(isinstance(r, dict) for r in replies), 1)
        self.service = Service("wrong", grants, self.adapter)
        self.assertIsNone(await self.call("record_search"))
