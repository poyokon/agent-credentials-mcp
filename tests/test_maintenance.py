import json
import sys
import unittest
from pathlib import Path

if __package__:
    from . import test_stdio as wire
else:
    import test_stdio as wire

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_credentials_mcp.maintenance import CLASSES, password
from agent_credentials_mcp.service import validate

REV = "2026-01-01T00:00:00Z"
TARGET = dict(item_id="one", expected_revision_date=REV)
CREATE = dict(name="Label", username=wire.MARK + "-user", password=wire.MARK,
              notes=wire.MARK, uris=["https://example.invalid/" + wire.MARK])
WRITES = ("create", "update", "rotate_password", "delete")


class Contracts(unittest.TestCase):
    def test_invalid(self):
        for key, values in {
            "username": ["", "   ", "a\n", "\0", "界" * 171, None],
            "password": ["", "\0", "界" * 1366, None],
            "notes": ["\0", "界" * 2731, None],
            "name": [" " * 3, "x" * 129, None],
            "uris": [None, [1], "https://a", ["https://a"] * 11, ["https://a/" + "x"*503]],
            "organization_id": ["", "X", "a"*65, "org\n"],
            "collection_id": ["", "a b", 1],
            "unknown": ["bad"],
        }.items():
            for value in values:
                with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                    validate("create", {**wire.BASE, **CREATE, key: value})
        for uri in ("https://a?", "https://a#", "http://@a", "http://user@a", "http://",
                    "https://a\\b", "ftp://a", "https://a/\x7f", "https://a:\n", "http://a:65536"):
            with self.assertRaises(ValueError):
                validate("create", {**wire.BASE, **CREATE, "uris": [uri]})
        for op in WRITES[1:]:
            for rev in ("", "   ", None, 1):
                with self.assertRaises(ValueError):
                    validate(op, {**wire.BASE, **TARGET, "expected_revision_date": rev})
        for changes in ({}, dict(password="x"), dict(username=None), dict(name=None)):
            with self.assertRaises((ValueError, KeyError)):
                validate("update", {**wire.BASE, **TARGET, **changes})
        for options in ({}, dict(generate=False), dict(generate=True, password="p"),
                        dict(generate=True, length=True), dict(generate=True, length=129),
                        dict(generate=True, length=15), dict(generate=True, symbols=0),
                        dict(password="p", length=32), dict(password="p", uppercase=False),
                        dict(generate=True, **dict.fromkeys(CLASSES, False))):
            with self.assertRaises(ValueError):
                validate("rotate_password", {**wire.BASE, **TARGET, **options})

    def test_limits_and_generation(self):
        validate("create", {**wire.BASE, **CREATE, "username": "é"*256, "password": "é"*2048,
                            "notes": "é"*4096, "uris": ["https://a/" + "x"*502]*10})
        self.assertEqual(len(password({"generate": True})), 32)
        for length in (16, 128):
            for mask in range(1, 16):
                opts = {k: bool(mask & (1 << i)) for i, k in enumerate(CLASSES)}
                value = password(dict(opts, generate=True, length=length))
                self.assertEqual(len(value), length)
                for key, group in CLASSES.items():
                    self.assertEqual(bool(set(group).intersection(value)), opts[key])


class Maintenance(wire.WireHarness):
    def enable(self):
        self.policy.write_text(json.dumps([dict(self.row, actions=self.row["actions"] + list(WRITES))]))
        self.start()

    def data(self, op, **fields):
        reply = self.call("credentials_" + op, **fields)
        self.assertFalse(reply["isError"])
        return json.loads(reply["content"][0]["text"])

    def test_read_only(self):
        self.start()
        for op, fields in zip(WRITES, (CREATE, dict(TARGET, name="Demo mail"),
                                       dict(TARGET, generate=True), TARGET)):
            self.assertEqual(self.call("credentials_" + op, **fields), self.denied())
            args = {} if op == "create" else {"item_id": "one"}
            self.assertEqual(self.call("credentials_check_access", action=op, **args), self.denied())

    def test_lifecycle(self):
        self.enable()
        tools = {t["name"]: t for t in self.rpc("tools/list")["result"]["tools"]}
        for op in WRITES:
            tool = tools["credentials_" + op]
            self.assertFalse(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["inputSchema"]["additionalProperties"])
        self.assertFalse(tools["credentials_create"]["annotations"]["idempotentHint"])
        self.assertTrue(tools["credentials_delete"]["annotations"]["destructiveHint"])
        created = self.data("create", **CREATE)
        key = created["item_id"]
        self.assertEqual(created, dict(item_id=key, label="Label", status="created",
                                       revision_date=created["revision_date"], has_password=True,
                                       has_notes=True, has_totp=False, uri_hosts=["https://example.invalid"]))
        updated = self.data("update", item_id=key, expected_revision_date=created["revision_date"],
                            notes=None, uris=None)
        self.assertEqual(updated, dict(created, revision_date=updated["revision_date"],
                                       status="updated", has_notes=False, uri_hosts=[]))
        rev = updated["revision_date"]
        for mode in ({"generate": True}, {"password": wire.MARK}):
            result = self.data("rotate_password", item_id=key, expected_revision_date=rev, **mode)
            self.assertNotEqual(result["revision_date"], rev)
            rev = result["revision_date"]
            self.assertEqual(result, dict(item_id=key, label="Label", has_password=True,
                                          generated="generate" in mode, status="rotated", revision_date=rev))
        self.assertEqual(self.data("get_metadata", item_id=key)["revision_date"], rev)
        self.assertEqual(self.data("delete", item_id=key, expected_revision_date=rev),
                         dict(item_id=key, status="trashed"))
        self.assertEqual(self.call("credentials_get_metadata", item_id=key), self.denied())
        self.assertEqual(self.data("search", query="Label")["total"], 0)
        self.assertNotEqual(self.data("create", **CREATE)["item_id"], key)

    def test_layered_errors(self):
        self.enable()
        stale = dict(TARGET, expected_revision_date="old", name="Demo build")
        for key in ("hidden", "personal", "foreign", "shared", "missing"):
            self.assertEqual(self.call("credentials_update", **dict(stale, item_id=key)),
                             self.denied())
        for extra in ({"password": wire.MARK}, {"collection_id": "red"},
                      {"organization_id": "org-b"}, {"username": ""}):
            self.assertEqual(self.call("credentials_update", **{**stale, **extra}), self.denied())
        self.assertEqual(self.call("credentials_update", **stale),
                         dict(isError=True, content=[dict(type="text", text="StaleRevision")]))
        conflict = dict(isError=True, content=[dict(type="text", text="Conflict")])
        self.assertEqual(self.call("credentials_update", **TARGET, name=" Ｄemo   BUILD "), conflict)
        self.data("create", **CREATE)
        for changes in (dict(name="ＬABEL "), dict(name="Second", username=CREATE["username"].lower(),
                                               uris=["http://EXAMPLE.invalid:80/new"])):
            self.assertEqual(self.call("credentials_create", **{**CREATE, **changes}), conflict)
        self.assertEqual(self.call("credentials_update", **TARGET, username=CREATE["username"]),
                         conflict)
        self.assertEqual(self.call("credentials_update", item_id="one",
                                   expected_revision_date="   ", name="Blank rev"), self.denied())
        self.assertEqual(self.data("get_metadata", item_id="one")["revision_date"], REV)

    def test_partial_write_grant(self):
        self.policy.write_text(json.dumps([dict(
            self.row, actions=self.row["actions"] + ["rotate_password"])]))
        self.start()
        names = {t["name"] for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertEqual(names, set(wire.CASES) | {"credentials_rotate_password"})
        rotated = self.data("rotate_password", **TARGET, generate=True)
        self.assertEqual(rotated["status"], "rotated")
        self.assertEqual(self.call("credentials_rotate_password", collection_id="red",
                                   item_id="hidden", expected_revision_date=REV, generate=True),
                         self.denied())
        self.assertEqual(self.call("credentials_create", **CREATE), self.denied())
        self.assertEqual(self.call("credentials_update", **TARGET, name="Nope"), self.denied())
        self.assertEqual(self.call("credentials_delete", **TARGET), self.denied())
