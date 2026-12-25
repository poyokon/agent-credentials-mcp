"""Exercise only synthetic files, mock records and isolated fake CLI processes."""
import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import test_controlled as harness
else:
    import test_controlled as harness

from agent_credentials_mcp import sources
from agent_credentials_mcp.launcher import load
from agent_credentials_mcp.service import Failure

BASE = harness.wire.BASE
MARK = harness.wire.MARK
PREVIEW = "credentials_login_preview"
IMPORT = "credentials_login_import"
ACTIONS = ["login_preview", "login_import", "record_create"]
REQUEST = dict(source_ref="dev", entry="portal", name="Test portal")


def setup_files(test):
    test.source = test.root / "source.json"
    test.spec = dict(BASE, path=str(test.source), group=["apps"],
                     entries=["portal", "other"], include_url=True)
    test.config["login_sources"] = {"dev": test.spec}
    test.policy.write_text(json.dumps([dict(BASE, subject="reader", actions=ACTIONS)]))
    test.account = dict(username=MARK + "-user", password=MARK,
                        url="http://example.invalid:8081/", notes=MARK, totp=MARK)
    test.group = dict(portal=test.account, other=dict(test.account, url="http://example.invalid:8082/"),
                      forbidden=dict(test.account))
    save(test)


def save(test):
    test.source.write_text(json.dumps({"apps": test.group}))
    test.source.chmod(0o600)
    test.path.write_text(json.dumps(test.config))


class LocalSources(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.path = self.root / "config"
        self.policy = self.root / "policy"
        self.config = dict(subject="reader", policy_path=str(self.policy))
        setup_files(self)
        self.service = load(str(self.path))

    async def call(self, tool=PREVIEW, **changes):
        result = await self.service.call(tool, {**BASE, **REQUEST, **changes})
        self.assertNotIn(MARK, repr(result))
        return result

    async def test_opt_in_and_grants(self):
        for actions, visible in (([], []), (["record_create"], []),
                                 (["login_import", "record_create"], []),
                                 (["login_preview", "login_import"], []),
                                 (["login_preview", "record_create"], [PREVIEW]),
                                 (ACTIONS, [PREVIEW, IMPORT])):
            self.policy.write_text(json.dumps([dict(BASE, subject="reader", actions=actions)]))
            self.service = load(str(self.path))
            names = {t["name"] for t in self.service.tools()}
            self.assertEqual(names.intersection({PREVIEW, IMPORT}), set(visible))
            if PREVIEW not in names:
                self.assertIsNone(await self.call())
            if visible == [PREVIEW]:
                handle = (await self.call())["preview_id"]
                self.assertIsNone(await self.call(IMPORT, preview_id=handle))
        self.config.pop("login_sources")
        save(self)
        self.service = load(str(self.path))
        self.assertFalse({t["name"] for t in self.service.tools()} & {PREVIEW, IMPORT})
        self.assertIsNone(await self.call())

    async def test_closed_config_and_request(self):
        for change in (dict(group="../"), dict(entries=["*"]), dict(entries=[]),
                       dict(entries=["x", "x"]), dict(path="relative"), dict(path="/x/../y"),
                       dict(include_url=1), dict(command="read")):
            self.config["login_sources"]["dev"] = dict(self.spec, **change)
            save(self)
            with self.assertRaises(ValueError):
                load(str(self.path))
        # Even another granted collection must not receive the first one's source.
        self.policy.write_text(json.dumps([dict(BASE, subject="reader", actions=ACTIONS),
            {**BASE, "subject": "reader", "collection_id": "green", "actions": ACTIONS}]))
        self.config["login_sources"]["dev"] = self.spec
        save(self)
        self.service = load(str(self.path))
        with patch.object(self.service.catalog, "checked") as reader:
            for args in (dict(organization_id="other"), dict(collection_id="green"),
                         dict(path=str(self.source)), dict(entry="forbidden"),
                         dict(entry="../portal"), dict(source_ref="other"), dict(entry="*"),
                         dict(input_ref="dev"), dict(username="ignored"), dict(password="ignored"),
                         dict(record_type="sshKey"), dict(name="bad\nlabel")):
                self.assertIsNone(await self.call(**args))
            self.assertIsNone(await self.call(IMPORT))
            self.assertIsNone(await self.call(IMPORT, preview_id="unknown"))
            reader.assert_not_called()

    async def test_untrusted_file_and_fields(self):
        self.source.chmod(0o640)
        self.assertIsNone(await self.call())
        self.source.chmod(0o600)
        alias = self.root / "alias"
        os.link(self.source, alias)
        self.assertIsNone(await self.call())
        self.source.unlink()
        self.source.symlink_to(alias)
        self.assertIsNone(await self.call())
        self.source.unlink()
        alias.rename(self.source)
        for invalid in ('{"apps": {}, "apps": {}}', "[", "[]", " " * (sources.MAX_BYTES + 1)):
            self.source.write_text(invalid)
            self.assertIsNone(await self.call())
        for change in (dict(username="  "), dict(password=None), dict(password=1),
                       dict(password=""), dict(username="x"*513), dict(password="x"*4097),
                       dict(password="x\0"), dict(url="https://test.invalid/?token=hidden"),
                       dict(url="https://u:p@test.invalid"), dict(url="file:///etc"),
                       dict(url=None)):
            self.group["portal"] = dict(self.account, **change)
            save(self)
            self.assertIsNone(await self.call())
        self.group["portal"] = {"username": "test"}
        save(self)
        self.assertIsNone(await self.call())
        self.assertFalse(self.service.backend._rows)

    async def test_bound_short_lived_preview(self):
        for change in (dict(entry="other"), dict(name="Different")):
            handle = (await self.call())["preview_id"]
            self.assertIs(await self.call(IMPORT, preview_id=handle, **change), Failure.STALE)
            self.assertIsNone(await self.call(IMPORT, preview_id=handle))
        with patch.object(sources, "LIFETIME", 0):
            handle = (await self.call())["preview_id"]
        self.assertIs(await self.call(IMPORT, preview_id=handle), Failure.STALE)
        handle = (await self.call())["preview_id"]
        self.service = load(str(self.path))
        self.assertIsNone(await self.call(IMPORT, preview_id=handle))
        self.assertFalse(self.service.backend._rows)

    async def test_recheck_source_on_commit_and_bounded_previews(self):
        with patch.object(sources, "MAX_PREVIEWS", 1):
            first, latest = await self.call(), await self.call()
        self.assertIsNone(await self.call(IMPORT, preview_id=first["preview_id"]))
        original = self.source.rename(self.root / "previous")
        self.source.symlink_to(original)
        handle = latest["preview_id"]
        self.assertIsNone(await self.call(IMPORT, preview_id=handle))
        self.source.unlink()
        original.rename(self.source)
        self.assertIsNone(await self.call(IMPORT, preview_id=handle))
        self.assertFalse(self.service.backend._rows)

    async def test_no_url_concurrent_submissions(self):
        self.spec["include_url"] = False
        self.account.pop("url")
        save(self)
        self.service = load(str(self.path))
        first, second = await self.call(), await self.call()
        self.assertFalse(first["has_uri"])
        replies = await asyncio.gather(*(self.call(IMPORT, preview_id=p["preview_id"])
                                         for p in (first, second)))
        self.assertEqual(replies.count(Failure.CONFLICT), 1)
        row, = self.service.backend._rows.values()
        self.assertEqual(set(row["login"]), {"username", "password"})
        self.assertIs(await self.call(name="Alias"), Failure.CONFLICT)

    async def test_duplicate_url_default_port(self):
        self.account["url"] = "https://example.invalid/a"
        save(self)
        handle = (await self.call())["preview_id"]
        self.assertEqual((await self.call(IMPORT, preview_id=handle))["status"], "login_import")
        self.account["url"] = "https://EXAMPLE.invalid:443/b"
        save(self)
        self.assertIs(await self.call(name="Alias"), Failure.CONFLICT)
        self.assertIs(await self.call(entry="other", name="TEST  PORTAL"), Failure.CONFLICT)

    async def test_root_login_is_explicit_and_closed(self):
        for changes in [dict(format="root_login", entries=["portal"], group=[]),
                        dict(format="root_login", entries=["root"], group=["apps"]),
                        dict(format="guess", entries=["root"], group=[])]:
            self.config["login_sources"]["dev"] = dict(self.spec, **changes)
            save(self)
            with self.assertRaises(ValueError):
                load(str(self.path))
        self.config["login_sources"]["dev"] = dict(self.spec, format="root_login",
                                                    entries=["root"], group=[])
        save(self)
        self.service = load(str(self.path))
        self.source.write_text(json.dumps(self.account))
        self.assertIsNone(await self.call(entry="root"))  # no login_url fallback
        self.source.write_text(json.dumps(dict(self.account, login_url="https://example.invalid/?x")))
        self.assertIsNone(await self.call(entry="root"))
        self.assertIsNone(await self.call(entry="portal"))
        self.assertIsNone(await self.call(entry="root", format="root_login"))


LIST = "credentials_login_sources"


def directory_config(test):
    folder = test.root / "logins"
    folder.mkdir(mode=0o700)
    spec = dict(BASE, path=str(folder), format="directory", exclude_prefixes=["prod-"])
    test.config["login_sources"]["team"] = spec
    test.policy.write_text(json.dumps([dict(BASE, subject="reader", actions=ACTIONS + ["login_sources"])]))
    test.path.write_text(json.dumps(test.config))
    return folder


def write_login(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)


class DirectorySources(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.path = self.root / "config"
        self.policy = self.root / "policy"
        self.config = dict(subject="reader", policy_path=str(self.policy))
        setup_files(self)
        self.folder = directory_config(self)
        self.service = load(str(self.path))

    async def test_dynamic_sources_and_closed_projection(self):
        self.assertEqual((await self.service.call(LIST, BASE))["items"], [])
        login = dict(username=MARK, password=MARK, notes=MARK)
        write_login(self.folder / "data.json", dict(entries={MARK: login}, accounts=[login],
                    sample_accounts=[login], active_account=login, secret=login))
        write_login(self.folder / "another.json", self.account)
        view = await self.service.call(LIST, BASE)
        self.assertNotIn(MARK, repr(view))
        self.assertNotIn(str(self.folder), repr(view))
        self.assertEqual([x["slot"] for x in view["items"]],
                         ["root", "active", "entry_0", "account_0", "member_0"])
        self.assertEqual([x["has_uri"] for x in view["items"]], [True, False, False, False, False])
        self.assertFalse(self.service.backend._rows)

    async def test_ignore_unsafe_paths_and_unrelated_material(self):
        for name in ("prod-sandbox.json", ".hidden.json", "other.JSON", "open.json", "hard.json"):
            write_login(self.folder / name, self.account)
        os.link(self.folder / "hard.json", self.folder / "hard2.json")
        (self.folder / "open.json").chmod(0o644)
        (self.folder / "link.json").symlink_to(self.source)
        (self.folder / "sub").mkdir()
        write_login(self.folder / "sub/private.json", self.account)
        write_login(self.folder / "other.json", {"private": self.account})
        write_login(self.folder / "multiple.json", dict(a_accounts=[self.account], b_accounts=[self.account]))
        write_login(self.folder / "bad.json", dict(self.account, url="file:///secret"))
        view = await self.service.call(LIST, BASE)
        self.assertEqual(view["items"], [])
        self.assertNotIn("prod", repr(view))
        self.folder.chmod(0o755)
        self.assertIsNone(await self.service.call(LIST, BASE))
        with self.assertRaises(ValueError):
            load(str(self.path))

    async def test_scope_binding_and_fresh_read(self):
        path = self.folder / "app.json"
        write_login(path, self.account)
        entry = (await self.service.call(LIST, BASE))["items"][0]["entry"]
        req = dict(BASE, source_ref="team", entry=entry, name="Demo")
        for change in [dict(source_ref="dev"), dict(collection_id="green"),
                       dict(entry="app"), dict(entry="../app"), dict(path=str(path))]:
            self.assertIsNone(await self.service.call(PREVIEW, dict(req, **change)))
        self.assertIsNone(await load(str(self.path)).call(PREVIEW, req))
        ticket = (await self.service.call(PREVIEW, req))["preview_id"]
        write_login(path, dict(self.account, password="rotated"))
        self.assertIs(await self.service.call(IMPORT, dict(req, preview_id=ticket)), Failure.STALE)
        self.assertIs(await self.service.call(PREVIEW, req), Failure.STALE)
        self.assertFalse(self.service.backend._rows)

    async def test_listing_requires_dedicated_grant(self):
        self.policy.write_text(json.dumps([dict(BASE, subject="reader", actions=ACTIONS)]))
        service = load(str(self.path))
        self.assertNotIn(LIST, {t["name"] for t in service.tools()})
        self.assertIsNone(await service.call(LIST, BASE))
        self.assertIsNone(await self.service.call(LIST, dict(BASE, path=str(self.folder))))
        self.assertIsNone(await self.service.call(LIST, dict(BASE, collection_id="green")))
        self.assertEqual((await self.service.call(LIST, dict(BASE, source_ref="dev")))["items"], [])


class SourceWire(harness.CliHarness):
    def setUp(self):
        super().setUp()
        setup_files(self)
        self.start()

    def preview(self, **params):
        reply = self.call(PREVIEW, **{**REQUEST, **params})
        self.assertFalse(reply["isError"])
        info = json.loads(reply["content"][0]["text"])
        self.assertEqual(set(info), {"label", "has_uri", "record_type", "expires_in", "preview_id"})
        return info["preview_id"]

    def test_tool_discovery_and_revoked_write(self):
        def available():
            return {item["name"]: item for item in self.rpc("tools/list")["result"]["tools"]}

        tools = available()
        for tool in (PREVIEW, IMPORT):
            schema = tools[tool]["inputSchema"]
            required = BASE.keys() | REQUEST.keys() | ({"preview_id"} if tool == IMPORT else set())
            self.assertEqual(set(schema["required"]), required)
            self.assertEqual(schema["properties"].keys(), required)
            self.assertFalse(schema["additionalProperties"])
            self.assertEqual(tools[tool]["annotations"]["readOnlyHint"], tool == PREVIEW)
        handle = self.preview()
        self.fault.write_text("readOnly")
        self.assertEqual(self.call(IMPORT, preview_id=handle, **REQUEST), self.denied())
        self.fault.write_text("")
        self.assertEqual(self.call(IMPORT, preview_id=handle, **REQUEST), self.denied())
        self.assertNotIn("create", self.stages())
        self.close()
        self.config.pop("login_sources")
        self.start()
        self.assertFalse({PREVIEW, IMPORT} & available().keys())
        self.assertEqual(self.call(PREVIEW, **REQUEST), self.denied())

    def test_root_login_exact_projection(self):
        self.close()
        self.spec.update(group=[], entries=["root"], format="root_login")
        data = dict(self.account, login_url="https://merchant.invalid/login", extra=self.group)
        self.source.write_text(json.dumps(data))
        self.start()
        req = dict(REQUEST, entry="root")
        handle = self.preview(**req)
        self.assertFalse(self.call(IMPORT, preview_id=handle, **req)["isError"])
        row = json.loads((self.root / "synthetic.json").read_text())[-1]
        self.assertEqual(row["login"], dict(username=data["username"], password=data["password"],
                                             uris=[dict(uri=data["login_url"], match=5)]))
        self.assertNotIn("notes", row)
        self.assertNotIn("extra", row)

    def test_directory_import_and_duplicate_after_restart(self):
        self.close()
        folder = directory_config(self)
        self.start()
        self.assertIn(LIST, {t["name"] for t in self.rpc("tools/list")["result"]["tools"]})
        write_login(folder / "shared.json", {"entries": {"private": self.account}})
        def request():
            response = self.call(LIST, source_ref="team")
            self.assertFalse(response["isError"])
            self.assertNotIn(MARK, repr(response))
            item, = json.loads(response["content"][0]["text"])["items"]
            return dict(REQUEST, source_ref="team", entry=item["entry"])
        req = request()
        handle = self.preview(**req)
        self.assertFalse(self.call(IMPORT, preview_id=handle, **req)["isError"])
        self.close()
        self.start()
        self.assertEqual(self.call(PREVIEW, **req), self.denied())
        self.assertEqual(self.call(PREVIEW, **request())["content"][0]["text"], "Conflict")
        self.assertEqual(self.stages().count("create"), 1)

    def test_directory_without_permission_flags_remains_read_only(self):
        self.close()
        folder = directory_config(self)
        write_login(folder / "accounts.json", self.account)
        self.fault.write_text("missing-readOnly")
        self.start()
        reply = self.call(LIST, source_ref="team")
        self.assertFalse(reply["isError"])
        self.assertNotIn(MARK, repr(reply))
        item, = json.loads(reply["content"][0]["text"])["items"]
        self.assertEqual(item["source_ref"], "team")
        self.fault.write_text("missing-hidePasswords")
        self.preview(source_ref="team", entry=item["entry"])
        self.assertNotIn("create", self.stages())

    def test_import_reloads_source_and_reads_back(self):
        handle = self.preview()
        self.assertNotIn("create", self.stages())
        self.account["password"] += "-new"
        save(self)
        stale = self.call(IMPORT, preview_id=handle, **REQUEST)
        self.assertEqual(stale["content"][0]["text"], "StaleRevision")
        self.assertNotIn("create", self.stages())
        for req in (REQUEST, dict(REQUEST, entry="other", name="Other")):
            handle = self.preview(**req)
            before = self.stages().count("force")
            reply = self.call(IMPORT, preview_id=handle, **req)
            self.assertFalse(reply["isError"])
            self.assertEqual(self.stages().count("force"), before + 2)
            self.assertEqual(self.call(IMPORT, preview_id=handle, **req), self.denied())
        rows = json.loads((self.root / "synthetic.json").read_text())
        for row, key in zip(rows[-2:], ("portal", "other")):
            self.assertEqual(row["collectionIds"], ["blue"])
            self.assertEqual(row["organizationId"], "org-a")
            self.assertNotIn("notes", row)
            account = self.group[key]
            self.assertEqual(row["login"], dict(username=account["username"], password=account["password"],
                                                 uris=[dict(uri=account["url"], match=5)]))
        self.close()
        self.start()
        conflict = self.call(PREVIEW, **REQUEST)
        self.assertEqual(conflict["content"][0]["text"], "Conflict")
        self.assertEqual(self.stages().count("create"), 2)

    def test_readonly_and_uncertain(self):
        for fault in ("readOnly", "hidePasswords", "absent"):
            self.fault.write_text(fault)
            self.assertEqual(self.call(PREVIEW, **REQUEST), self.denied())
        self.fault.write_text("")
        handle = self.preview()
        self.fault.write_text("wrong-value")
        result = self.call(IMPORT, preview_id=handle, **REQUEST)
        self.assertEqual(result["content"][0]["text"], "Uncertain")
        self.assertEqual(self.stages().count("create"), 1)

    def test_missing_flags_allow_verified_import_and_preserve_duplicate_check(self):
        self.fault.write_text("omit-flags")
        handle = self.preview()
        self.assertNotIn("create", self.stages())
        result = self.call(IMPORT, preview_id=handle, **REQUEST)
        self.assertFalse(result["isError"])
        self.assertNotIn(MARK, repr(result))
        self.assertEqual(self.stages().count("force"), 3)
        self.assertEqual(self.call(PREVIEW, **REQUEST)["content"][0]["text"], "Conflict")
        self.assertEqual(self.stages().count("create"), 1)

    def test_missing_flags_and_server_refusal(self):
        self.fault.write_text("omit-flags")
        handle = self.preview()
        self.fault.write_text("omit-flags-deny-collection")
        reply = self.call(IMPORT, preview_id=handle, **REQUEST)
        self.assertEqual(reply, dict(isError=True, content=[dict(type="text", text="CollectionWriteDenied")]))
        self.assertEqual(self.stages().count("create"), 1)
        self.assertEqual(self.call(IMPORT, preview_id=handle, **REQUEST), self.denied())
        self.assertEqual(self.stages().count("create"), 1)
        self.assertFalse((self.root / "submitted").exists())
