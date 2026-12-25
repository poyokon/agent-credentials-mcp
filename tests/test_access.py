import asyncio
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_credentials_mcp.backend import (
    CANARY, Collection, EXPECTED, FIXTURE, FixtureItem, SELECTOR, FakeCLI, MockBackend, Snapshot,
)
from agent_credentials_mcp.service import DESCRIPTIONS, Service

SCOPE = {"organization_id": "org-a", "collection_id": "blue"}
SUBJECT = "reader"


class Access(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.log = io.StringIO()
        capture = redirect_stderr(self.log)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        self.grants = frozenset((SUBJECT, SCOPE["organization_id"], SCOPE["collection_id"], op)
                                for op in DESCRIPTIONS)
        self.service = Service(SUBJECT, self.grants, MockBackend())

    def tearDown(self):
        for line in self.log.getvalue().splitlines():
            event = json.loads(line)
            self.assertEqual(set(event), {"action", "outcome"})
            self.assertIn(event["outcome"], {"ok", "denied", "cancelled"})
        self.assertNotIn(CANARY, self.log.getvalue())

    async def call(self, op, **fields):
        return await self.service.call("credentials_" + op, {**SCOPE, **fields})

    async def test_default_deny_and_real_gate(self):
        for subject, grants in ((None, ()), (None, self.grants), ("other", self.grants),
                                (SUBJECT, ())):
            service = Service(subject, grants, MockBackend())
            self.assertIsNone(await service.call("credentials_status", SCOPE))
        with self.assertRaises(PermissionError):
            MockBackend(backend="real")

    async def test_action_grants_independent(self):
        for missing in ("get_metadata", "check_access"):
            grants = (g for g in self.grants if g[-1] != missing)
            self.service = Service(SUBJECT, grants, MockBackend())
            self.assertIsNone(await self.call("check_access", action="get_metadata", item_id="one"))
            self.assertIsNotNone(await self.call("search"))
            self.assertEqual(await self.call("get_metadata", item_id="one") is None,
                             missing == "get_metadata")
        self.assertIsNone(await self.call("check_access", action="get_metadata"))
        self.assertIsNone(await self.call("check_access", action="search", item_id="one"))

    async def test_maintenance_access(self):
        for action in ("create", "update", "rotate_password", "delete"):
            fields = {} if action == "create" else {"item_id": "one"}
            self.service = Service(SUBJECT, [g for g in self.grants if g[-1] != action],
                                   MockBackend())
            self.assertIsNone(await self.call("check_access", action=action, **fields))
            grant = (SUBJECT, "org-a", "blue", action)
            self.service = Service(SUBJECT, self.grants | {grant}, MockBackend())
            self.assertEqual(await self.call("check_access", action=action, **fields),
                             {"allowed": True})
            wrong = {} if fields else {"item_id": "one"}
            self.assertIsNone(await self.call("check_access", action=action, **wrong))
            self.assertIsNone(await self.call("check_access", action=action, item_id="shared"))

    async def test_missing_revision_date_rejected(self):
        broken = Snapshot(
            (Collection("org-a", "blue", "Demo", writable=True),),
            (FixtureItem("org-a", frozenset({"blue"}), "none-rev", "No rev", revision_date=None),
             FixtureItem("org-a", frozenset({"blue"}), "blank-rev", "Blank rev", revision_date="   ")),
        )

        class BrokenCLI(FakeCLI):
            async def read(self):
                return broken

        self.service = Service(SUBJECT, self.grants, MockBackend(factory=BrokenCLI))
        for item_id in ("none-rev", "blank-rev"):
            self.assertIsNone(await self.call("get_metadata", item_id=item_id))
            for action in ("get_metadata", "update", "rotate_password", "delete"):
                self.assertIsNone(await self.call("check_access", action=action, item_id=item_id))

    async def test_scope_and_oracles(self):
        for key in ("foreign", "personal", "hidden", "shared", "absent"):
            self.assertIsNone(await self.call("get_metadata", item_id=key))
            self.assertIsNone(await self.call("check_access", item_id=key, action="get_metadata"))
        for term in ("Private", "Mixed", "Restricted", "Other", CANARY, "token", "absent"):
            self.assertEqual(await self.call("search", query=term),
                             dict(items=[], total=0, next_offset=None))
        self.assertIsNone(await self.call("list_collections", collection_id="Demo"))
        self.assertIsNone(await self.call("list_collections", organization_id="org-b"))

    async def test_filter_before_page_and_count(self):
        for offset, keys, next_offset in ((0, ["one"], 1), (1, ["two"], None), (2, [], None)):
            page = await self.call("search", query="DEMO", offset=offset, limit=1)
            self.assertEqual([i["item_id"] for i in page["items"]], keys)
            self.assertEqual(page["total"], 2)
            self.assertEqual(page["next_offset"], next_offset)
            self.assertNotIn(CANARY, str(page))
        for fields in ({"limit": True}, {"limit": 21}, {"offset": -1}, {"query": []},
                       {"query": "a" * 129}, {"collection_id": "*"}, {"policy_path": CANARY}):
            self.assertIsNone(await self.call("search", **fields))

    async def test_faults_never_reuse_snapshot(self):
        for fault in ("login", "account", "server", "sync", "post", "read", "logout",
                      "timeout", "cancel", "ok"):
            events = []
            started = asyncio.Event()
            paths = []

            class Probe(FakeCLI):
                async def login(self, secret):
                    events.append("login")
                    paths.append(Path(self.env["HOME"]))
                    await super().login(secret)
                    if fault == "login":
                        raise RuntimeError(CANARY)

                async def identity(self):
                    events.append("identity")
                    if fault == "account":
                        return CANARY, EXPECTED[1]
                    if fault == "server" or (fault == "post" and self.fresh):
                        return EXPECTED[0], CANARY
                    return await super().identity()

                async def sync(self):
                    events.append("sync")
                    if fault in ("timeout", "cancel"):
                        started.set()
                        await asyncio.Event().wait()
                    if fault == "sync":
                        return False
                    return await super().sync()

                async def read(self):
                    events.append("read")
                    if fault == "read":
                        raise RuntimeError(CANARY)
                    return FIXTURE

                def logout(self):
                    events.append("logout")
                    super().logout()
                    if fault == "logout":
                        raise RuntimeError(CANARY)

            with self.subTest(fault=fault):
                self.service = Service(SUBJECT, self.grants, MockBackend(
                    factory=Probe, timeout=0.05 if fault == "timeout" else 2))
                task = asyncio.create_task(self.call("search"))
                if fault == "cancel":
                    await asyncio.wait_for(started.wait(), 1)
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                else:
                    self.assertEqual(await task is not None, fault == "ok")
                self.assertEqual(events[-1], "logout")
                self.assertEqual(events.count("logout"), 1)
                self.assertEqual("read" in events, fault in ("read", "logout", "ok"))
                self.assertFalse(paths[0].exists())
                if fault == "ok":
                    self.assertEqual(events, ["login", "identity", "sync", "identity",
                                              "read", "logout"])

    async def test_concurrent_sessions(self):
        instances = []

        def factory(env):
            cli = FakeCLI(env)
            cli.mode = Path(env["HOME"]).stat().st_mode & 0o777
            instances.append(cli)
            return cli

        with tempfile.TemporaryDirectory() as root:
            backend = MockBackend(factory=factory, root=root)
            with patch.object(backend.keychain, "read", return_value=CANARY) as read:
                await asyncio.gather(*(backend.snapshot() for _ in range(8)))
                self.assertTrue(all(c.args == (SELECTOR,) for c in read.call_args_list))
            self.assertEqual(len({cli.env["HOME"] for cli in instances}), 8)
            for cli in instances:
                self.assertEqual(cli.mode, 0o700)
                self.assertEqual(set(cli.env), {"HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR"})
                self.assertEqual(len(set(cli.env.values())), 1)
                self.assertFalse(cli.active or cli.fresh)
            self.assertEqual(list(Path(root).iterdir()), [])

    async def test_success_then_failure_no_fallback(self):
        sync_results = iter((True, False, True))
        reads = []

        class Flaky(FakeCLI):
            async def sync(self):
                self.fresh = next(sync_results)
                return self.fresh

            async def read(self):
                reads.append(self.env["HOME"])
                return FIXTURE

        self.service = Service(SUBJECT, self.grants, MockBackend(factory=Flaky))
        self.assertIsNotNone(await self.call("search"))
        self.assertIsNone(await self.call("search"))
        self.assertEqual(len(reads), 1)
        self.assertIsNotNone(await self.call("search"))
        self.assertEqual(len(set(reads)), 2)

    async def test_keychain_rejection_before_login(self):
        backend = MockBackend()
        self.service = Service(SUBJECT, self.grants, backend)
        with patch.object(backend.keychain, "read", side_effect=RuntimeError(CANARY)), \
                patch.object(FakeCLI, "login") as login, patch.object(FakeCLI, "logout") as logout:
            self.assertIsNone(await self.call("sync"))
            login.assert_not_called()
            logout.assert_called_once()
