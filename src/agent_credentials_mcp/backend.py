"""Shared snapshot types and an in-memory mock backend."""
import asyncio
from datetime import datetime, timezone
from uuid import uuid4
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional, Protocol

SELECTOR = ("fixture-service", "fixture-account", "fixture-ring")
EXPECTED = (SELECTOR[1], "vault.invalid")
CANARY = "FAKE-SECRET-MARKER"


@dataclass(frozen=True)
class Collection:
    org: str
    key: str
    name: str
    writable: Optional[bool] = None


@dataclass(frozen=True)
class LoginMetadata:
    has_password: bool
    has_totp: bool
    has_notes: bool
    uri_hosts: tuple


@dataclass(frozen=True)
class Item:
    org: Optional[str]
    collections: frozenset
    key: str
    label: str
    metadata: Optional[LoginMetadata] = None
    is_login: bool = True
    revision_date: Optional[str] = None
    writable: Optional[bool] = None


@dataclass(frozen=True)
class FixtureItem(Item):
    revision_date: str = "2026-01-01T00:00:00Z"
    writable: bool = True
    password: str = field(default=CANARY, repr=False)
    uri: str = field(default="https://example.invalid/?token=" + CANARY, repr=False)


@dataclass(frozen=True)
class Snapshot:
    collections: tuple
    items: tuple
    backend: str = "mock"


FIXTURE = Snapshot(
    (Collection("org-a", "blue", "Demo", writable=True),
     Collection("org-a", "red", "Demo", writable=True),
     Collection("org-b", "blue", "Demo", writable=True)),
    (FixtureItem("org-a", frozenset({"red"}), "hidden", "Restricted"),
     FixtureItem("org-a", frozenset({"blue"}), "one", "Demo mail"),
     FixtureItem(None, frozenset(), "personal", "Private"),
     FixtureItem("org-a", frozenset({"red", "blue"}), "shared", "Mixed"),
     FixtureItem("org-b", frozenset({"blue"}), "foreign", "Other"),
     FixtureItem("org-a", frozenset({"blue"}), "two", "Demo build")),
)


class Keychain(Protocol):
    def read(self, selector: tuple) -> str: ...


class CLI(Protocol):
    async def login(self, secret: str) -> None: ...
    async def identity(self) -> tuple: ...
    async def sync(self) -> bool: ...
    async def read(self) -> Snapshot: ...
    def logout(self) -> None: ...


class FakeKeychain:
    def read(self, selector):
        if selector != SELECTOR:
            raise PermissionError
        return CANARY


class FakeCLI:
    def __init__(self, env):
        self.env = env
        self.active = self.fresh = False

    async def login(self, secret):
        self.active = secret == CANARY
        self.fresh = False

    async def identity(self):
        if not self.active:
            raise PermissionError
        return EXPECTED

    async def sync(self):
        await asyncio.sleep(0)
        self.fresh = self.active
        return self.fresh

    async def read(self):
        if not self.active or not self.fresh:
            raise PermissionError
        return FIXTURE

    def logout(self):
        self.active = self.fresh = False


class MockBackend:
    def __init__(self, *, backend="mock", keychain=None, factory=FakeCLI,
                 root=None, timeout=3):
        if backend != "mock":
            raise PermissionError
        self.keychain: Keychain = keychain or FakeKeychain()
        self.factory = factory
        self.root = root
        self.timeout = timeout
        self._rows = {}
        self._personal = {"personal": dict(id="personal", name="Private", type=1,
                          organizationId=None, collectionIds=[], revisionDate="2026-01-01T00:00:00Z",
                          login=dict(username=CANARY, password=CANARY))}

    async def personal(self, vault, action, args, move):
        from . import personal

        with TemporaryDirectory(prefix="credential-personal-", dir=self.root):
            if action == "personal_list":
                return personal.listing(self._personal.values(), [], args)
            if action != "personal_move_to_org" or not move:
                raise PermissionError
            move.check_collection(self._collections(FIXTURE))
            row = move.prepare(self._personal.values())
            move.mark_submitted()
            self._rows[row["id"]] = dict(row, organizationId=args["organization_id"],
                                         collectionIds=[args["collection_id"]],
                                         revisionDate=datetime.now(timezone.utc).isoformat())
            del self._personal[row["id"]]

    async def verify_move(self, move):
        view = await self.snapshot()
        move.check_collection(self._collections(view))
        return await move.execute(None, None, self._records(view))

    def _records(self, view):
        rows = list(self._rows.values())
        for item in view.items:
            if item.key not in self._rows:
                rows.append(dict(id=item.key, organizationId=item.org,
                                 edit=item.writable, viewPassword=True,
                                 collectionIds=list(item.collections), name=item.label,
                                 revisionDate=item.revision_date, type=1 if item.is_login else 2,
                                 login=dict(username=item.key, password=getattr(item, "password", ""),
                                            uris=[{"uri": getattr(item, "uri", "")}])))
        return rows

    @staticmethod
    def _collections(view):
        return [dict(id=c.key, name=c.name, organizationId=c.org, hidePasswords=False,
                     readOnly=None if c.writable is None else c.writable is not True)
                for c in view.collections]

    async def discover(self, request):
        view = await self.snapshot()
        orgs = [dict(id=org, name=org) for org in {c.org for c in view.collections}]
        return request.project(orgs, self._collections(view), self._records(view) if request.search else [])

    async def perform(self, operation):
        from copy import deepcopy
        from .records import READS

        view = await self.snapshot()
        operation.check_collection(self._collections(view))
        result = await operation.prepare(self._records(view), self.root)
        if operation.action in READS:
            return result
        row = deepcopy(operation.expected)
        row.setdefault("edit", True)
        row.setdefault("viewPassword", True)
        operation.key = row.setdefault("id", uuid4().hex)
        row["revisionDate"] = datetime.now(timezone.utc).isoformat()
        if operation.action == "record_trash":
            row["deletedDate"] = row["revisionDate"]
        if operation.action == "folder_set" and operation.values not in ("fixture-folder", None):
            raise PermissionError
        if operation.action == "attachment_add":
            row["attachments"] = [*(row.get("attachments") or []),
                                  dict(id=uuid4().hex, fileName="upload.bin",
                                       data=operation.content)]
        operation.mark_submitted()
        result = operation.verify([row])
        self._rows[row["id"]] = row
        return result

    async def write(self, action, args):
        from . import maintenance, projection

        view = await self.snapshot()
        scope, = (c for c in view.collections if c.org == args["organization_id"]
                  and c.key == args["collection_id"])
        projection.require_write(scope.writable)
        rows = []
        for item in view.items:
            if item.org != scope.org or item.collections != {scope.key}:
                continue
            row = self._rows.get(item.key)
            if row is None:
                row = dict(id=item.key, organizationId=item.org, collectionIds=[scope.key],
                           edit=item.writable, viewPassword=True,
                           revisionDate=item.revision_date, name=item.label,
                           type=1 if item.is_login else 2,
                           login=dict(username=item.key, password=getattr(item, "password", ""),
                                      uris=[{"uri": getattr(item, "uri", "")}]))
            if projection.exclusive(row, args):
                rows.append(row)
        row = maintenance.prepare(action, args, rows)
        row.setdefault("edit", True)
        row.setdefault("viewPassword", True)
        if action == "create":
            row["id"] = uuid4().hex
        row["revisionDate"] = datetime.now(timezone.utc).isoformat()
        if action == "delete":
            row["deletedDate"] = row["revisionDate"]
        result = maintenance.result(action, args, row)
        self._rows[row["id"]] = row
        return result

    async def _refresh(self, cli: CLI):
        await cli.login(self.keychain.read(SELECTOR))
        if await cli.identity() != EXPECTED:
            raise PermissionError
        if await cli.sync() is not True or await cli.identity() != EXPECTED:
            raise PermissionError
        return await cli.read()

    async def snapshot(self):
        with TemporaryDirectory(prefix="credential-mock-", dir=self.root) as home:
            path = Path(home)
            path.chmod(0o700)
            env = dict.fromkeys(("HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR"), home)
            cli = self.factory(env)
            try:
                # Wait separately so caller cancellation wins even when refresh
                # completes in the very same event-loop turn on older Python.
                refresh = asyncio.create_task(self._refresh(cli))
                try:
                    done, _ = await asyncio.wait({refresh}, timeout=self.timeout)
                    if not done:
                        raise asyncio.TimeoutError
                    view = refresh.result()
                    if not self._rows:
                        return view
                    from .projection import items
                    original = (i for i in view.items if i.key not in self._rows)
                    return Snapshot(view.collections, (*original, *items(self._rows.values())))
                finally:
                    if not refresh.done():
                        refresh.cancel()
                        await asyncio.gather(refresh, return_exceptions=True)
                    elif not refresh.cancelled():
                        refresh.exception()
            finally:
                # Local and synchronous so another cancellation cannot skip logout.
                cli.logout()
