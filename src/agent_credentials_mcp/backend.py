"""Closed Preview boundary. No shell, external CLI, keychain or network."""
import asyncio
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


@dataclass(frozen=True)
class FixtureItem(Item):
    password: str = field(default=CANARY, repr=False)
    uri: str = field(default="https://example.invalid/?token=" + CANARY, repr=False)


@dataclass(frozen=True)
class Snapshot:
    collections: tuple
    items: tuple
    backend: str = "mock"


FIXTURE = Snapshot(
    (Collection("org-a", "blue", "Demo"),
     Collection("org-a", "red", "Demo"),
     Collection("org-b", "blue", "Demo")),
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


class Preview:
    def __init__(self, *, backend="mock", keychain=None, factory=FakeCLI,
                 root=None, timeout=3):
        if backend != "mock":
            raise PermissionError
        self.keychain: Keychain = keychain or FakeKeychain()
        self.factory = factory
        self.root = root
        self.timeout = timeout

    async def _refresh(self, cli: CLI):
        await cli.login(self.keychain.read(SELECTOR))
        if await cli.identity() != EXPECTED:
            raise PermissionError
        if await cli.sync() is not True or await cli.identity() != EXPECTED:
            raise PermissionError
        return await cli.read()

    async def snapshot(self):
        with TemporaryDirectory(prefix="credential-preview-", dir=self.root) as home:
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
                    return refresh.result()
                finally:
                    if not refresh.done():
                        refresh.cancel()
                        await asyncio.gather(refresh, return_exceptions=True)
                    elif not refresh.cancelled():
                        refresh.exception()
            finally:
                # Local and synchronous so another cancellation cannot skip logout.
                cli.logout()
