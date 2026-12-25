"""Isolated CLI profiles. Only metadata reads may share a short-lived login."""
import asyncio
import base64
import json
import os
import re
import signal
import sys
from dataclasses import dataclass
from functools import cached_property
from tempfile import TemporaryDirectory
from typing import Optional

from . import discovery, maintenance, personal, projection, records, sessions
from .server import unique
from .service import Failure, ID, WriteRejected

DEVNULL = asyncio.subprocess.DEVNULL
MAX_OUTPUT = 32 * 1024 * 1024
WRITE_DENIALS = {
    "no rights to modify the collection": Failure.COLLECTION_DENIED,
    "you do not have permission to edit this item": Failure.ITEM_DENIED,
    "you do not have permission to edit this cipher": Failure.ITEM_DENIED,
    "you do not have permission to perform this action": Failure.FORBIDDEN,
    "forbidden": Failure.FORBIDDEN,
}


def write_response(code, output):
    """Classify only the CLI's structured response to a single write command."""
    reply = json.loads(output, object_pairs_hook=unique)
    if not isinstance(reply, dict):
        raise ValueError
    if code == 0 and reply.get("success") is True:
        return reply.get("data")
    if (code == 1 and reply.get("success") is False
            and reply.keys() <= {"success", "message", "data"} and reply.get("data") is None
            and isinstance(reply.get("message"), str)):
        reason = WRITE_DENIALS.get(reply["message"].strip().removesuffix(".").casefold())
        if reason is not None:
            raise WriteRejected(reason)
    raise RuntimeError


async def terminate(process):
    # A wrapper may exit before its children or leave its stdout pipe open.
    try:
        os.killpg(process.pid, signal.SIGTERM)
        await asyncio.sleep(0.2)
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    await process.communicate()


async def _diagnostic(stream):
    # Drain concurrently, retain only a bounded tail, never log the CLI message.
    tail = b""
    while chunk := await stream.read(4096):
        tail = (tail + chunk)[-4096:]
    return tail


def _read_failure(stage, diagnostic):
    for line in reversed(diagnostic.lower().splitlines()):
        line = line.strip().rstrip(b".")
        if stage == "sync":
            line = line.removeprefix(b"syncing failed: ")
        if line in {b"rate limit exceeded. try again later", b"too many login requests",
                    b"too many requests", b"429 too many requests", b"http 429"}:
            raise sessions.RateLimited
        if stage == "login" and line in {b"username or password is incorrect. try again",
                                          b"invalid username or password",
                                          b"incorrect email or password"}:
            raise sessions.LoginRejected
        if re.search(rb"\b(econnrefused|econnreset|enotfound|etimedout|eai_again|"
                     rb"ehostunreach|enetunreach|unable_to_verify_leaf_signature)\b", line):
            raise sessions.ConnectionFailed


async def run(env, *argv, capture=True, payload=None, on_spawn=None, silent=False,
              output_limit=MAX_OUTPUT, diagnose=None):
    # BW_RESPONSE wraps JSON on stdout. Never parse stderr, status, or logout as
    # proof of a rejected write. Even commands without a receipt can be refused.
    writing = on_spawn is not None
    if diagnose and (writing or silent or diagnose not in ("login", "sync")):
        raise ValueError
    if writing:
        env = dict(env, BW_RESPONSE="true")
        capture = True

    async def start():
        process = await asyncio.create_subprocess_exec(
            *argv, shell=False, start_new_session=True, env=env, cwd=env["HOME"],
            stdin=asyncio.subprocess.PIPE if payload is not None else DEVNULL,
            stdout=asyncio.subprocess.PIPE if capture else DEVNULL,
            stderr=(asyncio.subprocess.PIPE if diagnose else
                    asyncio.subprocess.STDOUT if silent else DEVNULL))
        if on_spawn:
            on_spawn()
        return process

    spawn = asyncio.create_task(start())
    try:
        # The owner cancels each worker at most once. Keep the process handle
        # even if a timeout races with creation.
        process = await asyncio.shield(spawn)
    except asyncio.CancelledError:
        await terminate(await spawn)
        raise
    finally:
        for key in ("BW_RO_PASSWORD", "BW_CLIENTID", "BW_CLIENTSECRET"):
            env.pop(key, None)

    output = bytearray()
    diagnostic = asyncio.create_task(_diagnostic(process.stderr)) if diagnose else None
    try:
        if payload is not None:
            # The transport drains queued bytes before EOF while stdout is read.
            process.stdin.write(payload)
            process.stdin.close()
        if capture:
            while chunk := await process.stdout.read(65536):
                if silent:
                    raise ValueError
                output.extend(chunk)
                if len(output) > output_limit:
                    raise ValueError
        if silent:
            await process.stdin.wait_closed()
        code = await process.wait()
        if diagnostic:
            message = await diagnostic
    except BaseException:
        if diagnostic:
            diagnostic.cancel()
            await asyncio.gather(diagnostic, return_exceptions=True)
        await terminate(process)
        raise
    if writing:
        return write_response(code, output)
    if code:
        if diagnose and code == 1:
            _read_failure(diagnose, message)
        raise RuntimeError
    return output


def single_line(data):
    value = data.decode().removesuffix("\n").removesuffix("\r")
    if not value or any(c in value for c in "\r\n\0"):
        raise ValueError
    return value


async def finish(cleanup, cancelled):
    """Repeated cancellation must not cancel the reaper or skip directory removal."""
    task = asyncio.create_task(cleanup)
    while not task.done():
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        if not task.cancelled():
            task.exception()
        raise asyncio.CancelledError
    return task.result()


@dataclass(frozen=True, repr=False)
class Bitwarden:
    open_world = True

    server_url: str
    account: str
    keychain_service: str
    keychain_account: str
    keychain_path: Optional[str]
    bw_bin: str
    security_bin: str
    root: Optional[str]
    timeout: float
    cleanup_timeout: float
    session_policy: Optional[sessions.Policy] = None

    @cached_property
    def reader(self):
        return sessions.ReadSession(self)

    async def close(self):
        if "reader" in self.__dict__:
            await finish(self.reader.close(), False)

    async def _password(self, env):
        return await self._keychain(env, self.keychain_service, self.keychain_account)

    async def _keychain(self, env, service, account):
        args = [self.security_bin, "find-generic-password", "-s", service, "-a", account, "-w"]
        if self.keychain_path:
            args.append(self.keychain_path)
        return single_line(await run(env, *args))

    async def _json(self, env, *args):
        return json.loads(await run(env, self.bw_bin, *args), object_pairs_hook=unique)

    async def _verify(self, env, synced=False, reused=False):
        state = await self._json(env, "status")
        if state["userEmail"] != self.account or state["serverUrl"] != self.server_url:
            raise PermissionError
        if reused and state["status"] != "unlocked":
            raise PermissionError
        if synced and (state["status"] != "unlocked" or not isinstance(state["lastSync"], str)
                       or not state["lastSync"].strip()):
            raise PermissionError

    async def _login(self, env):
        await run(env, self.bw_bin, "config", "server", self.server_url, capture=False)
        login = dict(env, BW_RO_PASSWORD=await self._password(env))
        try:
            env["BW_SESSION"] = single_line(await run(
                login, self.bw_bin, "login", self.account, "--passwordenv", "BW_RO_PASSWORD",
                "--raw", diagnose="login"))
        finally:
            login.clear()

    async def _sync(self, env, force):
        reused = "BW_SESSION" in env
        try:
            if not reused:
                await self._login(env)
            await self._verify(env, reused=reused)
            flags = ("--force",) if force or self.session_policy else ()
            await run(env, self.bw_bin, "sync", *flags, capture=False, diagnose="sync")
        except sessions.RateLimited:
            if self.session_policy:
                await self.session_policy.reserve(0)
                raise sessions.RateLimited(self.session_policy.login_interval) from None
            raise
        await self._verify(env, synced=True)

    async def _refresh(self, env, operation):
        await self._sync(env, operation is not None)
        collections = await self._json(env, "list", "collections")
        if isinstance(operation, discovery.Request):
            organizations = await self._json(env, "list", "organizations")
            rows = await self._json(env, "list", "items") if operation.search else []
            return operation.project(organizations, collections, rows)
        if operation:
            operation.check_collection(collections)
        trash = isinstance(operation, records.Operation) and operation.trash()
        rows = await self._json(env, "list", "items", *(["--trash"] if trash else []))
        if operation:
            return await operation.execute(env, self.bw_bin, rows)
        return projection.snapshot(collections, rows)

    async def _cleanup(self, worker, env):
        if not worker.done():
            worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        await self.logout(env)

    async def logout(self, env):
        try:
            await asyncio.wait_for(run(env, self.bw_bin, "logout", capture=False),
                                   self.cleanup_timeout)
        finally:
            env.clear()

    async def snapshot(self):
        if self.session_policy:
            return await self.reader.read(None)
        return await self._session(None)

    async def discover(self, request):
        if self.session_policy:
            return await self.reader.read(request)
        return await self._session(request)

    async def write(self, action, args):
        return await self.perform(Mutation(action, args))

    async def perform(self, operation):
        if self.session_policy and operation.action in ("record_search", "record_detail"):
            return await self.reader.read(operation)
        if operation.action in records.READS:
            return await self._session(operation)
        if self.session_policy:
            await self.session_policy.reserve(2)
        try:
            await self._session(operation, reserved=True)
            return await self._session(operation, reserved=True)
        except WriteRejected:
            raise
        except (Exception, asyncio.CancelledError):
            if operation.submitted:
                raise maintenance.Uncertain from None
            raise

    async def personal(self, vault, action, args, move):
        # No session_policy or cached reader crosses the account boundary.
        cli = PersonalCLI(vault.server_url, vault.account, *(vault.password_selector or ("", "")),
                          self.keychain_path, self.bw_bin, self.security_bin, self.root,
                          self.timeout, self.cleanup_timeout, vault=vault)
        return await cli._session((action, args, move))

    async def verify_move(self, move):
        return await self._session(move)

    def profile(self):
        # Do not let caller TMPDIR select a persistent or shared CLI profile.
        root = self.root or ("/private/tmp" if sys.platform == "darwin" else "/tmp")
        home = TemporaryDirectory(prefix="credential-session-", dir=root)
        os.chmod(home.name, 0o700)
        env = dict.fromkeys(("HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR"), home.name)
        env["PATH"] = "/usr/bin:/bin"
        return home, env

    async def _session(self, operation, reserved=False):
        if self.session_policy and not reserved:
            await self.session_policy.reserve(1)
        home, env = self.profile()
        with home:
            return await self.execute(env, operation)

    async def execute(self, env, operation, retain=False):
        worker = asyncio.create_task(self._refresh(env, operation))
        cancelled = keep = False
        refusal = None
        try:
            done, _ = await asyncio.wait({worker}, timeout=self.timeout)
            if not done:
                raise sessions.SessionTimeout
            result = worker.result()
            keep = retain
            return result
        except WriteRejected as exc:
            refusal = exc
            raise
        except asyncio.CancelledError:
            cancelled = True
            raise
        finally:
            if not keep:
                try:
                    await finish(self._cleanup(worker, env), cancelled)
                except Exception:
                    # A logout error cannot turn an observed rejection into a write.
                    if refusal is not None:
                        refusal.cleanup_failed = True
                        raise refusal from None
                    raise


@dataclass(frozen=True, repr=False)
class PersonalCLI(Bitwarden):
    vault: Optional[personal.Config] = None

    async def _password(self, env):
        if self.vault.password_selector:
            return await super()._password(env)
        if self.vault.prompt_command:
            command = [self.vault.prompt_command]
        else:
            command = [self.vault.osascript_bin, "-e",
                       'text returned of (display dialog "Personal vault master password" '
                       'default answer "" with hidden answer with title "Credentials MCP")']
        return single_line(await run(env, *command, output_limit=16384))

    async def _login(self, env):
        if not self.vault.client_id_selector:
            return await super()._login(env)
        await run(env, self.bw_bin, "config", "server", self.server_url, capture=False)
        login = dict(env)
        try:
            login["BW_CLIENTID"] = await self._keychain(env, *self.vault.client_id_selector)
            login["BW_CLIENTSECRET"] = await self._keychain(env, *self.vault.client_secret_selector)
            await run(login, self.bw_bin, "login", "--apikey", capture=False, diagnose="login")
        finally:
            login.clear()
        # Check the identity bound to the API key before requesting a master password.
        await self._verify(env)
        unlock = dict(env, BW_RO_PASSWORD=await self._password(env))
        try:
            env["BW_SESSION"] = single_line(await run(
                unlock, self.bw_bin, "unlock", "--passwordenv", "BW_RO_PASSWORD", "--raw",
                diagnose="login"))
        finally:
            unlock.clear()

    async def _refresh(self, env, operation):
        action, args, move = operation
        await self._sync(env, True)
        rows = await self._json(env, "list", "items")
        if action == "personal_list":
            folders = await self._json(env, "list", "folders")
            return personal.listing(rows, folders, args)
        if action != "personal_move_to_org" or not move:
            raise PermissionError
        move.prepare(rows)
        encoded = base64.b64encode(json.dumps([args["collection_id"]]).encode()).decode()
        await run(env, self.bw_bin, "share", args["item_id"], args["organization_id"],
                  encoded, on_spawn=move.mark_submitted)


class Mutation:
    """Keep the submission boundary visible across cancellation and both cleanups."""

    def __init__(self, action, args):
        self.action = action
        self.args = args
        self.key = args.get("item_id")
        self.submitted = False

    def mark_submitted(self):
        self.submitted = True

    def check_collection(self, collections):
        scope, = (c for c in collections if c["id"] == self.args["collection_id"]
                  and c.get("organizationId") == self.args["organization_id"])
        projection.check_write_flags(scope)

    async def execute(self, env, binary, rows):
        if not isinstance(rows, list):
            raise ValueError
        if self.submitted:
            return self.verify(rows)
        if self.key is not None:
            if self.key.startswith("-"):
                raise ValueError
            original, = (r for r in rows if r["id"] == self.key)
            if not projection.exclusive(original, self.args):
                raise PermissionError
        visible = [row for row in rows if projection.exclusive(row, self.args)]
        self.expected = maintenance.prepare(self.action, self.args, visible)
        if self.action == "delete":
            await run(env, binary, "delete", "item", self.key, capture=False,
                      on_spawn=self.mark_submitted)
            return
        command = ("create", "item") if self.key is None else ("edit", "item", self.key)
        encoded = base64.b64encode(json.dumps(self.expected, allow_nan=False).encode()) + b"\n"
        receipt = await run(env, binary, *command, payload=encoded, on_spawn=self.mark_submitted)
        key = receipt["id"]
        if not re.fullmatch(ID["pattern"], key) or key.startswith("-"):
            raise ValueError
        if self.key is None:
            if any(r["id"] == key for r in rows):
                raise ValueError
            self.key = key
        elif key != self.key:
            raise ValueError
        self.revision = projection.public_text(receipt["revisionDate"])
        if not self.revision.strip() or self.revision == self.args.get("expected_revision_date"):
            raise ValueError

    def verify(self, rows):
        active = [r for r in rows if r["id"] == self.key and r.get("deletedDate") in (None, "")]
        if self.action == "delete":
            if active:
                raise ValueError
            return maintenance.result(self.action, self.args, None)
        row, = active
        if (not projection.exclusive(row, self.args) or not projection.is_login(row)
                or row.get("revisionDate") != self.revision):
            raise ValueError
        expected = dict(self.expected)
        if self.action == "rotate_password":
            # The server maintains the history and password timestamp on rotation.
            expected.pop("passwordHistory", None)
            expected["login"] = dict(expected["login"])
            expected["login"].pop("passwordRevisionDate", None)
        records.verify_fields(expected, row)
        if self.expected.get("name") != row.get("name"):
            raise ValueError
        if (self.expected.get("notes") or None) != (row.get("notes") or None):
            raise ValueError
        for key in ("fields", "attachments"):
            if (self.expected.get(key) or []) != (row.get(key) or []):
                raise ValueError
        before, after = self.expected["login"], row["login"]
        for key in ("password", "username", "totp"):
            if before.get(key) != after.get(key):
                raise ValueError

        def uris(login):
            return [(u["uri"], u.get("match")) for u in login.get("uris") or []]

        if uris(before) != uris(after):
            raise ValueError
        return maintenance.result(self.action, self.args, row)
