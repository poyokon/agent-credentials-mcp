"""One isolated CLI session per snapshot. No caller environment or shell."""
import asyncio
import base64
import json
import os
import re
import signal
import sys
from dataclasses import dataclass
from tempfile import TemporaryDirectory
from typing import Optional

from . import discovery, maintenance, projection, records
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


async def run(env, *argv, capture=True, payload=None, on_spawn=None, silent=False,
              output_limit=MAX_OUTPUT):
    # BW_RESPONSE wraps JSON on stdout. Never parse stderr, status, or logout as
    # proof of a rejected write. Even commands without a receipt can be refused.
    writing = on_spawn is not None
    if writing:
        env = dict(env, BW_RESPONSE="true")
        capture = True

    async def start():
        process = await asyncio.create_subprocess_exec(
            *argv, shell=False, start_new_session=True, env=env, cwd=env["HOME"],
            stdin=asyncio.subprocess.PIPE if payload is not None else DEVNULL,
            stdout=asyncio.subprocess.PIPE if capture else DEVNULL,
            stderr=asyncio.subprocess.STDOUT if silent else DEVNULL)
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
        env.pop("BW_RO_PASSWORD", None)

    output = bytearray()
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
    except BaseException:
        await terminate(process)
        raise
    if writing:
        return write_response(code, output)
    if code:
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

    async def _password(self, env):
        args = [self.security_bin, "find-generic-password", "-s", self.keychain_service,
                "-a", self.keychain_account, "-w"]
        if self.keychain_path:
            args.append(self.keychain_path)
        return single_line(await run(env, *args))

    async def _json(self, env, *args):
        return json.loads(await run(env, self.bw_bin, *args), object_pairs_hook=unique)

    async def _verify(self, env, synced=False):
        state = await self._json(env, "status")
        if state["userEmail"] != self.account or state["serverUrl"] != self.server_url:
            raise PermissionError
        if synced and (state["status"] != "unlocked" or not isinstance(state["lastSync"], str)
                       or not state["lastSync"].strip()):
            raise PermissionError

    async def _refresh(self, env, operation):
        await run(env, self.bw_bin, "config", "server", self.server_url, capture=False)
        login = dict(env, BW_RO_PASSWORD=await self._password(env))
        try:
            env["BW_SESSION"] = single_line(await run(
                login, self.bw_bin, "login", self.account, "--passwordenv", "BW_RO_PASSWORD",
                "--raw"))
        finally:
            login.clear()
        await self._verify(env)
        flags = ("--force",) if operation else ()
        await run(env, self.bw_bin, "sync", *flags, capture=False)
        await self._verify(env, synced=True)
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
        try:
            await asyncio.wait_for(run(env, self.bw_bin, "logout", capture=False),
                                   self.cleanup_timeout)
        finally:
            env.clear()

    async def snapshot(self):
        return await self._session(None)

    async def discover(self, request):
        return await self._session(request)

    async def write(self, action, args):
        return await self.perform(Mutation(action, args))

    async def perform(self, operation):
        if operation.action in records.READS:
            return await self._session(operation)
        try:
            await self._session(operation)
            return await self._session(operation)
        except WriteRejected:
            raise
        except (Exception, asyncio.CancelledError):
            if operation.submitted:
                raise maintenance.Uncertain from None
            raise

    async def _session(self, operation):
        # Do not let caller TMPDIR select a persistent or shared CLI profile.
        root = self.root or ("/private/tmp" if sys.platform == "darwin" else "/tmp")
        with TemporaryDirectory(prefix="credential-session-", dir=root) as home:
            os.chmod(home, 0o700)
            env = dict.fromkeys(("HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR"), home)
            env["PATH"] = "/usr/bin:/bin"
            worker = asyncio.create_task(self._refresh(env, operation))
            cancelled = False
            refusal = None
            try:
                done, _ = await asyncio.wait({worker}, timeout=self.timeout)
                if not done:
                    raise asyncio.TimeoutError
                return worker.result()
            except WriteRejected as exc:
                refusal = exc
                raise
            except asyncio.CancelledError:
                cancelled = True
                raise
            finally:
                try:
                    await finish(self._cleanup(worker, env), cancelled)
                except Exception:
                    # A logout error cannot turn an observed rejection into a write.
                    if refusal is not None:
                        refusal.cleanup_failed = True
                        raise refusal from None
                    raise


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
