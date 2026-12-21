"""One isolated CLI session per snapshot. No caller environment or shell."""
import asyncio
import json
import os
import signal
import sys
from dataclasses import dataclass
from tempfile import TemporaryDirectory
from typing import Optional

from . import projection
from .server import unique

DEVNULL = asyncio.subprocess.DEVNULL
MAX_OUTPUT = 32 * 1024 * 1024


async def terminate(process):
    # A wrapper may exit before its children or leave its stdout pipe open.
    try:
        os.killpg(process.pid, signal.SIGTERM)
        await asyncio.sleep(0.2)
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    await process.communicate()


async def run(env, *argv, capture=True):
    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
        *argv, shell=False, start_new_session=True, env=env, cwd=env["HOME"],
        stdin=DEVNULL, stdout=asyncio.subprocess.PIPE if capture else DEVNULL,
        stderr=DEVNULL))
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
        if capture:
            while chunk := await process.stdout.read(65536):
                output.extend(chunk)
                if len(output) > MAX_OUTPUT:
                    raise ValueError
        code = await process.wait()
    except BaseException:
        await terminate(process)
        raise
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

    async def _refresh(self, env):
        await run(env, self.bw_bin, "config", "server", self.server_url, capture=False)
        login = dict(env, BW_RO_PASSWORD=await self._password(env))
        try:
            env["BW_SESSION"] = single_line(await run(
                login, self.bw_bin, "login", self.account, "--passwordenv", "BW_RO_PASSWORD",
                "--raw"))
        finally:
            login.clear()
        await self._verify(env)
        await run(env, self.bw_bin, "sync", capture=False)
        await self._verify(env, synced=True)
        collections = await self._json(env, "list", "collections")
        rows = await self._json(env, "list", "items")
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
        # Do not let caller TMPDIR select a persistent or shared CLI profile.
        root = self.root or ("/private/tmp" if sys.platform == "darwin" else "/tmp")
        with TemporaryDirectory(prefix="credential-session-", dir=root) as home:
            os.chmod(home, 0o700)
            env = dict.fromkeys(("HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR"), home)
            env["PATH"] = "/usr/bin:/bin"
            worker = asyncio.create_task(self._refresh(env))
            cancelled = False
            try:
                done, _ = await asyncio.wait({worker}, timeout=self.timeout)
                if not done:
                    raise asyncio.TimeoutError
                return worker.result()
            except asyncio.CancelledError:
                cancelled = True
                raise
            finally:
                await finish(self._cleanup(worker, env), cancelled)
