"""Process-local read profiles and a cross-process budget for new CLI logins."""
import asyncio
import fcntl
import json
import os
import secrets
import stat
import time
from dataclasses import dataclass


class RateLimited(Exception):
    def __init__(self, seconds=None):
        self.seconds = seconds
        super().__init__("RateLimited")


class ConnectionFailed(Exception):
    pass


class SessionTimeout(Exception):
    pass


class LoginRejected(Exception):
    pass


def _regular(fd, directory=False):
    info = os.fstat(fd)
    if (info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)
            or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))):
        raise PermissionError


@dataclass(frozen=True)
class Policy:
    directory: str
    idle_seconds: int = 120
    login_interval: int = 60
    burst: int = 8

    def __post_init__(self):
        for n, low, high in ((self.idle_seconds, 1, 300), (self.login_interval, 1, 600),
                             (self.burst, 2, 10)):
            if type(n) is not int or not low <= n <= high:
                raise ValueError

    async def reserve(self, count):
        """Charge once before login. A write reserves its verification up front.

        A server refusal (count zero) drains the budget for all local processes.
        Only the refill timestamp and remaining capacity ever reach this directory.
        """
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _regular(fd, directory=True)
            for attempt in range(51):
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if attempt == 50:
                        raise
                    await asyncio.sleep(0.01)
            self._update(fd, count, int(time.time() * 1000))
        finally:
            os.close(fd)

    def _update(self, directory, count, now):
        # Credits accrue one millisecond at a time. Keep exact refill boundaries.
        cost = self.login_interval * 1000
        capacity = self.burst * cost
        filename = "login-budget.json"
        try:
            fd = os.open(filename, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        except FileNotFoundError:
            available = capacity
        else:
            with os.fdopen(fd, "rb") as stream:
                _regular(stream.fileno())
                if os.fstat(stream.fileno()).st_size > 256:
                    raise ValueError
                stamp, credits = json.load(stream)
                if any(type(n) is not int or n < 0 for n in (stamp, credits)):
                    raise ValueError
                available = min(capacity, credits + max(0, now - stamp))
        required = count * cost
        if required > available:
            raise RateLimited((required - available + 999) // 1000)
        temp = ".budget-" + secrets.token_hex(12)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "w") as stream:
                json.dump([now, available - required if count else 0], stream)
            os.replace(temp, filename, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(temp, dir_fd=directory)
            raise


class ReadSession:
    """One authenticated profile per backend. Never retain vault rows or results."""

    def __init__(self, adapter):
        self.adapter = adapter
        self.lock = asyncio.Lock()
        self.profile = None
        self.expiry = None
        self.deadline = 0
        self.hard_deadline = 0

    async def read(self, operation):
        try:
            await asyncio.wait_for(self.lock.acquire(), self.adapter.timeout)
        except asyncio.TimeoutError:
            raise SessionTimeout from None
        try:
            loop = asyncio.get_running_loop()
            if self.profile and loop.time() >= self.deadline:
                await self._drop()
            if self.profile is None:
                await self.adapter.session_policy.reserve(1)
                self.profile = self.adapter.profile()
                self.hard_deadline = loop.time() + 600
            try:
                result = await self.adapter.execute(self.profile[1], operation, retain=True)
            except BaseException:
                # execute has already stopped the worker and attempted logout.
                self._discard()
                raise
            self.deadline = min(self.hard_deadline,
                                loop.time() + self.adapter.session_policy.idle_seconds)
            if self.expiry is None:
                self.expiry = asyncio.create_task(self._expire())
            return result
        finally:
            self.lock.release()

    def _discard(self):
        if self.expiry is not None and self.expiry is not asyncio.current_task():
            self.expiry.cancel()
        self.expiry = None
        home, env = self.profile
        self.profile = None
        env.clear()
        home.cleanup()

    async def _drop(self):
        if self.profile:
            try:
                await self.adapter.logout(self.profile[1])
            finally:
                self._discard()

    async def _expire(self):
        try:
            while self.profile:
                await asyncio.sleep(max(0, self.deadline - asyncio.get_running_loop().time()))
                async with self.lock:
                    if asyncio.get_running_loop().time() >= self.deadline:
                        await self._drop()
                        return
        except Exception:
            from .service import audit
            audit("session", "cleanup_failed")

    async def close(self):
        async with self.lock:
            await self._drop()
