"""Pipe test double. Only available in the source test suite."""
import asyncio
import sys
from unittest.mock import patch

from agent_credentials_mcp.backend import CANARY, FakeCLI
from agent_credentials_mcp.launcher import main

fault = sys.argv.pop(1)


async def sync(self):
    if fault == "fail":
        raise RuntimeError("https://example.invalid/?token=" + CANARY)
    print('{"phase":"waiting"}', file=sys.stderr, flush=True)
    await asyncio.Event().wait()


with patch.object(FakeCLI, "sync", sync):
    raise SystemExit(main())
