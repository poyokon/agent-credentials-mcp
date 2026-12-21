"""Pipe test double. Only available in the source test suite."""
import asyncio
import sys

from agent_credentials_mcp.backend import CANARY, FakeCLI, Preview
from agent_credentials_mcp.server import Connection
from agent_credentials_mcp.service import Service, preview_grants


class Waiting(FakeCLI):
    async def sync(self):
        if sys.argv[1:] == ["fail"]:
            raise RuntimeError("https://example.invalid/?token=" + CANARY)
        print('{"phase":"waiting"}', file=sys.stderr, flush=True)
        await asyncio.Event().wait()


service = Service("fixture-reader", preview_grants(), Preview(factory=Waiting))
try:
    asyncio.run(Connection(service).run())
except asyncio.CancelledError:
    pass
