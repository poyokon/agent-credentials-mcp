"""Line-delimited MCP over POSIX stdio only."""
import asyncio
import json
import signal
import sys

from .service import Failure, RetryAfter, TOOLS

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
LIMIT = 65536


def emit(request_id, **fields):
    message = {"jsonrpc": "2.0", "id": request_id, **fields}
    sys.stdout.buffer.write(json.dumps(message, allow_nan=False).encode() + b"\n")
    sys.stdout.buffer.flush()


def error(request_id, code):
    emit(request_id, error={"code": code, "message": "Request unavailable"})


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def valid_id(value):
    return type(value) in (str, int)


class Connection:
    def __init__(self, service):
        self.service = service
        self.state = "new"
        self.pending = {}

    async def invoke(self, key, params):
        result = await self.service.call(params["name"], params.get("arguments", {}))
        if isinstance(result, RetryAfter):
            return emit(key, result={"content": [{"type": "text", "text": "RateLimited"}],
                                     "_meta": {"retryAfterSeconds": result.seconds}, "isError": True})
        failed = result is None or isinstance(result, Failure)
        if failed:
            text = "Unavailable" if result is None else result.value
        else:
            text = json.dumps(result)
        emit(key, result={"content": [{"type": "text", "text": text}],
                          "isError": failed})

    def dispatch(self, raw):
        try:
            msg = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        except (ValueError, RecursionError):
            return error(None, -32700)
        if (not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0"
                or not isinstance(msg.get("method"), str)):
            return error(None, -32600)
        method = msg["method"]
        params = msg.get("params", {})
        if "id" not in msg:
            if not isinstance(params, dict):
                return
            if method == "notifications/initialized" and self.state == "starting":
                self.state = "ready"
            if method == "notifications/cancelled":
                key = params.get("requestId")
                if valid_id(key) and key in self.pending:
                    self.pending[key].cancel()
            return
        key = msg["id"]
        if not valid_id(key) or key in self.pending:
            return error(None, -32600)
        if not isinstance(params, dict) or msg.keys() - {"id", "method", "params", "jsonrpc"}:
            return error(key, -32602)
        if method == "ping":
            return emit(key, result={})
        if method == "initialize" and self.state == "new":
            version = params.get("protocolVersion")
            if (not isinstance(version, str) or not isinstance(params.get("clientInfo"), dict)
                    or not isinstance(params.get("capabilities"), dict)):
                return error(key, -32602)
            self.state = "starting"
            return emit(key, result={
                "protocolVersion": version if version in VERSIONS else VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-credentials-mcp", "version": "0.1.0"},
            })
        if self.state != "ready":
            return error(key, -32600)
        if method == "tools/list":
            tools = self.service.tools()
            if getattr(self.service.backend, "open_world", False):
                tools = [dict(tool, annotations=dict(tool["annotations"], openWorldHint=True))
                         for tool in tools]
            return emit(key, result={"tools": tools})
        if method != "tools/call":
            return error(key, -32601)
        if (params.keys() - {"name", "arguments", "_meta"}
                or not isinstance(params.get("name"), str) or params["name"] not in TOOLS):
            return error(key, -32602)
        if len(self.pending) >= 16:
            return error(key, -32000)
        task = asyncio.create_task(self.invoke(key, params))
        self.pending[key] = task
        owner = asyncio.current_task()

        def finished(done):
            self.pending.pop(key)
            if not done.cancelled() and done.exception() is not None:
                owner.cancel()

        task.add_done_callback(finished)

    async def run(self):
        loop = asyncio.get_running_loop()
        owner = asyncio.current_task()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            loop.add_signal_handler(sig, owner.cancel)
        reader = asyncio.StreamReader(limit=LIMIT)
        transport, _ = await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
        try:
            while raw := await reader.readline():
                self.dispatch(raw)
                await asyncio.sleep(0)
            if self.pending:
                await asyncio.wait(list(self.pending.values()), timeout=0.1)
        finally:
            transport.close()
            tasks = list(self.pending.values())
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            close = getattr(self.service.backend, "close", None)
            if close:
                await close()


def serve(service):
    try:
        asyncio.run(Connection(service).run(), debug=False)
    except (asyncio.CancelledError, KeyboardInterrupt):
        return 0
    except Exception:
        return 1
    return 0
