"""Administrator-pinned, read jobs and separately authorized actions. Never a general command API."""
import asyncio
import hashlib
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory

KEYS = ("organization_id", "collection_id", "item_id", "purpose")
FIELDS = set(KEYS) | {"subject", "python", "script", "sha256", "timeout",
                      "fields", "counts", "columns"}


def project(raw, task, credentials):
    from .server import unique

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(value, dict) or value.keys() != {"counts", "rows"}:
        raise ValueError
    counts, rows = value["counts"], value["rows"]
    if (not isinstance(counts, dict) or counts.keys() != set(task["counts"])
            or not all(type(n) is int and 0 <= n <= 10**8 for n in counts.values())
            or not isinstance(rows, list) or len(rows) > 250
            or (rows and not task["columns"])):
        raise ValueError
    for row in rows:
        if not isinstance(row, dict) or row.keys() != set(task["columns"]):
            raise ValueError
        for text in row.values():
            if not isinstance(text, str) or len(text) > 256 or not text.isprintable():
                raise ValueError
    # Validate decoded values too, including JSON escapes. The reviewed program,
    # not this check, is the trust boundary for intentional transformations.
    result = json.dumps(value, ensure_ascii=False)
    if any(secret in result or json.dumps(secret, ensure_ascii=False)[1:-1] in result
           for secret in credentials.values()):
        raise ValueError
    return value


class Catalog:
    def __init__(self, entries, subject, root, checked, identifier, seconds):
        self.checked = checked
        self.root = root
        self.tasks = {}
        if not isinstance(entries, list) or not entries:
            raise ValueError
        for task in entries:
            if (task.keys() != FIELDS or task["subject"] != subject
                    or task["fields"] not in ("password", "login")
                    or not re.fullmatch("[0-9a-f]{64}", task["sha256"])):
                raise ValueError
            key = (subject, *(identifier(task[k]) for k in KEYS))
            if key in self.tasks or not task["counts"]:
                raise ValueError
            for names in (task["counts"], task["columns"]):
                if (not isinstance(names, list) or len(names) > 20
                        or len({identifier(n) for n in names}) != len(names)):
                    raise ValueError
            seconds(task["timeout"], 120)
            self.tasks[key] = task

    def resolve(self, subject, args):
        task = self.tasks[(subject, *(args[k] for k in KEYS))]
        self.checked(task["python"], "binary")
        program = self.checked(task["script"], "program")
        if hashlib.sha256(program).hexdigest() != task["sha256"]:
            raise PermissionError
        return task, program

    async def run(self, task, program, credentials):
        return await self._invoke(task, program, credentials, "--vault-read", credentials)

    async def _invoke(self, task, program, credentials, flag, payload):
        from .bitwarden import run

        with TemporaryDirectory(prefix="credential-job-", dir=self.root) as home:
            # Only run the bytes we checked. Never import the working tree or
            # inherit its dotenv, interpreter options or the CLI login session.
            worker = Path(home) / "worker.py"
            worker.write_bytes(program)
            env = dict(PATH="/usr/bin:/bin", HOME=home, TMPDIR=home,
                       CREDENTIALS_JOB_DIR=str(Path(task["script"]).parent))
            raw = await asyncio.wait_for(
                run(env, task["python"], "-IB", str(worker), flag,
                    payload=json.dumps(payload).encode(), output_limit=131072),
                timeout=task["timeout"])
            return project(raw, task, credentials)


class ActionCatalog(Catalog):
    """Separate manifest. Options are data on stdin, never interpreter arguments."""

    def __init__(self, entries, subject, root, checked, identifier, seconds):
        if not isinstance(entries, list):
            raise ValueError
        tasks = []
        self.modes = {}
        for entry in entries:
            task = dict(entry)
            operations = task.pop("operations")
            if not isinstance(operations, dict) or not operations:
                raise ValueError
            for operation, mode in operations.items():
                if mode not in ("read", "write"):
                    raise ValueError
                key = (subject, *(task[k] for k in KEYS), identifier(operation))
                self.modes[key] = mode
            tasks.append(task)
        super().__init__(tasks, subject, root, checked, identifier, seconds)

    def resolve(self, subject, args):
        mode = self.modes[(subject, *(args[k] for k in KEYS), args["operation"])]
        if args["confirmed"] is not (mode == "write"):
            raise PermissionError
        return super().resolve(subject, args)

    async def run_action(self, task, program, credentials, args):
        from .maintenance import Uncertain

        payload = {k: args[k] for k in ("operation", "confirmed", "parameters")}
        payload["credentials"] = credentials
        try:
            result = await self._invoke(task, program, credentials, "--vault-action", payload)
            if result["counts"].get("error_code") == 2:
                raise ValueError
            return result
        except (Exception, asyncio.CancelledError):
            if args["confirmed"]:
                raise Uncertain from None
            raise
