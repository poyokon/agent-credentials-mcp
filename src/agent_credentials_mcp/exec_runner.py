"""Trusted local commands. Never pass the MCP or vault environment to children."""
import asyncio
import base64
import json
import os
import re
import signal
import time
from tempfile import TemporaryDirectory
from urllib.parse import quote, quote_plus

from . import records
from .sessions import SessionTimeout

ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


SLOT = re.compile(r"{{([^{}]+)}}")
CONTENT = {"oneOf": [{"type": "string"}, *[
    {"type": "object", "required": [key], "properties": {key: {"type": "string"}},
     "additionalProperties": False} for key in ("source", "template")]]}
DESCRIPTION = (
    "Use credentials_exec for routine controlled commands and SSH logins after explicit consent. "
    "Never put secrets in arguments. credentials_use_* is for admin-bound consumers and one-time tickets only. "
    "All types including secureNote: notes, field:<name>. "
    + "; ".join(f"{kind}: {', '.join(fields)}" for kind, fields in records.EXEC_FIELDS.items() if fields)
    + ". Multiline values such as ssh_private_key require files (0600 temporary files) or stdin, never env."
)
INJECT = {"description": DESCRIPTION, "type": "object", "additionalProperties": False, "properties": {
    "env": {"description": "Map environment names to printable fields. " + DESCRIPTION,
            "type": "object", "additionalProperties": {"type": "string"}},
    "files": {"description": "Map path variables to fields or templates. " + DESCRIPTION,
              "type": "object", "additionalProperties": CONTENT},
    "stdin": {**CONTENT, "description": "Supply a field or template. " + DESCRIPTION}}}


def content(spec, resolve):
    if isinstance(spec, str):
        spec = {"template" if "{{" in spec else "source": spec}
    if not isinstance(spec, dict):
        raise ValueError
    if spec.keys() == {"source"}:
        return resolve(spec["source"])
    if spec.keys() != {"template"}:
        raise ValueError
    template = spec["template"]
    literal = SLOT.sub("", template)
    if "{{" in literal or "}}" in literal or literal == template:
        raise ValueError
    return SLOT.sub(lambda match: resolve(match[1].strip()), template)


class InvalidArgument(Exception):
    pass


KNOWN_FIELDS = {"notes"}.union(*records.EXEC_FIELDS.values())


def validate(args):
    try:
        return _validate(args)
    except (KeyError, TypeError, ValueError) as exc:
        raise InvalidArgument from exc


def _validate(args):
    command, inject = args["command"], args["inject"]
    if not isinstance(command, list) or not command or not all(
            isinstance(arg, str) and arg and "\0" not in arg for arg in command):
        raise ValueError
    program = os.path.basename(command[0])
    if not program.isprintable() or program.casefold() in {"env", "printenv", "export", "set"}:
        raise ValueError
    timeout = args.get("timeout", 30)
    if type(timeout) not in (float, int) or not 0 < timeout <= 120:
        raise ValueError
    if "cwd" in args:
        cwd = args["cwd"]
        if not isinstance(cwd, str) or "\0" in cwd or not os.path.isabs(cwd) or not os.path.isdir(cwd):
            raise ValueError
    if not isinstance(inject, dict) or not inject or inject.keys() - {"env", "files", "stdin"}:
        raise ValueError
    names = set()
    for channel in ("env", "files"):
        mapping = inject.get(channel, {})
        if not isinstance(mapping, dict):
            raise ValueError
        for key in mapping:
            if (not ENV_NAME.fullmatch(key) or key.upper() in {"PATH", "BW_SESSION"}
                    or key in names):
                raise ValueError
            names.add(key)
    fields = set()

    def collect(field):
        if not isinstance(field, str) or not field.strip() or not field.isprintable():
            raise ValueError
        if field not in KNOWN_FIELDS and not (field.startswith("field:") and field[6:].strip()):
            raise ValueError
        fields.add(field)
        return ""

    for field in inject.get("env", {}).values():
        collect(field)
    for spec in inject.get("files", {}).values():
        content(spec, collect)
    if "stdin" in inject:
        content(inject["stdin"], collect)
    if not fields:
        raise ValueError
    return fields


def prepare(inject, data, directory):
    env = {"PATH": os.defpath}
    for key, field in inject.get("env", {}).items():
        value = data[field]
        if not value.isprintable():
            raise records.FieldUnavailable
        env[key] = value
    stdin = content(inject["stdin"], data.__getitem__).encode() if "stdin" in inject else None
    for index, (key, spec) in enumerate(inject.get("files", {}).items()):
        path = os.path.join(directory, str(index))
        with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as handle:
            handle.write(content(spec, data.__getitem__).encode())
        env[key] = path
    return env, stdin


LIMIT = 65536


def patterns(data):
    forms = set()
    for key, value in data.items():
        if key == "username":
            continue
        for text in {value, value.strip()}:
            if len(text) < 3:
                continue
            raw = text.encode()
            forms.update((raw, base64.b64encode(raw), base64.urlsafe_b64encode(raw),
                          quote(text).encode(), quote(text, safe="").encode(),
                          quote_plus(text).encode(), json.dumps(text)[1:-1].encode(),
                          json.dumps(text, ensure_ascii=False)[1:-1].encode()))
    return sorted(forms, key=len, reverse=True)


def project(out, err, forms):
    # Match against lookahead bytes before slicing so a boundary cannot expose a prefix.
    pattern = re.compile(b"|".join(map(re.escape, forms))) if forms else None
    count = 0
    remaining = LIMIT
    truncated = len(out) + len(err) > LIMIT

    def clean(raw):
        nonlocal count, remaining, truncated
        parts = []
        pos = 0
        if pattern:
            for match in pattern.finditer(raw):
                if match.start() >= remaining:
                    break
                parts.extend((raw[pos:match.start()], b"[REDACTED]"))
                pos = match.end()
                count += 1
        parts.append(raw[pos:remaining])
        rendered = b"".join(parts).decode(errors="replace").encode()
        truncated |= len(rendered) > remaining
        text = rendered[:remaining].decode(errors="ignore")
        remaining -= min(remaining, max(len(raw), len(rendered)))
        return text

    stdout = clean(out)
    stderr = clean(err)
    return dict(stdout=stdout, stderr=stderr, truncated=truncated, redacted_count=count)


async def capture(stream, size):
    output = bytearray()
    while chunk := await stream.read(LIMIT):
        output.extend(chunk[:size - len(output)])
    return bytes(output)


async def reap(spawn, pending):
    process = await spawn
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if pending is None:
        await process.communicate()
    else:
        await asyncio.gather(pending, return_exceptions=True)


async def execute(args, cwd, env, stdin, size):
    from .bitwarden import finish
    pipe = asyncio.subprocess.PIPE
    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
        *args["command"], shell=False, start_new_session=True, cwd=cwd, env=env,
        stdin=pipe if stdin is not None else asyncio.subprocess.DEVNULL, stdout=pipe, stderr=pipe))
    pending = None
    try:
        process = await asyncio.shield(spawn)
        if stdin is not None:
            process.stdin.write(stdin)
            process.stdin.close()
        pending = asyncio.gather(process.wait(), capture(process.stdout, size),
                                 capture(process.stderr, size))
        return await asyncio.shield(pending)
    except BaseException:
        await finish(reap(spawn, pending), False)
        raise


async def run(args, data):
    start = time.monotonic()
    forms = patterns(data)
    size = LIMIT + (len(forms[0]) if forms else 1)
    with TemporaryDirectory(prefix="credentials-exec-") as home, TemporaryDirectory(
            prefix="credentials-files-") as directory:
        env, stdin = prepare(args["inject"], data, directory)
        try:
            code, out, err = await asyncio.wait_for(
                execute(args, args.get("cwd", home), env, stdin, size),
                args.get("timeout", 30))
        except asyncio.TimeoutError:
            raise SessionTimeout from None
    return dict(exit_code=code, **project(out, err, forms),
                duration_ms=int((time.monotonic() - start) * 1000))
