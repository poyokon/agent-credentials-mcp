"""One authorization, one silent consumer invocation, no caller-selected target."""
import asyncio
import base64
import hashlib
import hmac
import os
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from . import maintenance

ACTIONS = {"use_password", "use_api_key", "use_ssh_key", "use_totp"}


def totp(seed, now):
    # Bare Base32 only. Never silently reinterpret a URI with different parameters.
    key = base64.b32decode(seed.upper() + "=" * (-len(seed) % 8))
    if len(key) < 10:
        raise ValueError
    mac = hmac.digest(key, (int(now) // 30).to_bytes(8, "big"), "sha1")
    offset = mac[-1] & 15
    number = int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff
    return f"{number % 1000000:06d}"


def extract(action, row, kind, binding):
    if action == "use_api_key":
        field, = (f for f in row.get("fields") or [] if f["name"] == binding["field"])
        if type(field["type"]) is not int or field["type"] != 1:
            raise PermissionError
        secret = field["value"]
    elif action == "use_ssh_key" and kind == "sshKey":
        secret = row[kind]["privateKey"]
    elif action in ("use_password", "use_totp") and kind == "login":
        secret = row[kind]["password" if action == "use_password" else "totp"]
    else:
        raise PermissionError
    if not isinstance(secret, str) or not secret or len(secret.encode()) > 16384 or "\0" in secret:
        raise ValueError
    return secret


def authorize(config, subject, action, args):
    binding = config["tickets"][args["ticket"]]
    for k, v in dict(subject=subject, action=action, **args).items():
        if k != "ticket" and binding[k] != v:
            raise PermissionError
    if binding["expires"] <= time.time():
        raise PermissionError
    return binding


async def consume(config, binding, ticket, secret):
    from .bitwarden import run

    if binding["action"] == "use_totp":
        secret = totp(secret, time.time())
    payload = secret.encode()
    with TemporaryDirectory(prefix="credential-consumer-", dir=config["root"]) as home:
        # A persistent directory shared by all service instances. Never unclaim
        # on timeout, failure, cancellation or restart.
        if binding["expires"] <= time.time():
            raise PermissionError
        marker = hashlib.sha256(ticket.encode()).hexdigest()
        with (Path(config["ledger"]) / marker).open("xb"):
            pass
        env = dict(PATH="/usr/bin:/bin", HOME=home, TMPDIR=home)
        try:
            await asyncio.wait_for(run(env, binding["consumer"], payload=payload,
                                       silent=True), timeout=5)
        except (Exception, asyncio.CancelledError):
            raise maintenance.Uncertain from None
    return {"status": "consumed"}
