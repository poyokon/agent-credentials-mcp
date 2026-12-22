"""Bind a single subject, policy and backend before accepting MCP requests."""
import json
import os
import re
import stat
import sys
from pathlib import Path

from .backend import MockBackend
from . import delivery
from .bitwarden import Bitwarden
from .projection import validate_server
from .server import serve, unique
from .service import DESCRIPTIONS, ID, ITEM_ACTIONS, Service

COMMON = {"consumers_path", "inputs_path", "subject", "policy_path", "backend", "runtime_root", "timeout", "cleanup_timeout"}
SELECTORS = {"account", "keychain_account", "keychain_service"}
CLI = SELECTORS | {"server_url", "keychain_path", "bw_bin", "security_bin"}


def checked(path, kind):
    """Walk using directory descriptors so reads cannot follow a swapped link."""
    if not isinstance(path, str) or not path.startswith("/") or ".." in Path(path).parts:
        raise ValueError
    parts = Path(path).parts[1:]
    if not parts:
        raise ValueError
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open("/", flags | os.O_DIRECTORY)
    try:
        for index, name in enumerate(parts):
            directory = index < len(parts) - 1 or kind == "directory"
            child = os.open(name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=fd)
            os.close(fd)
            fd = child
        mode = os.fstat(fd).st_mode
        if kind == "directory":
            if stat.S_IMODE(mode) != 0o700:
                raise ValueError
        elif not stat.S_ISREG(mode) or mode & 0o022:
            raise ValueError
        elif kind in ("json", "inputs"):
            if kind == "inputs" and stat.S_IMODE(mode) != 0o600:
                raise ValueError
            with open(fd, "rb", closefd=False) as stream:
                return json.load(stream, object_pairs_hook=unique)
        elif kind == "binary" and not os.access(path, os.X_OK):
            raise ValueError
        return path
    finally:
        os.close(fd)


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(ID["pattern"], value):
        raise ValueError
    return value


def policy(path, subject):
    rows = checked(path, "json")
    if not isinstance(rows, list):
        raise ValueError
    grants = set()
    for row in rows:
        if not isinstance(row, dict) or row.keys() - {"item_ids"} != {
                "subject", "organization_id", "collection_id", "actions"}:
            raise ValueError
        org = identifier(row["organization_id"])
        collection = identifier(row["collection_id"])
        if row["subject"] != subject or not isinstance(row["actions"], list):
            raise ValueError
        for action in row["actions"]:
            if action not in DESCRIPTIONS:
                raise ValueError
            grant = (subject, org, collection, action)
            if "item_ids" not in row:
                grants.add(grant)
                continue
            ids = row["item_ids"]
            if (action not in ITEM_ACTIONS | {"search", "record_search"}
                    or not isinstance(ids, list) or not ids):
                raise ValueError
            for item in ids:
                grants.add((*grant, identifier(item)))
    return frozenset(grants)


def seconds(value, limit):
    if type(value) not in (int, float) or not 0 < value <= limit:
        raise ValueError
    return value


def selector(value):
    if (not isinstance(value, str) or not value or value.startswith("-")
            or value != value.strip() or not value.isprintable()):
        raise ValueError
    return value


def consumers(path, subject, root):
    data = checked(path, "inputs")
    if data.keys() != {"ledger", "tickets"}:
        raise ValueError
    checked(data["ledger"], "directory")
    for ticket, entry in data["tickets"].items():
        identifier(ticket)
        keys = {"subject", "organization_id", "collection_id", "purpose", "item_id"}
        extra = {"field"} if entry["action"] == "use_api_key" else set()
        if (entry.keys() != keys | extra | {"action", "consumer", "expires"}
                or entry["action"] not in delivery.ACTIONS or entry["subject"] != subject
                or type(entry["expires"]) is not int):
            raise ValueError
        for key in keys:
            identifier(entry[key])
        if extra:
            selector(entry["field"])
        checked(entry["consumer"], "binary")
    return dict(data, root=root)


def load(path):
    config = checked(path, "json")
    if not isinstance(config, dict):
        raise ValueError
    subject = identifier(config["subject"])
    grants = policy(config["policy_path"], subject)
    root = checked(config["runtime_root"], "directory") if "runtime_root" in config else None
    timeout = seconds(config.get("timeout", 30), 120)
    cleanup = seconds(config.get("cleanup_timeout", 3), 10)
    backend = config.get("backend", "mock")
    if backend == "mock" and config.keys() <= COMMON:
        adapter = MockBackend(root=root, timeout=timeout)
    elif backend == "bitwarden-cli" and config.keys() <= COMMON | CLI:
        adapter = Bitwarden(
            **{key: selector(config[key]) for key in SELECTORS},
            server_url=validate_server(config["server_url"]),
            bw_bin=checked(config["bw_bin"], "binary"),
            security_bin=checked(config["security_bin"], "binary"),
            keychain_path=checked(config["keychain_path"], "file")
            if "keychain_path" in config else None,
            root=root, timeout=timeout, cleanup_timeout=cleanup)
    else:
        raise ValueError
    inputs = checked(config["inputs_path"], "inputs") if "inputs_path" in config else {}
    if not isinstance(inputs, dict):
        raise ValueError
    uses = consumers(config["consumers_path"], subject, root) if "consumers_path" in config else None
    return Service(subject, grants, adapter, inputs, uses)


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--config":
        return 2
    try:
        service = load(sys.argv[2])
    except Exception:
        return 2
    return serve(service)
