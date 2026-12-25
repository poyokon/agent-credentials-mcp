"""Bind a single subject, policy and backend before accepting MCP requests."""
import json
import os
import re
import stat
import sys
from pathlib import Path

from .approval import Approval
from .backend import MockBackend
from . import delivery, discovery, jobs, personal, sessions, sources
from .bitwarden import Bitwarden
from .projection import validate_server
from .server import serve, unique
from .service import DESCRIPTIONS, ID, ITEM_ACTIONS, Service

COMMON = {"personal_vault", "user_approval", "consumers_path", "jobs_path", "action_jobs_path", "inputs_path",
          "login_sources", "subject", "policy_path", "backend", "runtime_root", "timeout",
          "cleanup_timeout", "collection_guides"}
SELECTORS = {"account", "keychain_account", "keychain_service"}
CLI = SELECTORS | {"server_url", "keychain_path", "bw_bin", "security_bin", "session_policy"}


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
            directory = index < len(parts) - 1 or kind in {"directory", "source_directory"}
            child = os.open(name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        mode = info.st_mode
        if kind == "source_directory":
            if stat.S_IMODE(mode) != 0o700 or info.st_uid != os.geteuid():
                raise ValueError
            return sorted(os.listdir(fd))
        if kind == "directory":
            if stat.S_IMODE(mode) != 0o700:
                raise ValueError
        elif not stat.S_ISREG(mode) or mode & 0o022:
            raise ValueError
        elif kind == "program":
            if info.st_uid != os.geteuid() or info.st_nlink != 1 or not 0 < info.st_size <= 262144:
                raise ValueError
            with open(fd, "rb", closefd=False) as stream:
                return stream.read(262145)
        elif kind == "source":
            if (stat.S_IMODE(mode) != 0o600 or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_size > sources.MAX_BYTES):
                raise ValueError
            with open(fd, "rb", closefd=False) as stream:
                data = stream.read(sources.MAX_BYTES + 1)
            after = os.fstat(fd)
            if (len(data) != info.st_size or info.st_ctime_ns != after.st_ctime_ns
                    or info.st_mtime_ns != after.st_mtime_ns):
                raise ValueError
            return json.loads(data, object_pairs_hook=unique)
        elif kind in ("json", "inputs", "config"):
            if kind == "inputs" and stat.S_IMODE(mode) != 0o600:
                raise ValueError
            with open(fd, "rb", closefd=False) as stream:
                data = json.load(stream, object_pairs_hook=unique)
            if (kind == "config" and isinstance(data, dict)
                    and data.keys() & {"user_approval", "personal_vault"}
                    and (stat.S_IMODE(mode) != 0o600 or info.st_uid != os.geteuid()
                         or info.st_nlink != 1)):
                raise ValueError
            return data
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
                if action == "run_action":
                    raise ValueError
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


def approval(options):
    mode = options["mode"]
    if mode == "explicit_confirm" and options.keys() == {"mode"}:
        return Approval()
    key = {"macos_dialog": "osascript_bin", "command": "command"}[mode]
    if options.keys() - {"mode", key, "timeout"}:
        raise ValueError
    binary = options.get(key, "/usr/bin/osascript" if mode == "macos_dialog" else None)
    return Approval(mode, checked(binary, "binary"), seconds(options.get("timeout", 30), 120))


def personal_config(config, gate):
    data = config["personal_vault"]
    keys = {"account", "server_url", "allowed_actions", "approval_mode", "user_approval",
            "password_source", "auth_mode"}
    account = selector(data["account"])
    if (not re.fullmatch(r"[^@\s]+@[^@\s]+", account)
            or account.casefold() == config.get("account", "").casefold()):
        raise ValueError
    server = validate_server(data.get("server_url", config.get("server_url", "https://vault.invalid")))
    actions = data["allowed_actions"]
    if (not isinstance(actions, list) or not actions or len(set(actions)) != len(actions)
            or set(actions) - personal.DESCRIPTIONS.keys()):
        raise ValueError
    if "user_approval" in data:
        local = approval(data["user_approval"])
    elif "approval_mode" in data and data["approval_mode"] != gate.mode:
        local = approval({"mode": data["approval_mode"]})
    else:
        local = gate
    if data.get("approval_mode", local.mode) != local.mode:
        raise ValueError

    used = {(config.get("keychain_service"), config.get("keychain_account"))}

    def keychain(prefix):
        names = (prefix + "keychain_service", prefix + "keychain_account")
        keys.update(names)
        pair = tuple(selector(data[k]) for k in names)
        if pair in used:
            raise ValueError
        used.add(pair)
        return pair

    password = prompt = dialog = client_id = secret = None
    if data["password_source"] == "keychain":
        password = keychain("")
    elif data["password_source"] == "prompt":
        if "prompt_command" in data:
            keys.add("prompt_command")
            prompt = checked(data["prompt_command"], "binary")
        else:
            keys.add("osascript_bin")
            dialog = checked(data.get("osascript_bin", "/usr/bin/osascript"), "binary")
    else:
        raise ValueError
    if data["auth_mode"] == "apikey_and_password":
        client_id = keychain("client_id_")
        secret = keychain("client_secret_")
    elif data["auth_mode"] != "password":
        raise ValueError
    if data.keys() - keys:
        raise ValueError
    return personal.Config(account, server, frozenset(actions), local, password, prompt,
                           dialog, client_id, secret)


def load(path):
    config = checked(path, "config")
    if not isinstance(config, dict):
        raise ValueError
    gate = approval(config["user_approval"]) if "user_approval" in config else Approval()
    vault = personal_config(config, gate) if "personal_vault" in config else None
    subject = identifier(config["subject"])
    grants = policy(config["policy_path"], subject)
    root = checked(config["runtime_root"], "directory") if "runtime_root" in config else None
    timeout = seconds(config.get("timeout", 30), 120)
    cleanup = seconds(config.get("cleanup_timeout", 3), 10)
    backend = config.get("backend", "mock")
    if backend == "mock" and config.keys() <= COMMON:
        adapter = MockBackend(root=root, timeout=timeout)
    elif backend == "bitwarden-cli" and config.keys() <= COMMON | CLI:
        session_policy = None
        if "session_policy" in config:
            options = config["session_policy"]
            if not isinstance(options, dict) or options.keys() - {
                    "directory", "idle_seconds", "login_interval", "burst"}:
                raise ValueError
            directory = checked(options["directory"], "directory")
            if not root or os.stat(directory).st_uid != os.geteuid() or os.path.samefile(directory, root):
                raise ValueError
            session_policy = sessions.Policy(**options)
        adapter = Bitwarden(
            **{key: selector(config[key]) for key in SELECTORS},
            server_url=validate_server(config["server_url"]),
            bw_bin=checked(config["bw_bin"], "binary"),
            security_bin=checked(config["security_bin"], "binary"),
            keychain_path=checked(config["keychain_path"], "file")
            if "keychain_path" in config else None,
            root=root, timeout=timeout, cleanup_timeout=cleanup, session_policy=session_policy)
    else:
        raise ValueError
    inputs = checked(config["inputs_path"], "inputs") if "inputs_path" in config else {}
    if not isinstance(inputs, dict):
        raise ValueError
    uses = consumers(config["consumers_path"], subject, root) if "consumers_path" in config else None
    catalog = sources.Catalog(config["login_sources"], checked) if "login_sources" in config else None
    tasks = jobs.Catalog(checked(config["jobs_path"], "inputs"), subject, root,
                         checked, identifier, seconds) if "jobs_path" in config else None
    guides = discovery.parse_guides(config.get("collection_guides", []), identifier)
    actions = None
    if "action_jobs_path" in config:
        actions = jobs.ActionCatalog(checked(config["action_jobs_path"], "inputs"), subject,
                                     root, checked, identifier, seconds)
    return Service(subject, grants, adapter, inputs, uses, catalog, tasks, guides, actions, gate, vault)


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--config":
        return 2
    try:
        service = load(sys.argv[2])
    except Exception:
        return 2
    return serve(service)
