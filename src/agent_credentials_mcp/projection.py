"""Reduce CLI JSON to typed public fields before passing it to the service."""
import ipaddress
import re
from urllib.parse import urlsplit

from .backend import Collection, Item, LoginMetadata, Snapshot


def origin(value):
    if not isinstance(value, str) or any(ord(c) < 33 or c == "\\" for c in value):
        raise ValueError
    parts = urlsplit(value)
    host = parts.hostname
    if not parts.scheme or not host:
        raise ValueError
    authority = parts.netloc.rsplit("@", 1)[-1]
    if ":" in host:
        if "%" in host:
            raise ValueError
        host = f"[{ipaddress.IPv6Address(host)}]"
        if not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", authority):
            raise ValueError
    elif not re.fullmatch(r"[A-Za-z0-9._-]+(?::[0-9]+)?", authority):
        raise ValueError
    port = parts.port
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def validate_server(value):
    origin(value)
    if not value.startswith("https://") or urlsplit(value).username is not None or (
            "?" in value or "#" in value):
        raise ValueError
    return value


def hosts(rows):
    result = set()
    for row in rows or ():
        if isinstance(row, dict):
            try:
                result.add(origin(row.get("uri")))
            except ValueError:
                continue
    return tuple(sorted(result))


def public_text(value):
    if not isinstance(value, str) or not value:
        raise ValueError
    return value


def items(rows):
    for row in rows:
        org = row.get("organizationId")
        ids = row.get("collectionIds")
        if (not isinstance(org, str) or not org or row.get("deletedDate") not in (None, "")
                or not isinstance(ids, list) or not ids
                or not all(isinstance(key, str) and key for key in ids)
                or len(set(ids)) != 1):
            continue
        login = row.get("login") or {}
        metadata = LoginMetadata(bool(login.get("password")), bool(login.get("totp")),
                                 bool(row.get("notes")), hosts(login.get("uris")))
        yield Item(org, frozenset(ids), public_text(row["id"]), public_text(row["name"]),
                   metadata=metadata)


def snapshot(collections, rows):
    if not isinstance(collections, list) or not isinstance(rows, list):
        raise ValueError
    scopes = tuple(Collection(public_text(c["organizationId"]), public_text(c["id"]),
                              public_text(c["name"])) for c in collections)
    return Snapshot(scopes, tuple(items(rows)), "bitwarden-cli")
