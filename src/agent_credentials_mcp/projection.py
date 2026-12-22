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


def validate_uri(value):
    if (not isinstance(value, str) or len(value) > 512 or not value.isprintable()
            or "?" in value or "#" in value):
        raise ValueError
    origin(value)
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or parts.username is not None:
        raise ValueError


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


def exclusive(row, args):
    ids = row.get("collectionIds")
    return (row.get("organizationId") == args["organization_id"]
            and row.get("deletedDate") in (None, "")
            and isinstance(ids, list) and set(ids) == {args["collection_id"]})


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
                   metadata=metadata, is_login=is_login(row),
                   revision_date=row.get("revisionDate"))


def is_login(row):
    return (type(row.get("type")) is int and row["type"] == 1
            and isinstance(row.get("login"), dict))


def writable(collection):
    return all(collection.get(key, False) is False for key in ("readOnly", "hidePasswords"))


def snapshot(collections, rows):
    if not isinstance(collections, list) or not isinstance(rows, list):
        raise ValueError
    scopes = tuple(Collection(public_text(c["organizationId"]), public_text(c["id"]),
                              public_text(c["name"]), writable(c)) for c in collections)
    return Snapshot(scopes, tuple(items(rows)), "bitwarden-cli")
