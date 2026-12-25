"""Reduce CLI JSON to typed public fields before passing it to the service."""
import ipaddress
import re
from urllib.parse import urlsplit

from .backend import Collection, Item, LoginMetadata, Snapshot

COLLECTION_FLAGS = ("readOnly", "hidePasswords")
ITEM_FLAGS = ("edit", "viewPassword")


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
                   writable=item_access(row),
                   revision_date=row.get("revisionDate"))


def is_login(row):
    return (type(row.get("type")) is int and row["type"] == 1
            and isinstance(row.get("login"), dict))


def writable(collection):
    return collection_access(collection) is True


class UnknownPermissions(PermissionError):
    """A permitted request lacks explicit CLI permission evidence."""


def collection_access(collection):
    flags = tuple(collection.get(key) for key in COLLECTION_FLAGS)
    if any(value is True for value in flags):
        return False
    return True if all(value is False for value in flags) else None


def item_access(row):
    flags = tuple(row.get(key) for key in ITEM_FLAGS)
    if any(value is False for value in flags):
        return False
    return True if all(value is True for value in flags) else None


def require_write(access, *, item=False):
    """A positive permission report requires actual evidence."""
    if access is None:
        raise UnknownPermissions("item" if item else "collection")
    if access is not True:
        raise PermissionError


def check_write_flags(row, *, item=False):
    """Defer omitted CLI flags to the server only for a locally authorized operation."""
    access = item_access(row) if item else collection_access(row)
    keys = ITEM_FLAGS if item else COLLECTION_FLAGS
    if access is None and all(key not in row or type(row[key]) is bool for key in keys):
        return
    require_write(access, item=item)


def check_item_write(row, *, full_payload):
    check_write_flags(row, item=True)
    if not full_payload or row.get("viewPassword") is True:
        return
    # bw can null the login password, TOTP and hidden fields without exporting
    # viewPassword. Never serialize that ambiguous projection as a replacement.
    if is_login(row):
        password = row["login"].get("password")
        if not isinstance(password, str) or not password:
            raise UnknownPermissions("item")
    for field in row.get("fields") or ():
        if field.get("type") == 1 and (not isinstance(field.get("value"), str) or not field["value"]):
            raise UnknownPermissions("item")


def snapshot(collections, rows):
    if not isinstance(collections, list) or not isinstance(rows, list):
        raise ValueError
    scopes = tuple(Collection(public_text(c["organizationId"]), public_text(c["id"]),
                              public_text(c["name"]), collection_access(c)) for c in collections)
    return Snapshot(scopes, tuple(items(rows)), "bitwarden-cli")
