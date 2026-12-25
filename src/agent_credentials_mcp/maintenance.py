"""Private login mutations shared by the mock and CLI adapters."""
import secrets
import string
import unicodedata
from copy import deepcopy
from urllib.parse import urlsplit

from . import projection

CLASSES = {"uppercase": string.ascii_uppercase, "lowercase": string.ascii_lowercase,
           "digits": string.digits, "symbols": string.punctuation}
OPTIONS = {"length", *CLASSES}
EDITABLE = {"name", "username", "uris", "notes"}
LIMITS = {"username": 512, "password": 4096, "notes": 8192}


class Conflict(Exception):
    pass


class StaleRevision(Exception):
    pass


class Uncertain(Exception):
    pass


def validate_fields(action, args):
    for key, limit in LIMITS.items():
        value = args.get(key)
        if value is not None and ("\0" in value or len(value.encode()) > limit):
            raise ValueError
    if "username" in args and (not args["username"].strip() or not args["username"].isprintable()):
        raise ValueError
    if "expected_revision_date" in args and not args["expected_revision_date"].strip():
        raise ValueError
    if "name" in args:
        args["name"].encode()
        if not args["name"].strip() or "\0" in args["name"]:
            raise ValueError
    for uri in args.get("uris") or []:
        projection.validate_uri(uri)
    if action == "update" and not EDITABLE.intersection(args):
        raise ValueError
    if action == "rotate_password":
        if args.get("generate"):
            if "password" in args or not any(args.get(k, True) for k in CLASSES):
                raise ValueError
        elif "password" not in args or OPTIONS.intersection(args):
            raise ValueError


def password(args):
    if "password" in args:
        return args["password"]
    groups = [chars for key, chars in CLASSES.items() if args.get(key, True)]
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(args.get("length", 32) - len(groups)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def normalized(value):
    return " ".join(unicodedata.normalize("NFKC", value or "").casefold().split())


def identity(row):
    login = row.get("login") or {}
    hosts = {normalized(urlsplit(uri).hostname) for uri in projection.hosts(login.get("uris"))}
    return normalized(login.get("username")), hosts


def check_duplicates(candidate, others):
    name = normalized(candidate["name"])
    user, hosts = identity(candidate)
    for row in others:
        if name == normalized(row["name"]):
            raise Conflict
        other_user, other_hosts = identity(row)
        if user and user == other_user and hosts & other_hosts:
            raise Conflict


def target(rows, args, *, full_payload):
    row, = (r for r in rows if r["id"] == args["item_id"])
    revision = row.get("revisionDate")
    if not projection.is_login(row) or not isinstance(revision, str) or not revision.strip():
        raise PermissionError
    projection.check_item_write(row, full_payload=full_payload)
    if revision != args["expected_revision_date"]:
        raise StaleRevision
    return row


def prepare(action, args, rows):
    """Rows have already been restricted to the authorized, exclusive active scope."""
    if action == "create":
        current = None
        row = {"organizationId": args["organization_id"], "type": 1,
               "collectionIds": [args["collection_id"]], "login": {}}
    else:
        current = target(rows, args, full_payload=action != "delete")
        row = deepcopy(current)
    if action == "delete":
        return row
    if action in ("create", "rotate_password"):
        row["login"]["password"] = password(args)
    for key in ("name", "notes"):
        if key in args:
            row[key] = args[key]
    if "username" in args:
        row["login"]["username"] = args["username"]
    if "uris" in args:
        row["login"]["uris"] = [{"uri": uri, "match": 5} for uri in args["uris"] or []]
    if {"name", "username", "uris"}.intersection(args):
        check_duplicates(row, (r for r in rows if r is not current))
    return row


def result(action, args, row):
    if action == "delete":
        return {"item_id": args["item_id"], "status": "trashed"}
    item, = projection.items([row])
    data = dict(item_id=item.key, label=item.label, revision_date=item.revision_date,
                has_password=item.metadata.has_password)
    if action == "rotate_password":
        return dict(data, generated=args.get("generate", False), status="rotated")
    return dict(data, has_totp=item.metadata.has_totp, has_notes=item.metadata.has_notes,
                uri_hosts=list(item.metadata.uri_hosts),
                status="created" if action == "create" else "updated")
