"""Imports from administrator-selected JSON records. Never accept a client path."""
import hmac
import json
import re
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import maintenance, projection, records

MAX_BYTES = 1024 * 1024
LIFETIME = 900
MAX_PREVIEWS = 128
MAX_DIRECTORY_FILES = 128
MAX_ENTRIES = 512


def public_files(spec, checked):
    """The administrator designates only the JSON stem as public."""
    names = checked(spec["path"], "source_directory")
    files = [name for name in names if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}\.json", name)
             and not name.startswith(spec["exclude_prefixes"])]
    if len(files) > MAX_DIRECTORY_FILES:
        raise ValueError
    return files


def slots(doc):
    # Never return arbitrary JSON keys. Indices refer to the original file order.
    if not isinstance(doc, dict):
        return
    yield "root", doc
    yield "active", doc.get("active_account")
    mapping = doc.get("entries")
    if isinstance(mapping, dict):
        for index, row in enumerate(mapping.values()):
            yield f"entry_{index}", row
    # A qualified account list is unambiguous only when there is exactly one.
    groups = [rows for key, rows in doc.items() if key.endswith("_accounts") and isinstance(rows, list)]
    members = groups[0] if len(groups) == 1 else None
    for rows, prefix in ((doc.get("accounts"), "account"), (members, "member")):
        if isinstance(rows, list):
            for index, row in enumerate(rows):
                yield f"{prefix}_{index}", row


def login_values(row, url_key=None):
    if not isinstance(row, dict):
        raise ValueError
    values = {key: row[key] for key in ("username", "password")}
    if not all(isinstance(v, str) and v.strip() for v in values.values()):
        raise ValueError
    if url_key:
        values["uris"] = [row[url_key]]
    maintenance.validate_fields("create", values)
    return values


def directory_values(row):
    if not isinstance(row, dict):
        raise ValueError
    keys = row.keys() & {"url", "login_url"}
    if len(keys) > 1:
        raise ValueError
    return login_values(row, next(iter(keys), None))


def endpoints(login):
    # Two services can share a host and user but listen on different ports.
    result = set()
    for origin in projection.hosts(login.get("uris")):
        parts = urlsplit(origin)
        port = parts.port
        if port is None:
            port = {"http": 80, "https": 443}.get(parts.scheme)
        result.add((parts.hostname.rstrip("."), port))
    return result


def check_account(candidate, rows):
    user = maintenance.normalized(candidate["username"])
    targets = endpoints(candidate)
    for row in rows:
        other = row.get("login") or {}
        if row.get("type") == 1 and maintenance.normalized(other.get("username")) == user:
            existing = endpoints(other)
            if targets & existing or not (targets or existing):
                raise maintenance.Conflict


class Catalog:
    """A startup allowlist. Retain only short-lived, keyed checks of previews."""

    def __init__(self, sources, checked):
        if not isinstance(sources, dict) or not sources:
            raise ValueError
        self.sources = {}
        for ref, spec in sources.items():
            records.identifier(ref)
            if isinstance(spec, dict) and spec.get("format") == "directory":
                if spec.keys() != {"organization_id", "collection_id", "path", "format", "exclude_prefixes"}:
                    raise ValueError
                for key in ("organization_id", "collection_id"):
                    records.identifier(spec[key])
                prefixes = spec["exclude_prefixes"]
                if not isinstance(prefixes, list):
                    raise ValueError
                for part in prefixes:
                    records.identifier(part)
                checked(spec["path"], "source_directory")
                self.sources[ref] = dict(spec, exclude_prefixes=tuple(prefixes))
                continue
            if not isinstance(spec, dict) or spec.keys() - {"format"} != {
                    "organization_id", "collection_id", "path", "group", "entries", "include_url"}:
                raise ValueError
            for key in ("organization_id", "collection_id"):
                records.identifier(spec[key])
            path, group, entries = spec["path"], spec["group"], spec["entries"]
            if "format" in spec and (spec["format"] != "root_login"
                                     or group != [] or entries != ["root"]):
                raise ValueError
            if (not isinstance(path, str) or not Path(path).is_absolute()
                    or ".." in Path(path).parts or "\0" in path
                    or not isinstance(group, list)
                    or not all(isinstance(k, str) and k and k.isprintable() for k in group)
                    or not isinstance(entries, list) or not entries
                    or type(spec["include_url"]) is not bool):
                raise ValueError
            permitted = frozenset(records.identifier(entry) for entry in entries)
            if len(permitted) != len(entries):
                raise ValueError
            self.sources[ref] = dict(spec, group=tuple(group), entries=permitted)
        self.checked = checked
        self.pending = {}
        self.handles = {}
        self.key = secrets.token_bytes(32)

    def enabled(self, subject, grants, action):
        return any(all((subject, spec["organization_id"], spec["collection_id"], op) in grants
                       for op in {"record_create", "login_preview", action})
                   for spec in self.sources.values()
                   if action != "login_sources" or spec.get("format") == "directory")

    def operation(self, action, args):
        if action == "login_sources":
            return DirectoryListing(action, args, self)
        spec = self.sources[args["source_ref"]]
        if (spec["organization_id"] != args["organization_id"]
                or spec["collection_id"] != args["collection_id"]
                or not args["name"].isprintable()):
            raise PermissionError
        if spec.get("format") == "directory":
            self.resolve(spec, args["entry"])
        elif args["entry"] not in spec["entries"]:
            raise PermissionError
        ticket = self.pending.pop(args["preview_id"]) if action == "login_import" else None
        return Import(action, args, self, spec, ticket)

    def digest(self, values):
        return hmac.digest(self.key, json.dumps(values, sort_keys=True).encode(), "sha256")

    def resolve(self, spec, handle):
        origin, filename, slot, digest, until = self.handles[handle]
        if origin is not spec or time.monotonic() >= until:
            raise PermissionError
        return filename, slot, digest

    def read(self, spec, entry):
        if spec.get("format") == "directory":
            filename, slot, digest = self.resolve(spec, entry)
            if filename not in public_files(spec, self.checked):
                raise PermissionError
            doc = self.checked(str(Path(spec["path"]) / filename), "source")
            row = next(row for key, row in slots(doc) if key == slot)
            values = directory_values(row)
            if not hmac.compare_digest(digest, self.digest(values)):
                raise maintenance.StaleRevision
            return values
        obj = self.checked(spec["path"], "source")
        # Only the startup allowlist can select a single top-level login.
        root_login = spec.get("format") == "root_login"
        if entry not in spec["entries"]:
            raise PermissionError
        keys = () if root_login else (*spec["group"], entry)
        for key in keys:
            if not isinstance(obj, dict):
                raise ValueError
            obj = obj[key]
        url_key = "login_url" if root_login else "url"
        return login_values(obj, url_key if spec["include_url"] else None)

    def confirm(self, args, values, ticket):
        # The public handle is independent of the password. No private input cache.
        fields = {k: v for k, v in args.items() if k != "preview_id"}
        data = json.dumps([fields, values], sort_keys=True).encode()
        digest = hmac.digest(self.key, data, "sha256")
        now = time.monotonic()
        if ticket is None:
            if len(self.pending) >= MAX_PREVIEWS:
                del self.pending[next(iter(self.pending))]
            handle = secrets.token_hex(16)
            self.pending[handle] = (now + LIFETIME, digest)
            return handle
        deadline, expected = ticket
        if now >= deadline or not hmac.compare_digest(expected, digest):
            raise maintenance.StaleRevision


class DirectoryListing(records.Operation):
    def __init__(self, action, args, catalog):
        super().__init__(action, args)
        self.catalog = catalog

    async def prepare(self, rows, root):
        catalog = self.catalog
        found, handles = [], {}
        skipped = 0
        for ref, spec in catalog.sources.items():
            if (spec.get("format") != "directory"
                    or self.args.get("source_ref", ref) != ref
                    or any(spec[k] != self.args[k] for k in ("organization_id", "collection_id"))):
                continue
            for filename in public_files(spec, catalog.checked):
                try:
                    doc = catalog.checked(str(Path(spec["path"]) / filename), "source")
                except (OSError, ValueError, RecursionError):
                    skipped += 1
                    continue
                start = len(found)
                for slot, row in slots(doc):
                    try:
                        values = directory_values(row)
                    except (ValueError, TypeError, KeyError, AttributeError):
                        continue
                    if len(found) >= MAX_ENTRIES:
                        raise ValueError
                    handle = secrets.token_hex(16)
                    handles[handle] = (spec, filename, slot, catalog.digest(values),
                                       time.monotonic() + LIFETIME)
                    found.append(dict(source_ref=ref, source=filename[:-5], slot=slot,
                                      entry=handle, has_uri="uris" in values))
                skipped += int(len(found) == start)
        catalog.handles.update(handles)
        while len(catalog.handles) > 2 * MAX_ENTRIES:
            del catalog.handles[next(iter(catalog.handles))]
        return dict(items=found, skipped_files=skipped, expires_in=LIFETIME)


class Import(records.Operation):
    def __init__(self, action, args, catalog, spec, ticket):
        super().__init__(action, args)
        self.catalog = catalog
        self.spec = spec
        self.ticket = ticket

    async def prepare(self, rows, root):
        # The target scope is validated. Only an actual import can establish remote acceptance.
        values = self.catalog.read(self.spec, self.args["entry"])
        params = {k: self.args[k] for k in ("organization_id", "collection_id", "name")}
        create = records.Operation("record_create", dict(params, record_type="login"), values)
        await create.prepare(rows, root)
        check_account(create.expected["login"], (r for r in rows if self.visible(r)))
        preview = self.action == "login_preview"
        handle = self.catalog.confirm(self.args, values, self.ticket)
        if preview:
            return dict(label=params["name"], record_type="login", has_uri="uris" in values,
                        preview_id=handle, expires_in=LIFETIME)
        self.expected = create.expected
