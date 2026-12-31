"""Scoped record operations. Raw rows stay inside the adapter."""
import base64
import json
import re
import time
from copy import deepcopy
from pathlib import Path

from . import delivery, maintenance, projection

TYPES = {"login": 1, "secureNote": 2, "card": 3, "identity": 4, "sshKey": 5}
PRIVATE = {
    "login": {"username", "password", "totp", "uris"},
    "secureNote": set(),
    "card": {"cardholderName", "brand", "number", "expMonth", "expYear", "code"},
    "identity": set("title firstName middleName lastName address1 address2 address3 city "
                    "state postalCode country company email phone ssn username passportNumber "
                    "licenseNumber".split()),
    "sshKey": {"privateKey", "publicKey", "keyFingerprint"},
}
IMPORTS = {"login_sources", "login_preview", "login_import"}
READS = delivery.ACTIONS | {"exec", "run_job", "run_action", "browser_fill", "browser_pages", "record_search", "record_detail", "ssh_public", "login_preview", "login_sources"}
WRITES = {"field_set", "attachment_add", "favorite_set", "folder_set", "collection_move",
          "ssh_import", "ssh_rotate", "record_create", "record_update", "record_copy", "record_trash",
          "record_restore", "login_import"}
ACTIONS = READS | WRITES
CREATES = {"record_create", "record_copy", "login_import"}
# These commands send IDs or attachment bytes, never a serialized item.
PARTIAL_WRITES = {"collection_move", "attachment_add", "record_trash", "record_restore"}


def kind(row):
    code = row["type"]
    if type(code) is not int:
        raise ValueError
    key, = (k for k, v in TYPES.items() if v == code)
    if not isinstance(row.get(key), dict):
        raise ValueError
    return key


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch("[a-z0-9_][a-z0-9_-]{0,63}", value):
        raise ValueError
    return value


def summary(row):
    if not projection.public_text(row["revisionDate"]).strip():
        raise ValueError
    return dict(item_id=identifier(row["id"]), label=projection.public_text(row["name"]),
                record_type=kind(row), revision_date=row["revisionDate"],
                trashed=bool(row.get("deletedDate")))


def detail(row):
    key = kind(row)
    return dict(summary(row), has_notes=bool(row.get("notes")),
                present=sorted(k for k in PRIVATE[key] if row[key].get(k)),
                field_count=len(row.get("fields") or []),
                attachment_count=len(row.get("attachments") or []),
                favorite=row.get("favorite") is True, in_folder=bool(row.get("folderId")))


def patch(row, values, creating):
    key = kind(row)
    if not isinstance(values, dict) or values.keys() - PRIVATE[key] - {"notes"}:
        raise ValueError
    data = row[key]
    if not creating and values.keys() & {"password", "privateKey", "publicKey", "keyFingerprint"}:
        raise PermissionError
    for field, value in values.items():
        if field == "uris":
            if not isinstance(value, list) or len(value) > 10:
                raise ValueError
            for uri in value:
                projection.validate_uri(uri)
            value = [dict(uri=uri, match=5) for uri in value]
        elif value is not None:
            limit = maintenance.LIMITS.get(field, 16384 if field == "privateKey" else 2048)
            if not isinstance(value, str) or "\0" in value or len(value.encode()) > limit:
                raise ValueError
        (row if field == "notes" else data)[field] = value
    if creating:
        if key == "secureNote":
            data["type"] = 0
        if key == "sshKey" and not all(data.get(k) for k in PRIVATE[key]):
            raise ValueError
        if key == "login" and "password" in data and not data["password"]:
            raise ValueError
        if key == "login" and "password" not in data:
            data["password"] = maintenance.password({})
        if not (row.get("notes") or any(data.values())):
            raise ValueError


def verify_fields(expected, actual):
    """Compare all persisted fields, including unknown nested data, after sync."""
    def content(row):
        result = dict(row)
        for field in ("id", "revisionDate", "deletedDate", "creationDate", "object",
                      "edit", "viewPassword", "organizationUseTotp"):
            result.pop(field, None)
        for field in ("fields", "attachments"):
            if not result.get(field):
                result.pop(field, None)
        if result.get("attachments"):
            result["attachments"] = [{k: v for k, v in a.items() if k != "url"}
                                     for a in result["attachments"]]
        if result.get("notes") == "":
            result["notes"] = None
        # Server may supply missing defaults for new items.
        return result

    def compare(before, after):
        if isinstance(before, dict) and isinstance(after, dict):
            return all(compare(v, after.get(k)) for k, v in before.items())
        if isinstance(before, list) and isinstance(after, list):
            return len(before) == len(after) and all(map(compare, before, after))
        return type(before) is type(after) and before == after

    if not compare(content(expected), content(actual)):
        raise ValueError


EXEC_FIELDS = {
    "login": {"username": "username", "password": "password", "totp": "totp", "uri": "uris"},
    "identity": {"username": "username", "email": "email", "phone": "phone"},
    "card": {"card_number": "number", "card_code": "code", "card_holder": "cardholderName",
             "card_exp_month": "expMonth", "card_exp_year": "expYear"},
    "sshKey": {"ssh_private_key": "privateKey", "ssh_public_key": "publicKey"},
    "secureNote": {},
}


class FieldUnavailable(Exception):
    pass


def exec_fields(row, fields):
    record_type = kind(row)
    try:
        return _extract_fields(row, record_type, fields)
    except (LookupError, TypeError, ValueError):
        raise FieldUnavailable from None


def _extract_fields(row, record_type, fields):
    body = row[record_type]
    data = {}
    for field in fields:
        if field == "notes":
            value = row["notes"]
        elif field.startswith("field:") and field[6:].strip():
            value, = (f["value"] for f in row.get("fields") or [] if f["name"] == field[6:])
        elif field == "uri" and record_type == "login":
            value = body["uris"][0]["uri"]
        else:
            value = body[EXEC_FIELDS[record_type][field]]
        if not isinstance(value, str) or not value.strip() or "\0" in value:
            raise ValueError
        data[field] = delivery.totp(value, time.time()) if field == "totp" else value
    return data


class Operation:
    def __init__(self, action, args, values=None, allowed=None):
        self.action = action
        self.args = args
        self.values = values
        self.allowed = allowed
        self.key = args.get("item_id")
        self.submitted = False
        self.revision = None
        self.hidden_history = None

    def mark_submitted(self):
        self.submitted = True

    def check_collection(self, collections):
        for key in ("collection_id", "destination_id"):
            if key in self.args:
                self.check_scope(collections, identifier(self.args[key]))

    def check_scope(self, collections, collection):
        scope, = (c for c in collections if c["id"] == collection
                  and c.get("organizationId") == self.args["organization_id"])
        if self.action in WRITES | IMPORTS:
            projection.check_write_flags(scope)
        if self.action in delivery.ACTIONS | {"exec", "run_job", "run_action", "browser_fill", "ssh_public"} and scope.get("hidePasswords", False) is not False:
            raise PermissionError

    def trash(self):
        if self.action in READS:
            return self.args.get("trashed", False)
        return self.action == ("record_trash" if self.submitted else "record_restore")

    def visible(self, row):
        ids = row.get("collectionIds")
        collection = self.args["collection_id"]
        if self.submitted and self.action == "collection_move":
            collection = self.args["destination_id"]
        return (row.get("organizationId") == self.args["organization_id"]
                and isinstance(ids, list) and set(ids) == {collection}
                and bool(row.get("deletedDate")) == self.trash()
                and (self.allowed is None or row["id"] in self.allowed))

    async def prepare(self, rows, root):
        from .ssh import material
        args, action = self.args, self.action
        if action == "record_search":
            query = args.get("query", "").casefold()
            hits = [summary(r) for r in rows if self.visible(r)
                    and type(r.get("type")) is int and r["type"] in TYPES.values()
                    and query in r["name"].casefold()
                    and ("record_type" not in args or r["type"] == TYPES[args["record_type"]])]
            start = args.get("offset", 0)
            end = start + args.get("limit", 10)
            return dict(items=hits[start:end], total=len(hits),
                        next_offset=end if end < len(hits) else None)
        if action == "record_create":
            key = args["record_type"]
            row = dict(type=TYPES[key], organizationId=args["organization_id"],
                       collectionIds=[args["collection_id"]], **{key: {}})
        else:
            original, = (r for r in rows if r["id"] == identifier(self.key))
            if not self.visible(original):
                raise PermissionError
            info = summary(original)
            if action in WRITES:
                projection.check_item_write(original, full_payload=action not in PARTIAL_WRITES)
            if action != "record_detail" and (
                    original.get("viewPassword") is False or original.get("reprompt")
                    or original.get("archivedDate")):
                raise PermissionError
            if action == "exec":
                if original.get("viewPassword", True) is not True:
                    raise PermissionError
                return exec_fields(original, self.values)
            if action == "browser_fill":
                from . import browser_cdp
                if original.get("viewPassword", True) is not True:
                    raise PermissionError
                if kind(original) != "login":
                    raise PermissionError
                login = original["login"]
                origins = browser_cdp.item_origins(login.get("uris"))
                if not origins:
                    raise PermissionError
                data = {"origins": origins}
                if login.get("password"):
                    data["password"] = delivery.extract("use_password", original, "login", {})
                username = login.get("username")
                if (isinstance(username, str) and username.strip()
                        and username.isprintable() and len(username.encode()) <= 512):
                    data["username"] = username
                if self.values and self.values.get("want_totp"):
                    data["totp"] = delivery.extract("use_totp", original, "login", {})
                return data
            if action in {"run_job", "run_action"}:
                if original.get("viewPassword", True) is not True:
                    raise PermissionError
                password = delivery.extract("use_password", original, kind(original), {})
                data = {"password": password}
                if self.values == "login":
                    username = original["login"]["username"]
                    if (not isinstance(username, str) or not username.strip()
                            or not username.isprintable() or len(username.encode()) > 512):
                        raise ValueError
                    data["username"] = username
                return data
            if action in delivery.ACTIONS:
                return delivery.extract(action, original, kind(original), self.values)
            if action.startswith("ssh_") and kind(original) != "sshKey":
                raise PermissionError
            if action == "ssh_public":
                private = original["sshKey"]["privateKey"]
                if not private:
                    raise ValueError
                derived = await material(root, private)
                return dict(info, public_key=derived["publicKey"],
                            fingerprint=derived["keyFingerprint"])
            if action == "record_detail":
                return detail(original)
            if info["revision_date"] != args["expected_revision_date"]:
                raise maintenance.StaleRevision
            row = deepcopy(original)
        if action in ("ssh_import", "ssh_rotate") or (
                action == "record_create" and args["record_type"] == "sshKey"):
            if self.values is None:
                if action == "ssh_import" or "input_ref" in args:
                    raise ValueError
                keys = await material(root)
            else:
                if not isinstance(self.values, dict) or self.values.keys() != {"privateKey"} or not self.values["privateKey"]:
                    raise ValueError
                keys = await material(root, self.values["privateKey"])
            if action == "record_create":
                self.values = keys
            else:
                row["sshKey"].update(keys)
        if action == "record_copy":
            if (row.get("attachments") or row.get("passwordHistory")
                    or (row.get("login") or {}).get("fido2Credentials")
                    or any(f.get("type") == 1 and f.get("value") is None
                           for f in row.get("fields") or [])):
                raise PermissionError
            for field in ("id", "revisionDate", "creationDate", "deletedDate", "key"):
                row.pop(field, None)
            self.key = None
        if "name" in args:
            row["name"] = args["name"]
            if any(self.visible(r) and r["id"] != self.key and
                   maintenance.normalized(r["name"]) == maintenance.normalized(row["name"])
                   for r in rows):
                raise maintenance.Conflict
        if action in {"record_create", "record_update"}:
            if "input_ref" in args and self.values is None:
                raise ValueError
            patch(row, self.values if self.values is not None else {}, action == "record_create")
            if action == "record_update" and not self.values and "name" not in args:
                raise ValueError
        if action == "favorite_set":
            row["favorite"] = args["favorite"]
        if action == "collection_move":
            identifier(args["organization_id"])
            if args["destination_id"] == args["collection_id"]:
                raise ValueError
            row["collectionIds"] = [args["destination_id"]]
        if action == "folder_set":
            if self.values is not None:
                identifier(self.values)
            row["folderId"] = self.values
        if action == "field_set":
            field = self.values
            if (not isinstance(field, dict) or field.keys() != {"name", "value", "type"}
                    or type(field["type"]) is not int or field["type"] not in (0, 1, 2)
                    or any(not isinstance(field[k], str) or not field[k].strip()
                           or len(field[k].encode()) > limit or "\0" in field[k]
                           for k, limit in (("name", 128), ("value", 4096)))
                    or field["type"] == 2 and field["value"] not in ("true", "false")):
                raise ValueError
            fields = row.get("fields") or []
            matches = [f for f in fields if f["name"] == field["name"]]
            if matches:
                target, = matches
                if target["type"] != field["type"]:
                    raise PermissionError
                if field["type"] == 1 and target.get("value") != field["value"]:
                    if not isinstance(target.get("value"), str):
                        raise PermissionError
                    self.hidden_history = field["name"] + ": " + target["value"]
                target["value"] = field["value"]
            else:
                fields.append(deepcopy(field))
            row["fields"] = fields
        if action == "attachment_add":
            self.content = base64.b64decode(self.values, validate=True)
            if not 0 < len(self.content) <= 1024 * 1024:
                raise ValueError
            if any(a["fileName"] == "upload.bin" for a in row.get("attachments") or []):
                raise maintenance.Conflict
        if action == "record_restore":
            row["deletedDate"] = None
        self.expected = row

    def verify(self, rows):
        row, = (r for r in rows if r["id"] == self.key)
        if not self.visible(row) or (self.revision and row["revisionDate"] != self.revision):
            raise ValueError
        if self.action == "attachment_add":
            existing = self.expected.get("attachments") or []
            ids = {a["id"] for a in existing}
            new, = (a for a in row["attachments"] if a["id"] not in ids)
            if new["fileName"] != "upload.bin" or len(row["attachments"]) != len(existing) + 1:
                raise ValueError
            self.attachment_id = identifier(new["id"])
            self.expected["attachments"] = [*existing, new]
        expected = self.expected
        if self.hidden_history is not None:
            # bw may prepend the prior hidden value. Never ignore the rest of history.
            old = expected.get("passwordHistory") or []
            current = row.get("passwordHistory") or []
            if current != old:
                if (not isinstance(current, list) or current[1:] != old
                        or not current or current[0]["password"] != self.hidden_history
                        or not projection.public_text(current[0]["lastUsedDate"]).strip()):
                    raise ValueError
                expected = dict(expected, passwordHistory=current)
        verify_fields(expected, row)
        result = dict(summary(row), status=self.action.removeprefix("record_"))
        if self.action in ("ssh_import", "ssh_rotate"):
            result["external_updated"] = False
        return result

    async def execute(self, env, binary, rows):
        from .bitwarden import run
        from .server import unique

        if self.submitted:
            reply = self.verify(rows)
            if self.action == "attachment_add":
                content = await run(env, binary, "get", "attachment", self.attachment_id,
                                    "--itemid", self.key, "--raw")
                if content != self.content:
                    raise ValueError
            return reply
        result = await self.prepare(rows, env["HOME"])
        if self.action in READS:
            return result
        if self.action == "folder_set" and self.values is not None:
            folders = json.loads(await run(env, binary, "list", "folders"), object_pairs_hook=unique)
            if sum(f["id"] == self.values for f in folders) != 1:
                raise PermissionError
        if self.action == "collection_move":
            payload = base64.b64encode(json.dumps(self.expected["collectionIds"]).encode()) + b"\n"
            await run(env, binary, "edit", "item-collections", self.key, "--organizationid",
                      self.args["organization_id"], payload=payload, capture=False,
                      on_spawn=self.mark_submitted)
            return
        if self.action == "attachment_add":
            path = Path(env["HOME"]) / "upload.bin"
            with path.open("xb") as stream:
                stream.write(self.content)
            try:
                await run(env, binary, "create", "attachment", "--file", str(path),
                          "--itemid", self.key, capture=False, on_spawn=self.mark_submitted)
            finally:
                path.unlink()
            return
        if self.action in {"record_trash", "record_restore"}:
            cmd = "delete" if self.action == "record_trash" else "restore"
            await run(env, binary, cmd, "item", self.key, capture=False,
                      on_spawn=self.mark_submitted)
            return
        cmd = ("create", "item") if self.key is None else ("edit", "item", self.key)
        payload = base64.b64encode(json.dumps(self.expected, allow_nan=False).encode()) + b"\n"
        receipt = await run(env, binary, *cmd, payload=payload, on_spawn=self.mark_submitted)
        key = identifier(receipt["id"])
        if self.key is None:
            if any(r["id"] == key for r in rows):
                raise ValueError
        elif key != self.key:
            raise ValueError
        self.key = key
        self.revision = projection.public_text(receipt["revisionDate"])
        if self.action not in CREATES and self.revision == self.args["expected_revision_date"]:
            raise ValueError
