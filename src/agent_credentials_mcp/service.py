"""Authorization and output projection shared by all tools."""
import asyncio
import json
import re
import sys
from dataclasses import dataclass
from enum import Enum
from functools import cached_property
from typing import Optional

from . import delivery, maintenance, records

PREFIX = "credentials_"


class Failure(Enum):
    CONFLICT = "Conflict"
    STALE = "StaleRevision"
    UNCERTAIN = "Uncertain"


WRITES = frozenset({"create", "update", "rotate_password", "delete"})
ITEM_ACTIONS = frozenset({"get_metadata", "update", "rotate_password", "delete"})
WRITES |= records.WRITES
ITEM_ACTIONS |= records.ACTIONS - {"record_search", "record_create"}
DESCRIPTIONS = {
    **{op: "One use by a pre-bound silent consumer. Never retry. No secret output."
       for op in sorted(delivery.ACTIONS)},
    "field_set": "Upsert one private field by admin input_ref.",
    "attachment_add": "Upload one admin-provided attachment and verify bytes.",
    "favorite_set": "Set favorite for the vault account.",
    "folder_set": "Assign or clear an approved folder via input_ref.",
    "collection_move": "Move within one organization. Requires both collection grants.",
    "ssh_public": "Return only derived Ed25519 public key and fingerprint.",
    "ssh_rotate": "Generate and rotate Ed25519 in the vault only.",
    "ssh_import": "Replace Ed25519 via private input_ref in the vault only.",
    "record_search": "Filter public labels by record_type and trash state.",
    "record_detail": "Presence flags only. No secret values.",
    "record_create": "Create from an admin-bound input_ref. Name must be public.",
    "record_update": "Rename or apply an admin-bound private patch.",
    "record_copy": "Copy to a new public name within the same collection.",
    "record_trash": "Soft delete at the expected revision.",
    "record_restore": "Restore an exclusively scoped trashed record.",
    "status": "Verify a fresh session for one authorized collection.",
    "sync": "Synchronize an isolated session. No persistent state.",
    "list_collections": "Describe the single authorized collection by exact IDs.",
    "search": "Match public labels. Offset counts visible matches only.",
    "get_metadata": "Return public metadata for a single visible item.",
    "check_access": "Check one action in scope. Supply item_id for item-specific actions.",
    "create": "Create a login with a public label. Never returns the password.",
    "update": "Edit login metadata at the expected revision. Null clears notes or URIs.",
    "rotate_password": "Set or generate a password in the vault only. No external change.",
    "delete": "Move a login at the expected revision to trash.",
}
ID = {"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"}
BASE = {"organization_id": ID, "collection_id": ID}
TEXT = {"type": "string", "minLength": 1}
PASSWORD = {**TEXT, "maxLength": 4096, "description": "1–4096 UTF-8 bytes, no NUL."}
FIELDS = {
    "name": {**TEXT, "maxLength": 128, "pattern": r"\S"},
    "username": {**TEXT, "maxLength": 512, "pattern": r"\S",
                 "description": "Non-blank printable, up to 512 UTF-8 bytes."},
    "notes": {"type": "string", "maxLength": 8192, "description": "Up to 8192 UTF-8 bytes."},
    "uris": {"type": "array", "maxItems": 10,
             "items": {"type": "string", "maxLength": 512, "format": "uri",
                       "description": "HTTP(S) without userinfo, query or fragment."}},
}
VERSIONED = {"item_id": ID, "expected_revision_date": {**TEXT, "pattern": r"\S"}}
EXTRA = {
    "create": {**FIELDS, "password": PASSWORD},
    "update": {**VERSIONED, **FIELDS,
               "notes": dict(FIELDS["notes"], type=["string", "null"]),
               "uris": dict(FIELDS["uris"], type=["array", "null"])},
    "rotate_password": {**VERSIONED, "password": PASSWORD,
                        "generate": {"type": "boolean", "const": True},
                        "length": {"type": "integer", "minimum": 16, "maximum": 128, "default": 32},
                        **{k: {"type": "boolean", "default": True} for k in maintenance.CLASSES}},
    "delete": VERSIONED,
    "search": {"query": {"type": "string", "maxLength": 128},
               "offset": {"type": "integer", "minimum": 0, "maximum": 100000},
               "limit": {"type": "integer", "minimum": 1, "maximum": 20}},
    "get_metadata": {"item_id": ID},
    "check_access": {"action": {"type": "string", "enum": sorted(
        DESCRIPTIONS.keys() - {"check_access"} - records.ACTIONS)}, "item_id": ID},
}


KIND = {"type": "string", "enum": sorted(records.TYPES)}
EXTRA.update({op: {"item_id": ID, "ticket": ID, "purpose": ID} for op in delivery.ACTIONS},
    favorite_set={**VERSIONED, "favorite": {"type": "boolean"}},
    collection_move={**VERSIONED, "destination_id": ID},
    **{k: {**VERSIONED, "input_ref": ID} for k in ("field_set", "attachment_add", "folder_set")},
    ssh_public={"item_id": ID}, ssh_rotate=VERSIONED, ssh_import={**VERSIONED, "input_ref": ID},
    record_search={**EXTRA["search"], "record_type": KIND, "trashed": {"type": "boolean"}},
    record_detail={"item_id": ID, "trashed": {"type": "boolean"}},
    record_create={"name": FIELDS["name"], "record_type": KIND, "input_ref": ID},
    record_update={**VERSIONED, "name": FIELDS["name"], "input_ref": ID},
    record_copy={**VERSIONED, "name": FIELDS["name"]},
    record_trash=VERSIONED, record_restore=VERSIONED,
)
REQUIRED = {**{op: ["ticket", "purpose"] for op in delivery.ACTIONS},
            "favorite_set": ["favorite"], "collection_move": ["destination_id"],
            "field_set": ["input_ref"], "attachment_add": ["input_ref"], "folder_set": ["input_ref"],
            "ssh_import": ["input_ref"], "record_create": ["name", "record_type"], "record_copy": ["name"]}


def schema(action):
    required = list(BASE) + REQUIRED.get(action, [])
    if action in ITEM_ACTIONS:
        required.append("item_id")
    constraints = {}
    if action in WRITES & ITEM_ACTIONS:
        required.append("expected_revision_date")
    if action == "record_create":
        constraints = {"if": {"properties": {"record_type": {"enum": ["card", "identity", "secureNote"]}}},
                       "then": {"required": ["input_ref"]}}
    if action == "create":
        required.extend(("name", "username", "password"))
    if action == "record_update":
        constraints["anyOf"] = [{"required": [k]} for k in ("name", "input_ref")]
    if action == "update":
        constraints["anyOf"] = [{"required": [k]} for k in FIELDS]
    if action == "rotate_password":
        forbidden = [{"required": [k]} for k in sorted(maintenance.OPTIONS | {"generate"})]
        constraints["oneOf"] = [
            {"required": ["password"], "not": {"anyOf": forbidden}},
            {"required": ["generate"], "not": {"required": ["password"]}},
        ]
        constraints["not"] = {"required": list(maintenance.CLASSES),
                              "properties": {k: {"const": False} for k in maintenance.CLASSES}}
    if action == "check_access":
        required.append("action")
        constraints = {"if": {"properties": {"action": {"enum": sorted(ITEM_ACTIONS)}}},
                       "then": {"required": ["item_id"]},
                       "else": {"not": {"required": ["item_id"]}}}
    return {"type": "object", "properties": {**BASE, **EXTRA.get(action, {})},
            "required": required, "additionalProperties": False, **constraints}


TOOLS = {PREFIX + action: {"name": PREFIX + action, "description": description,
                           "inputSchema": schema(action),
                           "annotations": {"readOnlyHint": action not in WRITES | delivery.ACTIONS,
                                           "openWorldHint": action in delivery.ACTIONS,
                                           **({"destructiveHint": action != "create",
                                               "idempotentHint": False} if action in WRITES | delivery.ACTIONS else {})}}
         for action, description in DESCRIPTIONS.items()}


def validate(action, args):
    spec = schema(action)
    if not isinstance(args, dict) or not args.keys() >= set(spec["required"]):
        raise ValueError
    for key, value in args.items():
        rule = spec["properties"][key]
        kind = rule["type"]
        if isinstance(kind, list):
            if value is None:
                continue
            kind = kind[0]
        if kind == "boolean":
            if type(value) is not bool or value is not rule.get("const", value):
                raise ValueError
        elif kind == "array":
            if not isinstance(value, list) or len(value) > rule["maxItems"]:
                raise ValueError
        elif kind == "integer":
            if type(value) is not int or not rule["minimum"] <= value <= rule["maximum"]:
                raise ValueError
        elif (not isinstance(value, str) or len(value) > rule.get("maxLength", sys.maxsize)
              or len(value) < rule.get("minLength", 0)):
            raise ValueError
        elif rule is ID and not re.fullmatch(rule["pattern"], value):
            raise ValueError
        elif "enum" in rule and value not in rule["enum"]:
            raise ValueError
    if action == "record_update" and not {"name", "input_ref"}.intersection(args):
        raise ValueError
    if action == "check_access" and ("item_id" in args) != (args["action"] in ITEM_ACTIONS):
        raise ValueError
    if action == "record_create" and args["record_type"] not in ("login", "sshKey") and "input_ref" not in args:
        raise ValueError
    if action in WRITES:
        maintenance.validate_fields(action, args)


def project(snapshot, org, collection, action, target, args, allowed=None):
    match, = (c for c in snapshot.collections if (c.org, c.key) == (org, collection))
    if target in WRITES and not match.writable:
        raise PermissionError
    if target in ITEM_ACTIONS or action == "search":
        # Require exclusive membership even if a future grant covers more scopes.
        visible = (i for i in snapshot.items
                   if i.org == org and i.collections == {collection}
                   and (allowed is None or i.key in allowed))
        if target in ITEM_ACTIONS:
            item, = (row for row in visible if row.key == args["item_id"])
            if target in WRITES and not item.is_login:
                raise PermissionError
            if not isinstance(item.revision_date, str) or not item.revision_date.strip():
                raise ValueError
            if action == "get_metadata":
                result = {"item_id": item.key, "label": item.label,
                          "revision_date": item.revision_date}
                details = item.metadata
                if details:
                    result.update(has_password=details.has_password, has_totp=details.has_totp,
                                  has_notes=details.has_notes, uri_hosts=list(details.uri_hosts))
                return result
        else:
            query = args.get("query", "").casefold()
            hits = [{"item_id": i.key, "label": i.label}
                    for i in visible if query in i.label.casefold()]
            start = args.get("offset", 0)
            end = start + args.get("limit", 10)
            return {"items": hits[start:end], "total": len(hits),
                    "next_offset": end if end < len(hits) else None}
    if action == "check_access":
        return {"allowed": True}
    if action == "list_collections":
        return {"collections": [{"organization_id": org, "collection_id": collection,
                                 "name": match.name}]}
    return {"backend": snapshot.backend, "synced": True}


def audit(action, outcome):
    print(json.dumps({"action": action, "outcome": outcome}), file=sys.stderr, flush=True)


@dataclass(frozen=True, repr=False)
class Service:
    subject: Optional[str]
    grants: frozenset
    backend: object
    inputs: Optional[dict] = None
    consumers: Optional[dict] = None

    def __post_init__(self):
        object.__setattr__(self, "grants", frozenset(self.grants))

    def private_input(self, action, args):
        if "input_ref" not in args:
            return None
        binding = self.inputs[args["input_ref"]]
        expected = {k: args[k] for k in ("organization_id", "collection_id", "item_id",
                                         "record_type", "name", "expected_revision_date") if k in args}
        if binding.keys() != expected.keys() | {"subject", "action", "value"} or any(
                binding[k] != v for k, v in dict(expected, subject=self.subject, action=action).items()):
            raise PermissionError
        return binding["value"]

    def authorize(self, org, collection, action, item_id):
        scope = (self.subject, org, collection, action)
        if scope in self.grants:
            return None
        ids = {g[4] for g in self.grants if len(g) == 5 and g[:4] == scope}
        if not ids or (action in ITEM_ACTIONS and item_id not in ids):
            raise PermissionError
        return ids

    def tools(self):
        allowed = {g[3] for g in self.grants if g[0] == self.subject}
        return [tool for name, tool in TOOLS.items()
                if name.removeprefix(PREFIX) not in (WRITES | records.ACTIONS) - allowed]

    @cached_property
    def write_lock(self):
        # One service per stdio process. Bind inside the running loop on Python 3.9.
        return asyncio.Lock()

    async def call(self, name, args):
        action = name[len(PREFIX):] if isinstance(name, str) and name in TOOLS else "unknown"
        outcome = "denied"
        try:
            if not self.subject or action == "unknown":
                raise PermissionError
            validate(action, args)
            org, collection = args["organization_id"], args["collection_id"]
            target = args.get("action", action)
            item_id = args.get("item_id")
            allowed = self.authorize(org, collection, action, item_id)
            if action != target:
                self.authorize(org, collection, target, item_id)
            if (target in WRITES and getattr(self.backend, "open_world", False)
                    and args.get("item_id", "").startswith("-")):
                raise ValueError
            if action == "collection_move":
                self.authorize(org, args["destination_id"], action, item_id)
            if action in WRITES or action in records.ACTIONS:
                try:
                    async with self.write_lock:
                        if action in delivery.ACTIONS:
                            binding = delivery.authorize(self.consumers, self.subject, action, args)
                            op = records.Operation(action, args, binding)
                            secret = await self.backend.perform(op)
                            result = await delivery.consume(self.consumers, binding, args["ticket"], secret)
                        elif action in records.ACTIONS:
                            values = self.private_input(action, args)
                            op = records.Operation(action, args, values,
                                                   allowed if action == "record_search" else None)
                            result = await self.backend.perform(op)
                        else:
                            result = await self.backend.write(action, args)
                except maintenance.Conflict:
                    return Failure.CONFLICT
                except maintenance.StaleRevision:
                    return Failure.STALE
                except maintenance.Uncertain:
                    outcome = "uncertain"
                    return Failure.UNCERTAIN
            else:
                snapshot = await self.backend.snapshot()
                result = project(snapshot, org, collection, action, target, args, allowed)
            outcome = "ok"
            return result
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except Exception:
            return None
        finally:
            audit(action, outcome)
