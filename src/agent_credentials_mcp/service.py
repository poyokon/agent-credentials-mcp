"""Authorization and output projection shared by all tools."""
import asyncio
import json
import re
import sys
from dataclasses import dataclass
from enum import Enum
from functools import cached_property
from typing import Optional

from . import browser_cdp, delivery, discovery, exec_runner, maintenance, personal, projection, records, sessions, sources
from .approval import Approval

PREFIX = "credentials_"


class Failure(Enum):
    FIELD_UNAVAILABLE = "FieldUnavailable"
    INVALID_ARGUMENT = "InvalidArgument"
    CONFLICT = "Conflict"
    STALE = "StaleRevision"
    UNCERTAIN = "Uncertain"
    COLLECTION_UNKNOWN = "CollectionPermissionsUnknown"
    ITEM_UNKNOWN = "ItemPermissionsUnknown"
    COLLECTION_DENIED = "CollectionWriteDenied"
    ITEM_DENIED = "ItemWriteDenied"
    FORBIDDEN = "PermissionDenied"
    RATE_LIMITED = "RateLimited"
    TIMEOUT = "SessionTimeout"
    CONNECTION_FAILED = "ConnectionFailed"
    LOGIN_REJECTED = "LoginRejected"


@dataclass(frozen=True)
class RetryAfter:
    seconds: int


class WriteRejected(Exception):
    """Only a definitive, classified refusal of the mutation itself."""

    def __init__(self, reason):
        if reason not in (Failure.COLLECTION_DENIED, Failure.ITEM_DENIED, Failure.FORBIDDEN):
            raise ValueError
        self.reason = reason
        self.cleanup_failed = False
        super().__init__(reason.value)


WRITES = frozenset({"create", "update", "rotate_password", "delete"})
ITEM_ACTIONS = frozenset({"get_metadata", "update", "rotate_password", "delete"})
WRITES |= records.WRITES
ITEM_ACTIONS |= records.ACTIONS - {"record_search", "record_create", "browser_pages"} - records.IMPORTS
DESCRIPTIONS = {
    "browser_pages": "List open page tabs (target_id and origin only) on the local loopback CDP browser (127.0.0.1, default port 9222).",
    "browser_fill": "Fill a login form on the local loopback CDP browser (127.0.0.1, default port 9222) directly from Vaultwarden without returning secrets. Verifies live page origin matches the item's URIs. Never retry an uncertain fill.",
    "run_action": "Run a pinned operation with business options only. Confirm writes only after explicit user approval. Never retry an uncertain action.",
    "exec": exec_runner.DESCRIPTION,
    "run_job": "Run a registered read-only job for an exact login and purpose. Returns approved business metrics and rows only. No command, endpoint or secret arguments.",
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
    "record_search": "Search active public labels across authorized collections with query alone. Returns scope names and IDs. Optional record_type. Supply both IDs for browsing or trash.",
    "record_detail": "Presence flags only. No secret values.",
    "record_create": "Create from an admin-bound input_ref. Name must be public.",
    "login_sources": "List public source aliases and temporary entry handles in authorized directories for this collection.",
    "login_preview": "Check an approved local login and duplicates. Returns a temporary preview ID only with public metadata.",
    "login_import": "Create one approved login from an unchanged preview. Never retry an uncertain write.",
    "record_update": "Rename or apply an admin-bound private patch.",
    "record_copy": "Copy to a new public name within the same collection.",
    "record_trash": "Soft delete at the expected revision.",
    "record_restore": "Restore an exclusively scoped trashed record.",
    "status": "Verify current identity and sync for one authorized collection. Reads already sync.",
    "sync": "Synchronize the isolated CLI profile. Reads already sync. On RateLimited wait before opening another login.",
    "list_collections": "Start here with {} to discover authorized organizations, collections, IDs, placement guidance and policy flags. Optional query filters names or guidance. Both IDs return the legacy single collection.",
    "search": "Search active public labels with query alone across authorized collections, or browse by both IDs. Offset counts visible matches only.",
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
    "list_collections": {"query": {"type": "string", "maxLength": 128}},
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


CONFIRMED = {"type": "boolean", "const": True, "description": "Only after explicit user approval."}
CDP_PORT = {"type": "integer", "minimum": 1024, "maximum": 65535, "default": 9222}
SELECTOR = {"type": "string", "minLength": 1, "maxLength": 256, "pattern": r"\S"}
TARGET_ID = {"type": "string", "minLength": 1, "maxLength": 128, "pattern": r"^[A-Za-z0-9._:-]+$"}
KIND = {"type": "string", "enum": sorted(records.TYPES)}
SOURCE = {"source_ref": ID, "entry": ID, "name": FIELDS["name"]}
EXTRA.update({op: {"item_id": ID, "ticket": ID, "purpose": ID} for op in delivery.ACTIONS},
    personal_list={**EXTRA["search"], "record_type": KIND, "confirmed": CONFIRMED},
    personal_move_to_org={"item_id": ID, "confirmed": CONFIRMED},
    browser_pages={"confirmed": CONFIRMED, "port": CDP_PORT},
    browser_fill={
        "confirmed": CONFIRMED,
        "item_id": ID,
        "port": CDP_PORT,
        "target_id": TARGET_ID,
        "username_selector": SELECTOR,
        "password_selector": SELECTOR,
        "totp_selector": SELECTOR,
        "submit_selector": SELECTOR,
        "submit_enter": {"type": "boolean"},
        "fill_username": {"type": "boolean"},
        "fill_password": {"type": "boolean"},
    },
    exec={"item_id": ID, "confirmed": {"type": "boolean", "const": True},
          "command": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
          "inject": exec_runner.INJECT, "cwd": {"type": "string"},
          "timeout": {"type": "number", "exclusiveMinimum": 0, "maximum": 120, "default": 30}},
    run_job={"item_id": ID, "purpose": ID},
    run_action={"item_id": ID, "purpose": ID, "operation": ID, "confirmed": {"type": "boolean"},
                "parameters": {"type": "array", "maxItems": 80,
                               "items": {"type": "string", "maxLength": 8192}}},
    login_sources={"source_ref": ID}, login_preview=SOURCE, login_import={**SOURCE, "preview_id": ID},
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
            "browser_pages": ["confirmed"], "browser_fill": ["confirmed"],
            "exec": ["command", "inject", "confirmed"],
            "run_job": ["purpose"],
            "run_action": ["purpose", "operation", "confirmed", "parameters"],
            "login_preview": list(SOURCE), "login_import": [*SOURCE, "preview_id"],
            "favorite_set": ["favorite"], "collection_move": ["destination_id"],
            "field_set": ["input_ref"], "attachment_add": ["input_ref"], "folder_set": ["input_ref"],
            "ssh_import": ["input_ref"], "record_create": ["name", "record_type"], "record_copy": ["name"]}


def schema(action):
    required = list(BASE) + REQUIRED.get(action, [])
    base = BASE
    if action == "personal_list":
        base = {}
        required = ["confirmed"]
    elif action == "personal_move_to_org":
        required.extend(("item_id", "confirmed"))
    if action in ITEM_ACTIONS:
        required.append("item_id")
    constraints = {}
    if action in discovery.ACTIONS:
        required = []
        constraints = {"if": {"required": ["collection_id"]},
                       "then": {"required": ["organization_id"]}}
        if action == "list_collections":
            constraints["then"]["not"] = {"required": ["query"]}
        else:
            constraints["else"] = {"required": ["query"],
                                   "properties": {"query": {"pattern": r"\S"},
                                                  "trashed": {"const": False}}}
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
        constraints = {"if": {"properties": {"action": {"enum": sorted(ITEM_ACTIONS - {"exec"})}}},
                       "then": {"required": ["item_id"]},
                       "else": {"not": {"required": ["item_id"]}}}
    return {"type": "object", "properties": {**base, **EXTRA.get(action, {})},
            "required": required, "additionalProperties": False, **constraints}


SIDE_EFFECTS = WRITES | delivery.ACTIONS | {"exec", "run_action", "browser_fill", "personal_move_to_org"}
TOOLS = {PREFIX + action: {"name": PREFIX + action, "description": description,
                           "inputSchema": schema(action),
                           "annotations": {"readOnlyHint": action not in SIDE_EFFECTS,
                                           "openWorldHint": action in delivery.ACTIONS | {"exec", "run_job", "run_action", "browser_fill", "browser_pages"},
                                           **({"destructiveHint": action != "create",
                                               "idempotentHint": False} if action in SIDE_EFFECTS else {})}}
         for action, description in {**DESCRIPTIONS, **personal.DESCRIPTIONS}.items()}


def validate(action, args):
    spec = schema(action)
    required = set(spec["required"])
    if action == "exec":
        # Check only scope and consent before authorization.
        required -= {"command", "inject"}
    if not isinstance(args, dict) or not args.keys() >= required:
        raise ValueError
    for key, value in args.items():
        if action == "exec" and key not in required:
            continue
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
            if action == "run_action" and any(
                    not isinstance(s, str) or len(s) > rule["items"]["maxLength"] or "\x00" in s
                    for s in value):
                raise ValueError
        elif kind == "integer":
            if type(value) is not int or not rule["minimum"] <= value <= rule["maximum"]:
                raise ValueError
        elif (not isinstance(value, str) or len(value) > rule.get("maxLength", sys.maxsize)
              or len(value) < rule.get("minLength", 0)):
            raise ValueError
        elif rule is ID and not re.fullmatch(rule["pattern"], value):
            raise ValueError
        elif rule is TARGET_ID and not re.fullmatch(rule["pattern"], value):
            raise ValueError
        elif rule is SELECTOR and (not value.strip() or not value.isprintable() or "\x00" in value):
            raise ValueError
        elif "enum" in rule and value not in rule["enum"]:
            raise ValueError
    if action in discovery.ACTIONS:
        if "collection_id" in args:
            if "organization_id" not in args or (action == "list_collections" and "query" in args):
                raise ValueError
        elif action != "list_collections" and (not args.get("query", "").strip() or args.get("trashed")):
            raise ValueError
    if action == "record_update" and not {"name", "input_ref"}.intersection(args):
        raise ValueError
    if action == "check_access" and ("item_id" in args) != (args["action"] in ITEM_ACTIONS):
        raise ValueError
    if action == "record_create" and args["record_type"] not in ("login", "sshKey") and "input_ref" not in args:
        raise ValueError
    if action in WRITES | records.IMPORTS:
        maintenance.validate_fields(action, args)


def project(snapshot, org, collection, action, target, args, allowed=None):
    match, = (c for c in snapshot.collections if (c.org, c.key) == (org, collection))
    if target in WRITES:
        projection.require_write(match.writable)
    if target in ITEM_ACTIONS or action == "search":
        # Require exclusive membership even if a future grant covers more scopes.
        visible = (i for i in snapshot.items
                   if i.org == org and i.collections == {collection}
                   and (allowed is None or i.key in allowed))
        if target in ITEM_ACTIONS:
            item, = (row for row in visible if row.key == args["item_id"])
            if target in WRITES and not item.is_login:
                raise PermissionError
            if target in WRITES:
                projection.require_write(item.writable, item=True)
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
    catalog: Optional[sources.Catalog] = None
    jobs: Optional[object] = None
    guides: Optional[dict] = None
    action_jobs: Optional[object] = None
    approval: Approval = Approval()
    personal_vault: Optional[personal.Config] = None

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
        if not self.jobs or "use_password" not in allowed:
            allowed.discard("run_job")
        if not self.action_jobs or "use_password" not in allowed:
            allowed.discard("run_action")
        if "use_password" not in allowed:
            allowed.discard("browser_fill")
            allowed.discard("browser_pages")
        else:
            allowed.add("browser_fill")
            allowed.add("browser_pages")
        for action in records.IMPORTS:
            if not self.catalog or not self.catalog.enabled(self.subject, self.grants, action):
                allowed.discard(action)
        hidden = (WRITES | records.ACTIONS) - allowed
        enabled = self.personal_vault.allowed_actions if self.personal_vault else frozenset()
        hidden |= personal.DESCRIPTIONS.keys() - enabled
        return [tool for name, tool in TOOLS.items() if name.removeprefix(PREFIX) not in hidden]

    @cached_property
    def write_lock(self):
        # One service per stdio process. Bind inside the running loop on Python 3.9.
        return asyncio.Lock()

    async def call_personal(self, action, args):
        vault = self.personal_vault
        if not vault or action not in vault.allowed_actions:
            raise PermissionError
        move = None
        if action == "personal_move_to_org":
            move = personal.Move(args)
            scope = (self.subject, args["organization_id"], args["collection_id"])
            if not any((*scope, op) in self.grants for op in
                       ("list_collections", "record_search", "record_create", "search")):
                raise PermissionError
            if vault.server_url != getattr(self.backend, "server_url", vault.server_url):
                raise PermissionError
        async with self.write_lock:
            await self.approval.require(action, args)
            if vault.approval != self.approval:
                await vault.approval.require(action, args)
            try:
                result = await self.backend.personal(vault, action, args, move)
                if move:
                    return await self.backend.verify_move(move)
                return result
            except WriteRejected:
                raise
            except (Exception, asyncio.CancelledError):
                if move and move.submitted:
                    raise maintenance.Uncertain from None
                raise

    async def call(self, name, args):
        action = name[len(PREFIX):] if isinstance(name, str) and name in TOOLS else "unknown"
        outcome = "denied"
        try:
            if not self.subject or action == "unknown":
                raise PermissionError
            validate(action, args)
            if action in personal.DESCRIPTIONS:
                result = await self.call_personal(action, args)
                outcome = "ok"
                return result
            if action in discovery.ACTIONS and "collection_id" not in args:
                request = discovery.Request(self, action, args)
                result = await self.backend.discover(request)
                outcome = "ok"
                return result
            org, collection = args["organization_id"], args["collection_id"]
            target = action if action == "exec" else args.get("action", action)
            item_id = args.get("item_id")
            if action == "browser_pages":
                has_pw = any(
                    g[:3] == (self.subject, org, collection) and g[3] == "use_password"
                    for g in self.grants
                )
                if not has_pw:
                    raise PermissionError
                cfg = browser_cdp.Config.for_port(args.get("port", 9222))
                await self.approval.require(action, args)
                result = await browser_cdp.browser_pages(cfg)
                outcome = "ok"
                return result
            auth_action = "use_password" if action == "browser_fill" else action
            allowed = self.authorize(org, collection, auth_action, item_id)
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
                        if action == "exec":
                            try:
                                if args.keys() - schema(action)["properties"].keys():
                                    raise exec_runner.InvalidArgument
                                fields = exec_runner.validate(args)
                            except exec_runner.InvalidArgument:
                                outcome = "invalid_argument"
                                return Failure.INVALID_ARGUMENT
                            await self.approval.require(action, args)
                            op = records.Operation(action, args, fields)
                            try:
                                data = await self.backend.perform(op)
                                result = await exec_runner.run(args, data)
                            except records.FieldUnavailable:
                                outcome = "field_unavailable"
                                return Failure.FIELD_UNAVAILABLE
                        elif action == "browser_fill":
                            if "totp_selector" in args:
                                self.authorize(org, collection, "use_totp", item_id)
                            cfg = browser_cdp.Config.for_port(args.get("port", 9222))
                            await self.approval.require(action, args)
                            op = records.Operation(
                                action, args, {"want_totp": "totp_selector" in args})
                            data = await self.backend.perform(op)
                            result = await browser_cdp.browser_fill(cfg, args, data)
                        elif action in {"run_job", "run_action"}:
                            self.authorize(org, collection, "use_password", item_id)
                            jobs = self.jobs if action == "run_job" else self.action_jobs
                            if not jobs:
                                raise PermissionError
                            task, program = jobs.resolve(self.subject, args)
                            op = records.Operation(action, args, task["fields"])
                            data = await self.backend.perform(op)
                            if action == "run_action":
                                result = await jobs.run_action(task, program, data, args)
                            else:
                                result = await jobs.run(task, program, data)
                        elif action in delivery.ACTIONS:
                            binding = delivery.authorize(self.consumers, self.subject, action, args)
                            op = records.Operation(action, args, binding)
                            secret = await self.backend.perform(op)
                            result = await delivery.consume(self.consumers, binding, args["ticket"], secret)
                        elif action in records.IMPORTS:
                            self.authorize(org, collection, "record_create", None)
                            self.authorize(org, collection, "login_preview", None)
                            if not self.catalog:
                                raise PermissionError
                            op = self.catalog.operation(action, args)
                            result = await self.backend.perform(op)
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
            else:
                snapshot = await self.backend.snapshot()
                result = project(snapshot, org, collection, action, target, args, allowed)
            outcome = "ok"
            return result
        except maintenance.Uncertain:
            outcome = "uncertain"
            return Failure.UNCERTAIN
        except sessions.RateLimited as exc:
            outcome = "rate_limited"
            return RetryAfter(exc.seconds) if exc.seconds else Failure.RATE_LIMITED
        except sessions.ConnectionFailed:
            outcome = "connection_failed"
            return Failure.CONNECTION_FAILED
        except sessions.LoginRejected:
            outcome = "login_rejected"
            return Failure.LOGIN_REJECTED
        except sessions.SessionTimeout:
            outcome = "session_timeout"
            return Failure.TIMEOUT
        except projection.UnknownPermissions as exc:
            outcome = "permissions_unknown"
            return Failure.ITEM_UNKNOWN if exc.args == ("item",) else Failure.COLLECTION_UNKNOWN
        except WriteRejected as exc:
            outcome = "write_rejected_cleanup_failed" if exc.cleanup_failed else "write_rejected"
            return exc.reason
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except Exception:
            return None
        finally:
            audit(action, outcome)
