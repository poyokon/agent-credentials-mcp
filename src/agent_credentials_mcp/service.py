"""Authorization and output projection shared by all tools."""
import asyncio
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .backend import Preview

PREFIX = "credentials_"
DESCRIPTIONS = {
    "status": "Verify a fresh session for one authorized collection.",
    "sync": "Synchronize an isolated session. No persistent state.",
    "list_collections": "Describe the single authorized collection by exact IDs.",
    "search": "Match public labels. Offset counts visible matches only.",
    "get_metadata": "Return public metadata for a single visible item.",
    "check_access": "Check one action in scope. Metadata requires item_id.",
}
ID = {"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"}
BASE = {"organization_id": ID, "collection_id": ID}
EXTRA = {
    "search": {"query": {"type": "string", "maxLength": 128},
               "offset": {"type": "integer", "minimum": 0, "maximum": 100000},
               "limit": {"type": "integer", "minimum": 1, "maximum": 20}},
    "get_metadata": {"item_id": ID},
    "check_access": {"action": {"type": "string", "enum": sorted(
        DESCRIPTIONS.keys() - {"check_access"})}, "item_id": ID},
}


def schema(action):
    required = list(BASE)
    if action == "get_metadata":
        required.append("item_id")
    if action == "check_access":
        required.append("action")
    return {"type": "object", "properties": {**BASE, **EXTRA.get(action, {})},
            "required": required, "additionalProperties": False}


TOOLS = {PREFIX + action: {"name": PREFIX + action, "description": description,
                           "inputSchema": schema(action),
                           "annotations": {"readOnlyHint": True, "openWorldHint": False}}
         for action, description in DESCRIPTIONS.items()}


def validate(action, args):
    spec = schema(action)
    if not isinstance(args, dict) or not args.keys() >= set(spec["required"]):
        raise ValueError
    for key, value in args.items():
        rule = spec["properties"][key]
        if rule["type"] == "integer":
            if type(value) is not int or not rule["minimum"] <= value <= rule["maximum"]:
                raise ValueError
        elif not isinstance(value, str) or len(value) > rule.get("maxLength", 64):
            raise ValueError
        elif "pattern" in rule and not re.fullmatch(rule["pattern"], value):
            raise ValueError
        elif "enum" in rule and value not in rule["enum"]:
            raise ValueError
    if action == "check_access" and ("item_id" in args) != (args["action"] == "get_metadata"):
        raise ValueError


def preview_grants():
    rows = json.loads(Path(__file__).with_name("preview-policy.json").read_bytes())
    return frozenset((row["subject"], row["organization_id"], row["collection_id"], action)
                     for row in rows for action in row["actions"] if action in DESCRIPTIONS)


def project(snapshot, org, collection, action, target, args):
    match, = (c for c in snapshot.collections if (c.org, c.key) == (org, collection))
    if target == "get_metadata" or action == "search":
        # Require exclusive membership even if a future grant covers more scopes.
        visible = (i for i in snapshot.items
                   if i.org == org and i.collections == {collection})
        if target == "get_metadata":
            item, = (row for row in visible if row.key == args["item_id"])
            if action == "get_metadata":
                result = {"item_id": item.key, "label": item.label}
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
    subject: Optional[str] = None
    grants: frozenset = frozenset()
    backend: object = field(default_factory=Preview)

    def __post_init__(self):
        object.__setattr__(self, "grants", frozenset(self.grants))

    async def call(self, name, args):
        action = name[len(PREFIX):] if isinstance(name, str) and name in TOOLS else "unknown"
        outcome = "denied"
        try:
            if not self.subject or action == "unknown":
                raise PermissionError
            validate(action, args)
            org, collection = args["organization_id"], args["collection_id"]
            target = args.get("action", action)
            for op in (action, target):
                if (self.subject, org, collection, op) not in self.grants:
                    raise PermissionError
            snapshot = await self.backend.snapshot()
            result = project(snapshot, org, collection, action, target, args)
            outcome = "ok"
            return result
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except Exception:
            return None
        finally:
            audit(action, outcome)
