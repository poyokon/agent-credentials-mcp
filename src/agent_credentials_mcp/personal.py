"""Separate personal vault capabilities, never organization policy actions."""
from dataclasses import dataclass
from typing import Optional

from . import projection, records
from .approval import Approval

DESCRIPTIONS = {
    "personal_list": "List public personal metadata only after explicit user approval.",
    "personal_move_to_org": "Move one active personal item to one authorized collection after "
                            "explicit user approval. Never retry an uncertain move.",
}


@dataclass(frozen=True, repr=False)
class Config:
    account: str
    server_url: str
    allowed_actions: frozenset
    approval: Approval
    password_selector: Optional[tuple]
    prompt_command: Optional[str]
    osascript_bin: Optional[str]
    client_id_selector: Optional[tuple]
    client_secret_selector: Optional[tuple]


def active(row):
    return (row.get("organizationId") in (None, "")
            and row.get("collectionIds") in (None, [])
            and row.get("deletedDate") in (None, ""))


def listing(rows, folders, args):
    names = {f["id"]: projection.public_text(f["name"]) for f in folders if f.get("id")}
    query = args.get("query", "").strip().casefold()
    hits = []
    for row in rows:
        if not active(row):
            continue
        info = records.summary(row)
        del info["trashed"]
        kind = info["record_type"]
        if "record_type" in args and args["record_type"] != kind:
            continue
        folder = names.get(row.get("folderId"))
        if query and query not in info["label"].casefold() and query not in (folder or "").casefold():
            continue
        login = row["login"] if kind == "login" else {}
        hits.append(dict(info, folder=folder, has_username=bool(login.get("username")),
                         has_password=bool(login.get("password")), has_totp=bool(login.get("totp")),
                         has_notes=bool(row.get("notes")), uri_hosts=projection.hosts(login.get("uris"))))
    hits.sort(key=lambda item: (item["label"].casefold(), item["item_id"]))
    start = args.get("offset", 0)
    end = start + args.get("limit", 20)
    return dict(items=hits[start:end], total=len(hits), next_offset=end if end < len(hits) else None)


class Move:
    """Only the personal adapter submits. The agent adapter runs execute as a read."""

    def __init__(self, args):
        self.args = args
        self.submitted = False
        self.source = None
        for field in ("item_id", "organization_id", "collection_id"):
            records.identifier(args[field])

    def prepare(self, rows):
        row, = (r for r in rows if r["id"] == self.args["item_id"])
        if not active(row):
            raise PermissionError
        self.source = records.summary(row)
        return row

    def mark_submitted(self):
        self.submitted = True

    def check_collection(self, collections):
        matches = [c for c in collections if c["id"] == self.args["collection_id"]
                   and c.get("organizationId") == self.args["organization_id"]]
        if len(matches) != 1:
            raise PermissionError

    async def execute(self, env, binary, rows):
        row, = (r for r in rows if r["id"] == self.args["item_id"])
        if not projection.exclusive(row, self.args):
            raise PermissionError
        info = records.summary(row)
        if any(info[k] != self.source[k] for k in ("label", "record_type")):
            raise PermissionError
        return dict(status="moved", agent_verified=True, item_id=info["item_id"],
                    label=info["label"], revision_date=info["revision_date"],
                    organization_id=self.args["organization_id"],
                    collection_id=self.args["collection_id"])
