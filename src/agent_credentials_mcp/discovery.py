"""Project an authorized directory or search in a single fresh read session."""
from . import projection, records

ACTIONS = frozenset({"list_collections", "search", "record_search"})


def parse_guides(rows, identifier):
    """Bind public placement advice to exact identities and expected display names."""
    if not isinstance(rows, list):
        raise ValueError
    guides = {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() != {
                "organization_id", "collection_id", "organization_name", "name", "placement"}:
            raise ValueError
        pair = identifier(row["organization_id"]), identifier(row["collection_id"])
        if pair in guides:
            raise ValueError
        fields = tuple(row[k] for k in ("organization_name", "name", "placement"))
        if any(not isinstance(v, str) or not v.strip() or not v.isprintable() or len(v) > 256
               for v in fields):
            raise ValueError
        guides[pair] = fields
    return guides


def scope_order(entry):
    return (entry["organization_name"].casefold(), entry["name"].casefold(),
            entry["organization_id"], entry["collection_id"])


class Request:
    def __init__(self, service, action, args):
        self.action = action
        self.search = action != "list_collections"
        self.args = args
        self.query = args.get("query", "").strip().casefold()
        self.guides = service.guides or {}
        self.allowed = {}
        self.flags = {}
        bound = {(spec["organization_id"], spec["collection_id"])
                 for spec in service.catalog.sources.values()} if service.catalog else set()
        for grant in service.grants:
            if len(grant) != 4 or grant[0] != service.subject or grant[3] != "list_collections":
                continue
            pair = grant[1:3]
            if args.get("organization_id", pair[0]) != pair[0]:
                continue
            try:
                self.allowed[pair] = service.authorize(*pair, action, None)
            except PermissionError:
                continue
            if not self.search:
                try:
                    service.authorize(*pair, "record_search", None)
                    searchable = True
                except PermissionError:
                    searchable = False
                actions = {g[3] for g in service.grants if len(g) == 4 and g[:3] == grant[:3]}
                self.flags[pair] = dict(
                    policy_record_search=searchable, policy_record_create="record_create" in actions,
                    login_import_configured=pair in bound and
                    {"record_create", "login_preview", "login_import"} <= actions)
        if not self.allowed:
            raise PermissionError

    def project(self, organizations, collections, rows):
        if not all(isinstance(values, list) for values in (organizations, collections, rows)):
            raise ValueError
        wanted = {org for org, _ in self.allowed}
        names = {}
        for org in organizations:
            key = org.get("id")
            if key in wanted:
                if key in names:
                    raise ValueError
                names[key] = projection.public_text(org["name"])
        scopes = {}
        for collection in collections:
            org, key = pair = collection.get("organizationId"), collection.get("id")
            if org not in names or pair not in self.allowed:
                continue
            if pair in scopes:
                raise ValueError
            name = projection.public_text(collection["name"])
            entry = dict(organization_id=org, organization_name=names[org],
                         collection_id=key, name=name)
            if not self.search:
                guide = self.guides.get(pair)
                if guide and guide[:2] == (names[org], name):
                    entry["placement"] = guide[2]
                access = projection.collection_access(collection)
                entry.update(self.flags[pair], server_write={
                    True: "allowed", False: "denied", None: "unknown"}[access])
            scopes[pair] = entry
        if self.search:
            return self._search(scopes, rows)
        return {"collections": sorted(
            (s for s in scopes.values() if self.query in
             "／".join((s["organization_name"], s["name"], s.get("placement", ""))).casefold()),
            key=scope_order)}

    def _search(self, scopes, rows):
        hits = []
        for row in rows:
            ids = row.get("collectionIds")
            if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
                continue
            pair = row.get("organizationId"), ids[0]
            if pair not in scopes or not projection.exclusive(row, scopes[pair]):
                continue
            allowed = self.allowed[pair]
            if allowed is not None and row.get("id") not in allowed:
                continue
            if self.query not in projection.public_text(row["name"]).casefold():
                continue
            if self.action == "record_search":
                code = row.get("type")
                if type(code) is not int or code not in records.TYPES.values():
                    continue
                if "record_type" in self.args and code != records.TYPES[self.args["record_type"]]:
                    continue
                hit = records.summary(row)
            else:
                hit = dict(item_id=projection.public_text(row["id"]), label=row["name"])
            hits.append(dict(scopes[pair], **hit))
        hits.sort(key=lambda hit: (scope_order(hit), hit["label"].casefold(), hit["item_id"]))
        start = self.args.get("offset", 0)
        end = start + self.args.get("limit", 10)
        return dict(items=hits[start:end], total=len(hits), next_offset=end if end < len(hits) else None)
