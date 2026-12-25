import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_credentials_mcp import discovery, launcher
from agent_credentials_mcp.backend import MockBackend
from agent_credentials_mcp.service import Service

BLUE = ("reader", "org-a", "blue")
RED = ("reader", "org-a", "red")
OTHER = ("reader", "org-b", "blue")
LIST = ("list_collections",)
GUIDE = dict(organization_id="org-a", collection_id="blue", organization_name="org-a",
             name="Demo", placement="Development")


class Discovery(unittest.IsolatedAsyncioTestCase):
    def service(self, *grants):
        return Service("reader", grants, MockBackend(),
                       guides=discovery.parse_guides([GUIDE], launcher.identifier))

    async def test_preserve_same_names_and_exact_ids(self):
        svc = self.service(BLUE + LIST, RED + LIST, OTHER + LIST, BLUE + ("record_create",))
        scopes = (await svc.call("credentials_list_collections", {}))["collections"]
        self.assertEqual([(s["organization_id"], s["collection_id"]) for s in scopes],
                         [BLUE[1:], RED[1:], OTHER[1:]])
        self.assertTrue(scopes[0]["policy_record_create"])
        self.assertFalse(scopes[1]["policy_record_create"])
        self.assertNotIn("placement", scopes[1])
        for query, count in (("org-A", 2), ("DEM", 3), ("development", 1), ("missing", 0)):
            reply = await svc.call("credentials_list_collections", dict(query=query))
            self.assertEqual(len(reply["collections"]), count)
        org = dict(organization_id="org-b")
        self.assertEqual(await svc.call("credentials_list_collections", org), dict(collections=scopes[2:]))
        pair = dict(org, collection_id="blue")
        self.assertEqual(await svc.call("credentials_list_collections", pair),
                         dict(collections=[dict(pair, name="Demo")]))

    async def test_intersect_directory_search_and_item_permissions(self):
        svc = self.service(BLUE + LIST, BLUE + ("record_search", "two"), RED + LIST,
                           OTHER + ("record_search",), ("other", "org-b", "blue") + LIST)
        search = "credentials_record_search"
        found = await svc.call(search, dict(query="deMo", record_type="login"))
        self.assertEqual(found["total"], 1)
        self.assertEqual(found["items"][0]["item_id"], "two")
        self.assertEqual(found["items"][0]["collection_id"], "blue")
        for query in ("mail", "Restricted", "Other", "Private", "Mixed"):
            self.assertEqual((await svc.call(search, dict(query=query)))["total"], 0)
        self.assertEqual((await svc.call(search, dict(query="demo", record_type="sshKey")))["total"], 0)
        self.assertIsNone(await svc.call("credentials_search", dict(query="demo")))
        self.assertIsNone(await svc.call(search, dict(organization_id="org-b", query="Other")))
        self.assertIsNone(await self.service(BLUE + ("search",)).call("credentials_list_collections", {}))

    async def test_pagination_and_invalid_scope(self):
        svc = self.service(BLUE + LIST, BLUE + ("search",), RED + LIST, RED + ("search",),
                           BLUE + ("record_search",), BLUE + ("record_create",))
        for offset, item, next_offset in ((0, "two", 1), (1, "one", None)):
            page = await svc.call("credentials_search", dict(query="demo", offset=offset, limit=1))
            self.assertEqual((page["total"], page["items"][0]["item_id"], page["next_offset"]),
                             (2, item, next_offset))
        self.assertEqual((await svc.call("credentials_search", dict(query="Mixed")))["total"], 0)
        for action, args in (("search", {}), ("search", dict(query="  ")),
                             ("record_search", dict(query="demo", trashed=True)),
                             ("search", dict(query="demo", collection_id="blue")),
                             ("list_collections", dict(collection_id="blue")),
                             ("list_collections", dict(organization_id="org-a", collection_id="blue", query="demo")),
                             ("record_create", dict(name="Demo", record_type="sshKey"))):
            self.assertIsNone(await svc.call("credentials_" + action, args))

    def test_guidance_is_public_and_name_bound(self):
        for rows in ({}, [GUIDE, GUIDE], [dict(GUIDE, password="private")],
                     [dict(GUIDE, placement="\n")], [dict(GUIDE, collection_id="")]):
            with self.assertRaises(ValueError):
                discovery.parse_guides(rows, launcher.identifier)
        grants = [BLUE + (op,) for op in ("list_collections", "record_create", "login_preview", "login_import")]
        svc = Service("reader", grants, MockBackend(), catalog=SimpleNamespace(sources={"private": GUIDE}),
                      guides=discovery.parse_guides([GUIDE], launcher.identifier))
        plan = discovery.Request(svc, "list_collections", {})
        orgs = [dict(id="org-a", name="Renamed")]
        cols = [dict(organizationId="org-a", id="blue", name="Demo", readOnly=True)]
        row, = plan.project(orgs, cols, [])["collections"]
        self.assertTrue(row["login_import_configured"])
        self.assertEqual(row["server_write"], "denied")
        self.assertNotIn("placement", row)
        self.assertNotIn("private", str(row))
        self.assertEqual(plan.project([], cols, []), {"collections": []})
        self.assertEqual(plan.project(orgs, [], []), {"collections": []})
        with self.assertRaises(ValueError):
            plan.project(orgs, cols * 2, [])
