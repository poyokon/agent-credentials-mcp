"""Copied to the test's private directory under each executable name."""
import base64
import json
import os
import signal
import stat
import sys
import time
from pathlib import Path

binary = Path(__file__)
root = binary.parent
home = Path.cwd()
fault = (root / "fault").read_text()
store = root / "synthetic.json"
if fault.startswith("verify-") and (root / "submitted").exists():
    fault = fault.removeprefix("verify-")
omit_flags = fault.startswith("omit-flags")
if omit_flags:
    fault = fault.removeprefix("omit-flags").removeprefix("-")
args = sys.argv[1:]
mark = "FAKE-SECRET-MARKER"
account = "reader@vault.invalid"
server = "https://vault.invalid"
stage = "keychain" if binary.name == "security" else args[0]
if stage == "list":
    stage = "-".join(args[:2])
if stage == "status" and (home / "synced").exists():
    stage = "post"
commands = {
    "config": ["config", "server", server],
    "keychain": ["find-generic-password", "-s", "fixture", "-a", "reader", "-w"],
    "login": ["login", account, "--passwordenv", "BW_RO_PASSWORD", "--raw"],
    "status": ["status"], "post": ["status"], "sync": ["sync"],
    "list-items": ["list", "items"], "list-collections": ["list", "collections"],
    "list-organizations": ["list", "organizations"],
    "logout": ["logout"],
    "create": ["create", "item"],
    "edit": ["edit", "item", args[-1]],
    "delete": ["delete", "item", args[-1]],
}
if args == ["list", "items", "--trash"]:
    commands["list-items"].append("--trash")
commands["restore"] = ["restore", "item", args[-1]]
commands["list-folders"] = ["list", "folders"]
if args[:2] == ["create", "attachment"]:
    commands["create"] = ["create", "attachment", "--file", str(home / "upload.bin"),
                          "--itemid", args[-1]]
if args[:2] == ["edit", "item-collections"]:
    commands["edit"] = ["edit", "item-collections", args[2], "--organizationid", "org-a"]
commands["get"] = ["get", "attachment", "file1", "--itemid", args[-2] if len(args)>1 else "", "--raw"]
if args == ["sync", "--force"]:
    commands["sync"].append("--force")
if (root / "ring").exists():
    commands["keychain"].append(str(root / "ring"))


def record(event):
    with (root / "events").open("a") as stream:
        stream.write(json.dumps([home.name, event, os.getpid()]) + "\n")


def check():
    assert home.parent == root / "sessions"
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    assert args == commands[stage] and mark not in str(sys.argv)
    if stage in ("edit", "delete"):
        assert not args[-1].startswith("-")
    if stage in ("create", "edit", "delete", "restore"):
        assert (home / "forced").exists()
    assert os.environ["PATH"] == "/usr/bin:/bin"
    for key in ("HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR"):
        assert os.environ[key] == str(home)
    # Python and macOS can add locale keys even to an empty environment.
    assert not os.environ.keys() - {"HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR", "PATH",
                                    "LC_CTYPE", "__CF_USER_TEXT_ENCODING",
                                    "BW_SESSION", "BW_RO_PASSWORD", "BW_RESPONSE"}
    if "BW_RESPONSE" in os.environ:
        assert os.environ["BW_RESPONSE"] == "true" and stage in ("create", "edit", "delete", "restore")
    assert os.getenv("BW_RO_PASSWORD") == (mark + "-pw" if stage == "login" else None)
    if stage == "logout":
        assert os.getenv("BW_SESSION") in (None, mark + "-session")
    elif stage in ("config", "keychain", "login"):
        assert "BW_SESSION" not in os.environ
    else:
        assert os.environ["BW_SESSION"] == mark + "-session"


try:
    check()
except Exception:
    record("invalid")
    sys.exit(5)

print(mark, file=sys.stderr)
if fault == "hang-" + stage:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    record(stage)
    time.sleep(30)
    sys.exit(4)
record("force" if args == ["sync", "--force"] else stage)
if fault == "rate-" + stage:
    prefix = "Syncing failed: " if stage == "sync" else ""
    print(prefix + "Rate limit exceeded. Try again later.", file=sys.stderr)
    sys.exit(1)
if stage == "login" and fault in ("bad-password", "network-error", "ambiguous-rate"):
    print({"bad-password": "Invalid username or password.",
           "network-error": "request " + mark + " failed: getaddrinfo ENOTFOUND",
           "ambiguous-rate": mark + " 429 too many requests"}[fault], file=sys.stderr)
    sys.exit(1)
if fault == stage or (fault == "deny-with-logout-error" and stage == "logout"):
    print(mark)
    sys.exit(3)
if stage == "login" and fault == "deny-login":
    print(json.dumps(dict(success=False, message="No rights to modify the collection")))
    sys.exit(1)
if stage == "keychain":
    print(mark + "-pw")
elif stage == "login":
    print(mark + "-session")
elif stage in ("status", "post"):
    print(json.dumps({
        "userEmail": mark if fault == stage + "-account" else account,
        "serverUrl": mark if fault == stage + "-server" else server,
        "lastSync": " " if fault == "stale" else "fixture-time",
        "status": "locked" if fault == "locked" else "unlocked",
    }))
elif stage == "sync":
    (home / "synced").touch()
    if "--force" in args:
        (home / "forced").touch()
elif stage == "list-organizations":
    print(json.dumps([dict(id="org-a", name="Team", key=mark), dict(id="org-b", name=mark)]))
elif stage == "list-collections":
    scope = dict(id="blue", name="Demo", organizationId="org-a", extra=mark,
                 readOnly=fault == "readOnly", hidePasswords=fault == "hidePasswords")
    if fault in ("missing-readOnly", "missing-hidePasswords"):
        del scope[fault.split("-")[1]]
    if fault == "invalid-flags":
        scope.update(readOnly=0, hidePasswords="false")
    if omit_flags:
        del scope["readOnly"], scope["hidePasswords"]
    count = {"ambiguous": 2, "absent": 0}.get(fault, 1)
    other = dict(scope, id="green")
    if fault == "missing-destination":
        del other["readOnly"]
    if fault == "readonly-destination":
        other["readOnly"] = True
    print(json.dumps([scope] * count + [other]))
elif stage == "list-folders":
    print(json.dumps([dict(id="fixture-folder")]))
elif stage == "get":
    sys.stdout.buffer.write((root / "fixture-file").read_bytes())
elif stage == "list-items":
    if fault == "malformed":
        print(mark)
        sys.exit()
    base = dict(organizationId="org-a", collectionIds=["blue"], name="hidden",
                revisionDate="2026-01-01T00:00:00Z")
    uris = ["https://user:" + mark + "@Host.invalid:443/path?" + mark + "#" + mark,
            "https://host.invalid:443/other", "http://a.invalid", "https://[::1]:123/q",
            "https://bad.invalid:wrong/" + mark, "https://bad%2F" + mark, mark]
    rows = [
        dict(base, id="personal", organizationId=None),
        dict(base, id="mixed", collectionIds=["blue", "red"]),
        dict(base, id="none", collectionIds=[]),
        dict(base, id="deleted", deletedDate=mark),
        dict(base, id="foreign", organizationId="org-b"),
        dict(base, id="red", collectionIds=["red"]),
        dict(base, id="one", type=1, name="Demo mail", collectionIds=["blue", "blue"],
             login=dict(password=mark, totp=mark, username=mark, uris=[dict(uri=u) for u in uris]),
             notes=mark, fields=[dict(name="flag", value=mark)], attachments=[dict(data=mark)],
             card=dict(number=mark), identity=dict(name=mark), sshKey=dict(privateKey=mark)),
        dict(base, id="two", type=2, secureNote={"type":0}, name="Demo build"),
    ]
    if store.exists():
        rows = json.loads(store.read_text())
    for item in rows:
        item.setdefault("edit", True)
        item.setdefault("viewPassword", True)
        if fault in ("missing-edit", "missing-viewPassword"):
            del item[fault.split("-")[1]]
        if omit_flags:
            del item["edit"], item["viewPassword"]
        if fault in ("no-edit", "no-view"):
            item["edit" if fault == "no-edit" else "viewPassword"] = False
        if fault == "invalid-item":
            item["viewPassword"] = None
        if item["id"] == "one" and fault == "redacted":
            item["login"].update(password=None, totp=None)
        if item["id"] == "one" and fault == "redacted-field":
            item["fields"] = [dict(name="private", type=1, value=None)]
    if fault == "missing-type":
        rows[-2].pop("type", None)
    if (home / "forced").exists():
        (home / "rows").write_text(json.dumps(rows))
    print(json.dumps([r for r in rows if bool(r.get("deletedDate")) == ("--trash" in args)]))
elif stage in ("create", "edit", "delete", "restore"):
    if fault.startswith("deny-"):
        reason = {"deny-collection": "No rights to modify the collection",
                  "deny-with-logout-error": "No rights to modify the collection",
                  "deny-item": "You do not have permission to edit this item",
                  "deny-unknown": mark + " No rights to modify the collection",
                  "deny-ambiguous": "No rights to modify the collection"}[fault]
        reply = dict(success=False, message=reason)
        if fault == "deny-ambiguous":
            reply["data"] = dict(id=mark)
        print(json.dumps(reply))
        sys.exit(1)
    rows = json.loads((home / "rows").read_text())
    if stage in ("delete", "restore") or args[1] != "item":
        key = args[2] if args[1] == "item-collections" else args[-1]
        row, = (r for r in rows if r["id"] == key)
        if args[1] == "item-collections":
            row["collectionIds"] = json.loads(base64.b64decode(sys.stdin.buffer.read()))
        elif args[1] == "attachment":
            (root / "fixture-file").write_bytes(Path(args[3]).read_bytes())
            row["attachments"].append(dict(id="file1", fileName="upload.bin"))
        else:
            row["deletedDate"] = "trashed" if stage == "delete" else None
        row["revisionDate"] = str(time.time_ns())
    else:
        row = json.loads(base64.b64decode(sys.stdin.buffer.read().strip(), validate=True))
        if stage == "create":
            row["id"] = "new-" + str(len(rows))
            row.setdefault("fields", [])
            row.setdefault("attachments", [])
            rows.append(row)
        else:
            assert row["id"] == args[-1]
            index, = (i for i, r in enumerate(rows) if r["id"] == row["id"])
            rows[index] = row
        if row.get("notes") == "":
            row["notes"] = None
        row["revisionDate"] = str(time.time_ns())
        if not os.getenv("BW_RESPONSE"):
            print(json.dumps(row))
    if os.getenv("BW_RESPONSE"):
        print(json.dumps(dict(success=True, data=row)))
    (root / "submitted").touch()
    if fault == "drop-data":
        row["card"].pop("code")
    if fault == "wrong-value":
        row["login"]["password"] = "wrong"
    if fault == "wrong-version":
        row["revisionDate"] = "unexpected"
    if fault == "wrong-scope":
        row["collectionIds"].append("red")
    if fault != "lost":
        store.write_text(json.dumps(rows))
