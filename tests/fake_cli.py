"""Copied to the test's private directory under each executable name."""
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
    "logout": ["logout"],
}
if (root / "ring").exists():
    commands["keychain"].append(str(root / "ring"))


def record(event):
    with (root / "events").open("a") as stream:
        stream.write(json.dumps([home.name, event, os.getpid()]) + "\n")


def check():
    assert home.parent == root / "sessions"
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    assert args == commands[stage] and mark not in str(sys.argv)
    assert os.environ["PATH"] == "/usr/bin:/bin"
    for key in ("HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR"):
        assert os.environ[key] == str(home)
    # Python and macOS can add locale keys even to an empty environment.
    assert not os.environ.keys() - {"HOME", "TMPDIR", "BITWARDENCLI_APPDATA_DIR", "PATH",
                                    "LC_CTYPE", "__CF_USER_TEXT_ENCODING",
                                    "BW_SESSION", "BW_RO_PASSWORD"}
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
record(stage)
if fault == stage:
    print(mark)
    sys.exit(3)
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
elif stage == "list-collections":
    print(json.dumps([dict(id="blue", name="Demo", organizationId="org-a", extra=mark)]))
elif stage == "list-items":
    if fault == "malformed":
        print(mark)
        sys.exit()
    base = dict(organizationId="org-a", collectionIds=["blue"], name="hidden")
    uris = ["https://user:" + mark + "@Host.invalid:443/path?" + mark + "#" + mark,
            "https://host.invalid:443/other", "http://a.invalid", "https://[::1]:123/q",
            "https://bad.invalid:wrong/" + mark, "https://bad%2F" + mark, mark]
    print(json.dumps([
        dict(base, id="personal", organizationId=None),
        dict(base, id="mixed", collectionIds=["blue", "red"]),
        dict(base, id="none", collectionIds=[]),
        dict(base, id="deleted", deletedDate=mark),
        dict(base, id="foreign", organizationId="org-b"),
        dict(base, id="red", collectionIds=["red"]),
        dict(base, id="one", name="Demo mail", collectionIds=["blue", "blue"],
             login=dict(password=mark, totp=mark, username=mark, uris=[dict(uri=u) for u in uris]),
             notes=mark, fields=[dict(name="flag", value=mark)], attachments=[dict(data=mark)],
             card=dict(number=mark), identity=dict(name=mark), sshKey=dict(privateKey=mark)),
        dict(base, id="two", name="Demo build"),
    ]))
