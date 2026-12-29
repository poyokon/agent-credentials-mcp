"""Per-call consent. Only validated identifiers and operation flags cross this boundary."""
import asyncio
import os
import json
from dataclasses import dataclass
from tempfile import TemporaryDirectory

DIALOG = """
on run argv
    set dialogResult to display dialog (item 1 of argv) with title "Credentials MCP" buttons {"Cancel", "Allow"} default button "Cancel" cancel button "Cancel" giving up after (item 2 of argv as integer)
    if gave up of dialogResult then error number -128
    return button returned of dialogResult
end run
"""


@dataclass(frozen=True)
class Approval:
    mode: str = "explicit_confirm"
    binary: str = ""
    timeout: float = 30

    async def require(self, action, args):
        from .bitwarden import run

        if args.get("confirmed") is not True:
            raise PermissionError
        if self.mode == "explicit_confirm":
            return
        summary = {k: args[k] for k in ("organization_id", "collection_id", "item_id", "target_id")
                   if k in args}
        summary["action"] = action
        if action == "exec":
            inject = args["inject"]
            summary.update(command=os.path.basename(args["command"][0]),
                           env=sorted(inject.get("env", {})), files=sorted(inject.get("files", {})),
                           stdin="stdin" in inject)
        if action.startswith("browser_"):
            summary.update(host="127.0.0.1", port=args.get("port", 9222))
        if action == "browser_fill":
            summary.update(submit="submit_selector" in args or args.get("submit_enter", False),
                           totp="totp_selector" in args)
        message = json.dumps(summary, indent=2)
        with TemporaryDirectory(prefix="credential-approval-") as home:
            env = dict(HOME=home, TMPDIR=home, PATH="/usr/bin:/bin")
            if self.mode == "command":
                await asyncio.wait_for(run(env, self.binary, payload=message.encode(), capture=False),
                                       self.timeout)
            elif self.mode == "macos_dialog":
                answer = await asyncio.wait_for(run(
                    env, self.binary, "-e", DIALOG, message, str(max(1, int(self.timeout))),
                    output_limit=64), self.timeout)
                if answer not in (b"Allow", b"Allow\n"):
                    raise PermissionError
            else:
                raise PermissionError
