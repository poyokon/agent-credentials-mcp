import asyncio
import json
import signal
import subprocess
import sys
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

if __package__:
    from . import test_controlled as controlled
else:
    import test_controlled as controlled

from agent_credentials_mcp import sessions
from agent_credentials_mcp.launcher import load

wire = controlled.wire
VERSION = dict(item_id="one", expected_revision_date="2026-01-01T00:00:00Z")


class SessionTests(controlled.CliHarness):
    def setUp(self):
        super().setUp()
        self.gate = self.root / "budget"
        self.gate.mkdir(mode=0o700)
        self.opts = dict(directory=str(self.gate))
        self.config["session_policy"] = self.opts
        self.row["actions"].extend(("record_search", "record_detail", "update"))
        self.policy.write_text(json.dumps([self.row]))

    @contextmanager
    def running(self):
        self.start()
        try:
            yield
        finally:
            self.close()

    def ok(self, action, **kwargs):
        reply = self.call("credentials_" + action, **kwargs)
        self.assertFalse(reply["isError"], reply)
        return json.loads(reply["content"][0]["text"])

    def failure(self, action, error, **kwargs):
        reply = self.call("credentials_" + action, **kwargs)
        self.assertTrue(reply["isError"])
        self.assertEqual(reply["content"], [dict(type="text", text=error)])
        if error == "RateLimited":
            self.assertGreater(reply["_meta"]["retryAfterSeconds"], 0)

    def test_reuse_fresh_scope_and_eof(self):
        with self.running():
            self.assertTrue(self.ok("sync")["synced"])
            self.assertTrue(self.ok("status")["synced"])
            self.assertEqual(self.ok("record_search", query="mail")["total"], 1)
            self.assertIn("password", self.ok("record_detail", item_id="one")["present"])
            self.assertFalse(self.rpc("tools/call", dict(name="credentials_list_collections",
                                                         arguments={}))["result"]["isError"])
            self.assertEqual(self.call("credentials_status", collection_id="red"), self.denied())
            self.assertEqual(self.stages().count("force"), 5)
            self.assertEqual(self.stages().count("list-items"), 4)
            self.assertEqual(self.stages().count("login"), 1)
            self.assertEqual(self.stages().count("post"), 9)
            self.assertNotIn("logout", self.stages())
            self.assertEqual(len(list(self.sessions.iterdir())), 1)
            self.fault.write_text("absent")
            self.failure("record_detail", "Unavailable", item_id="one")
            self.assertFalse(list(self.sessions.iterdir()))
            self.fault.write_text("")
            self.ok("sync")
        self.assertEqual(self.stages().count("login"), 2)
        self.assertEqual(self.stages().count("logout"), 2)

    def test_concurrent_calls_are_serial_and_do_not_cache_data(self):
        with self.running():
            for i in range(3):
                self.send("tools/call", dict(name="credentials_status", arguments=wire.BASE), 20+i)
            replies = [self.receive(self.proc.stdout) for _ in range(3)]
            self.assertEqual({r["id"] for r in replies}, {20, 21, 22})
            self.assertTrue(all(not r["result"]["isError"] for r in replies))
            self.assertEqual(self.stages().count("force"), 3)
            self.assertEqual(self.stages().count("login"), 1)
            self.assertEqual(len({name for name, _, _ in self.events()}), 1)
            self.fault.write_text("sync")
            self.failure("status", "Unavailable")
            self.assertFalse(list(self.sessions.iterdir()))

    def test_idle_logout_and_shutdown(self):
        self.opts["idle_seconds"] = 1
        with self.running():
            self.ok("status")
            end = time.monotonic() + 3
            while list(self.sessions.iterdir()):
                self.assertLess(time.monotonic(), end)
                time.sleep(0.02)
            self.ok("status")
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(timeout=4)
        self.assertEqual(self.stages().count("login"), 2)
        self.assertEqual(self.stages().count("logout"), 2)
        self.assertEqual(len({name for name, _, _ in self.events()}), 2)

    def test_timeout_on_reused_profile_drops_it(self):
        self.config["timeout"] = 1.5
        with self.running():
            self.ok("status")
            self.fault.write_text("hang-sync")
            self.failure("sync", "SessionTimeout")
            self.assertFalse(list(self.sessions.iterdir()))
            self.fault.write_text("")
            self.ok("sync")
        self.assertEqual(self.stages().count("login"), 2)
        self.assertEqual(self.stages().count("logout"), 2)

    def test_missing_second_slot_stops_write_before_submission(self):
        self.opts["burst"] = 2
        with self.running():
            self.ok("status")
            before = self.events()
            self.failure("update", "RateLimited", name="Changed", **VERSION)
            self.assertEqual(self.events(), before)
            self.ok("status")
        self.assertEqual(self.stages().count("login"), 1)

    def test_session_with_different_identity_is_never_reused(self):
        with self.running():
            self.ok("sync")
            self.fault.write_text("post-account")
            self.failure("record_search", "Unavailable", query="Demo")
            self.assertFalse(list(self.sessions.iterdir()))
            self.assertEqual(self.stages().count("force"), 1)
            self.assertEqual(self.stages().count("list-items"), 1)

    def test_rate_limit_propagates_without_relogin(self):
        self.fault.write_text("rate-login")
        with self.running():
            self.failure("sync", "RateLimited")
            self.assertFalse(list(self.sessions.iterdir()))
        self.fault.write_text("")
        with self.running():
            self.failure("record_detail", "RateLimited", item_id="one")
        self.assertEqual(self.stages().count("login"), 1)
        self.assertEqual(self.stages().count("keychain"), 1)
        self.assertNotIn("force", self.stages())
        state, = self.gate.iterdir()
        self.assertEqual(state.stat().st_mode & 0o777, 0o600)
        stamp, tokens = json.loads(state.read_text())
        self.assertIsInstance(stamp, int)
        self.assertEqual(tokens, 0)

    def test_explicit_errors_and_untrusted_text(self):
        with self.running():
            for fault, expected in [("bad-password", "LoginRejected"), ("network-error", "ConnectionFailed"),
                                    ("ambiguous-rate", "Unavailable"), ("deny-login", "Unavailable")]:
                self.fault.write_text(fault)
                self.failure("sync", expected)
            self.fault.write_text("")
            self.ok("status")
            self.fault.write_text("rate-sync")
            self.failure("status", "RateLimited")
            self.assertFalse(list(self.sessions.iterdir()))

    def test_budget_cooldown_leaves_an_existing_session_available(self):
        with self.running():
            self.ok("status")
            asyncio.run(sessions.Policy(**self.opts).reserve(0))
            self.ok("sync")
            self.assertEqual(self.stages().count("login"), 1)
            self.assertEqual(self.stages().count("force"), 2)
        with self.running():
            self.failure("sync", "RateLimited")
        self.assertEqual(self.stages().count("login"), 1)

    def test_write_and_readback_use_distinct_profiles(self):
        self.opts["burst"] = 3
        with self.running():
            self.ok("status")
            self.assertEqual(self.ok("update", name="Updated", **VERSION)["status"], "updated")
            self.assertEqual(self.ok("record_search", query="Updated")["total"], 1)
            self.failure("update", "RateLimited", name="Again", **VERSION)
            self.assertEqual(self.stages().count("edit"), 1)
            self.assertEqual(self.stages().count("force"), 4)
            self.assertEqual(len({home for home, event, _ in self.events() if event == "login"}), 3)
        self.assertEqual(self.stages().count("logout"), 3)

    def test_readback_throttled_after_submission_is_uncertain(self):
        self.fault.write_text("verify-rate-login")
        with self.running():
            self.failure("update", "Uncertain", name="Updated", **VERSION)
            self.failure("sync", "RateLimited")
        self.assertEqual(self.stages().count("login"), 2)
        self.assertEqual(self.stages().count("edit"), 1)

    def test_invalidated_reused_session_and_cancellation(self):
        with self.running():
            self.ok("status")
            self.fault.write_text("locked")
            self.failure("sync", "Unavailable")
            self.assertEqual(self.stages().count("force"), 1)
            self.fault.write_text("")
            self.ok("status")
            self.fault.write_text("hang-sync")
            self.send("tools/call", dict(name="credentials_sync", arguments=wire.BASE), 8)
            end = time.monotonic() + 3
            while "sync" not in self.stages():
                self.assertLess(time.monotonic(), end)
                time.sleep(0.02)
            for _ in range(2):
                self.send("notifications/cancelled", {"requestId": 8}, None)
        self.assertEqual(self.stages().count("logout"), 2)

    def test_invalid_session_policy_and_unsafe_file(self):
        for changes in [dict(burst=True), dict(burst=1), dict(burst=11), dict(login_interval=0),
                        dict(idle_seconds=301), dict(directory=str(self.sessions)), dict(other=True)]:
            self.path.write_text(json.dumps(dict(self.config, session_policy=dict(self.opts, **changes))))
            with self.assertRaises(ValueError):
                load(str(self.path))
        (self.gate / "login-budget.json").symlink_to(self.sentinel)
        with self.running():
            self.failure("sync", "Unavailable")
        self.assertFalse(self.events())

    def test_refill_and_atomic_reservations(self):
        policy = sessions.Policy(**self.opts, burst=2)
        with patch("agent_credentials_mcp.sessions.time.time", return_value=100) as clock:
            asyncio.run(policy.reserve(2))
            clock.return_value = 159
            with self.assertRaises(sessions.RateLimited) as exc:
                asyncio.run(policy.reserve(1))
            self.assertEqual(exc.exception.seconds, 1)
            clock.return_value = 160
            asyncio.run(policy.reserve(1))
            with self.assertRaises(sessions.RateLimited):
                asyncio.run(policy.reserve(2))

    def test_two_processes_share_only_the_budget(self):
        program = """import asyncio,sys
sys.path.insert(0, sys.argv[1])
from agent_credentials_mcp.sessions import Policy, RateLimited
sys.stdin.read(1)
try:
    asyncio.run(Policy(sys.argv[2], burst=2).reserve(2))
except RateLimited:
    sys.exit(3)
"""
        workers = [subprocess.Popen([sys.executable, "-IB", "-c", program,
                                     str(wire.ROOT/"src"), str(self.gate)],
                                    stdin=subprocess.PIPE) for _ in range(2)]
        for p in workers:
            p.stdin.write(b"x")
            p.stdin.close()
        self.assertEqual(sorted(p.wait(timeout=4) for p in workers), [0, 3])
