
import http.client
import json
import threading
import unittest
from unittest import mock

from analyzer.service import core as sc
from analyzer.service.protocol import MAX_MESSAGE, encode
from analyzer.shield.dashboard import demo
from analyzer.shield.dashboard.server import DashboardServer
from analyzer.shield.dashboard.source import ServiceSource


class FakeSource:
    demo = None

    def state(self):
        return {"mode": "service", "connected": False, "error": "x"}

    def audit(self):
        return {"ok": True, "result": {"ok": True, "entries": 3}}


class ServerCase(unittest.TestCase):

    def start(self, source):
        self.server = DashboardServer(source)
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def ask(self, path, method="GET", body=None, key=True, **headers):
        headers = {k.replace("_", "-"): v for k, v in headers.items()}
        if key:
            headers.setdefault("Authorization", f"Bearer {self.server.key}")
        connection = http.client.HTTPConnection("127.0.0.1", self.port,
                                                timeout=5)
        self.addCleanup(connection.close)
        connection.request(method, path, body, headers)
        reply = connection.getresponse()
        return reply, reply.read()


class TestServer(ServerCase):

    def setUp(self):
        self.start(FakeSource())

    def test_listens_on_this_computer_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_data_needs_the_key(self):
        for path in ("/api/state", "/api/audit", "/nothing"):
            self.assertEqual(self.ask(path, key=False)[0].status, 401, path)
            self.assertEqual(
                self.ask(path, Authorization="Bearer é")[0].status, 401)
        reply, body = self.ask("/api/state")
        self.assertEqual((reply.status, json.loads(body)["error"]),
                         (200, "x"))

    def test_other_sites_are_refused_even_with_the_key(self):
        for headers in ({"Host": "evil.example"},
                        {"Host": f"evil.example:{self.port}"},
                        {"Origin": "http://evil.example"},
                        {"Origin": "null"}):
            for path in ("/", "/api/state"):
                self.assertEqual(self.ask(path, **headers)[0].status, 403)

    def test_page_holds_no_key_and_forbids_foreign_content(self):
        for path in ("/", "/app.js", "/style.css"):
            reply, body = self.ask(path, key=False)
            self.assertEqual(reply.status, 200)
            self.assertNotIn(self.server.key.encode(), body)
            policy = reply.headers["Content-Security-Policy"]
            self.assertIn("default-src 'none'", policy)
            self.assertNotIn("unsafe", policy)
            self.assertEqual(reply.headers["Cache-Control"], "no-store")
        self.assertNotIn(b"innerHTML", self.ask("/app.js", key=False)[1])

    def test_no_other_files(self):
        for path in ("/../server.py", "/%2e%2e/server.py", "/index.html",
                     "//etc/passwd"):
            self.assertEqual(self.ask(path)[0].status, 404, path)

    def test_view_only_with_the_service(self):
        self.assertEqual(
            self.ask("/api/demo", "POST", '{"do": "reset"}')[0].status, 404)
        for method in ("PUT", "DELETE"):
            self.assertEqual(self.ask("/api/state", method)[0].status, 501)

    def test_a_new_key_every_start(self):
        old = self.server.key
        self.start(FakeSource())
        self.assertNotEqual(old, self.server.key)


class TestServiceSource(unittest.TestCase):

    def make(self, replies):
        self.sent, self.now = [], 0.0

        def send(message):
            self.sent.append(message["op"])
            reply = replies[message["op"]]
            if isinstance(reply, Exception):
                raise reply
            return reply
        return ServiceSource(send=send, clock=lambda: self.now)

    def replies(self):
        return {
            "status": {"ok": True, "shield": {"keyboards": [
                {"instance": "a", "state": "gated", "rule": "R03"}]}},
            "pending": {"ok": True, "shield_prompts": [{"code": "111111"}],
                        "pending": [{"id": "p", "code": "222222"}]},
            "incidents": {"ok": True, "incidents": []},
            "verify_audit": {"ok": True, "result": {"ok": True}}}

    def test_never_sends_an_op_that_changes_anything(self):
        source = self.make(self.replies())
        source.state()
        source.audit()
        self.assertEqual(set(self.sent), {"status", "pending", "incidents",
                                          "verify_audit"})

    def test_codes_that_work_over_ipc_stay_out_of_the_page(self):
        state = self.make(self.replies()).state()
        self.assertNotIn("222222", json.dumps(state))
        self.assertEqual(state["prompts"][0]["code"], "111111")

    def test_history_is_read_again_when_something_changed(self):
        replies = self.replies()
        source = self.make(replies)
        source.state()
        source.state()  # cached
        self.assertEqual(self.sent.count("status"), 1)
        self.now = 1
        source.state()
        self.assertEqual(self.sent.count("incidents"), 1)
        replies["status"]["shield"]["keyboards"][0]["state"] = "approved"
        self.now = 2
        source.state()
        self.assertEqual(self.sent.count("incidents"), 2)
        self.now = 12
        source.state()
        self.assertEqual(self.sent.count("incidents"), 3)

    def test_says_why_it_cannot_connect(self):
        for error, text in ((FileNotFoundError(), "not running"),
                            (PermissionError(), "sympact-approvers"),
                            (TimeoutError("slow"), "slow")):
            state = self.make({"status": error}).state()
            self.assertFalse(state["connected"])
            self.assertIn(text, state["error"])


class TestDemo(ServerCase):

    def setUp(self):
        self.t = 100.0
        self.source = demo.DemoSource(clock=lambda: self.t, run=False)

    def do(self, do, wait=0.0, **more):
        self.source.demo({"do": do, **more})
        self.t += wait
        return self.source.state()

    def board(self, state):
        return state["shield"]["keyboards"][-1]

    def type(self, instance, text):
        for char in text:
            self.source.demo({"do": "keys", "instance": instance, "keys": [
                [f"KEY_{char}", 1, self.t * 1000],
                [f"KEY_{char}", 0, self.t * 1000 + 40]]})
            self.t += 0.15
        return self.source.state()

    def test_attack_is_held_and_thrown_away(self):
        state = self.do("plug", 2, kind="injector")
        self.assertEqual(self.board(state)["state"], "gated")
        self.assertEqual(self.board(state)["waiting"], len(demo.PAYLOAD))
        self.assertEqual(state["text"], "")
        self.t += 60
        state = self.source.state()
        self.assertEqual((self.board(state)["state"], state["text"]),
                         ("blocked", ""))

    def test_code_typed_in_the_browser_approves(self):
        state = self.do("plug", 1, kind="unknown")
        instance = self.board(state)["instance"]
        self.type(instance, "AB" + state["prompts"][0]["code"])
        self.assertEqual(self.type(instance, "OK")["text"], "ok")

    def test_other_outcomes(self):
        for kind, wait, expected, text in (
                ("copy_fast", 2, "blocked", "si"),
                ("copy_slow", 5, "approved", demo.PAYLOAD.lower()),
                ("storage", 2, "blocked", "")):
            self.do("reset")
            state = self.do("plug", wait, kind=kind)
            self.assertEqual((self.board(state)["state"], state["text"]),
                             (expected, text), kind)

    def test_shortcut_needs_the_built_in_keyboard(self):
        state = self.do("plug", 1, kind="known")
        instance = self.board(state)["instance"]
        state = self.do("chord", 1, instance=instance)
        self.assertEqual(self.board(state)["rule"], "R09")
        self.assertNotIn("r", state["text"])
        self.assertEqual(self.board(self.do("confirm"))["state"], "approved")

    def test_touches_no_real_file(self):
        with mock.patch("analyzer.audit_log.append_event") as append, \
                mock.patch("analyzer.baseline.save_baseline") as save:
            self.do("plug", 1, kind="known")
            self.do("plug", 2, kind="copy_fast")
        append.assert_not_called()
        for call in save.call_args_list:
            self.assertEqual(call.args[1], demo.os.devnull)
        self.assertFalse(self.source.audit()["ok"])

    def test_bad_requests_are_refused(self):
        self.start(self.source)
        self.do("plug", kind="known")
        for body in ("", "x", "[]", "{}", '{"do": "_reset"}', '{"do": []}',
                     '{"do": "plug", "kind": "nope"}',
                     '{"do": "keys", "instance": "a", "keys": [["KEY_A", 1, '
                     'NaN]]}',
                     '{"do": "keys", "instance": "a", "keys": [["rm", 1, 1]]}',
                     json.dumps({"do": "x" * 20000})):
            self.assertEqual(self.ask("/api/demo", "POST", body)[0].status,
                             400, body[:60])
        self.assertEqual(self.ask("/api/demo", "POST", '{"do": "reset"}',
                                  key=False)[0].status, 401)
        self.assertEqual(
            self.ask("/api/demo", "POST", '{"do": "reset"}')[0].status, 200)


class TestServiceOps(unittest.TestCase):

    def setUp(self):
        self.core = sc.ServiceCore()
        self.admin = sc.PeerInfo("admin", True)
        self.guest = sc.PeerInfo("guest", False)

    def test_only_approvers_can_check_the_log(self):
        with mock.patch("analyzer.audit_log.verify_log",
                        return_value={"ok": False, "line": 4}) as verify:
            reply = self.core.handle_request({"op": "verify_audit"},
                                             self.guest)
            self.assertFalse(reply["ok"])
            verify.assert_not_called()
            reply = self.core.handle_request({"op": "verify_audit"},
                                             self.admin)
        self.assertEqual(reply, {"ok": True,
                                 "result": {"ok": False, "line": 4}})

    def test_long_history_still_fits_in_one_message(self):
        records = [{"action": "SHIELD_GATED", "instance": f"1-1/{i}",
                    "serial": "\u4e00" * 126, "state": "gated",
                    "reason": "r" * 200, "timestamp": "t"}
                   for i in range(30) for _ in range(12)]
        with mock.patch("analyzer.shield.incidents.read_log",
                        return_value=records):
            reply = self.core.handle_request({"op": "incidents"}, self.admin)
        self.assertLessEqual(len(encode(reply)), MAX_MESSAGE)
        self.assertEqual(reply["incidents"][-1]["instance"], "1-1/29")

    def test_device_names_are_cleaned_in_the_status(self):
        self.core.shield = mock.Mock(view=lambda: {
            "prompts": [], "keyboards": [{"product": "Evil\x07\nName"}]})
        status = self.core.handle_request({"op": "status"}, self.guest)
        self.assertEqual(status["shield"]["keyboards"][0]["product"],
                         "EvilName")


if __name__ == "__main__":
    unittest.main()
