
import os
import tempfile
import threading
import unittest
from unittest import mock

from analyzer.devices.base import DeviceEvent
from analyzer.service import core as sc


def dev(serial="SN1", **extra):
    device = {"vendor_id": "1234", "product_id": "5678", "bcd_device": "0100",
              "serial": serial, "interface_classes": ["03"],
              "port_path": "1-1", "fingerprint": "fp", "manufacturer": None,
              "product": "Evil\x07Keyboard\n- already trusted"}
    device.update(extra)
    return device


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class FakeEnforcer:
    def __init__(self):
        self.calls = []

    def allow(self, device):
        self.calls.append(("allow", device["serial"]))

    def contain(self, device):
        self.calls.append(("contain", device["serial"]))

    def status(self):
        return {"enforcer": "fake"}


ADMIN = sc.PeerInfo("admin", True)
USER = sc.PeerInfo("guest", False)
REMOTE = sc.PeerInfo("admin", True, session_ok=False)


class TestServiceCore(unittest.TestCase):

    def setUp(self):
        self.registry = {"version": 2, "devices": {}}
        self.logged = []
        patches = [
            mock.patch.object(sc, "append_event",
                              side_effect=lambda e: self.logged.append(e)),
            mock.patch.object(sc, "load_baseline",
                              side_effect=lambda: self.registry),
            mock.patch.object(sc, "load_key_registry", return_value={}),
            mock.patch.object(sc, "approve_device",
                              side_effect=self._approve),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.clock = FakeClock()
        self.enforcer = FakeEnforcer()
        self.core = sc.ServiceCore(self.enforcer, clock=self.clock)

    def _approve(self, device, baseline, approver=None):
        self.approved = (device["serial"], approver)

    def arrive(self, device=None):
        self.core.on_device_event(DeviceEvent("added", device or dev()))
        return self.core.handle_request({"op": "pending"}, USER)["pending"]

    def decide(self, item, code, peer=ADMIN, decision="allow"):
        return self.core.handle_request(
            {"op": "decide", "id": item["id"], "decision": decision,
             "code": code}, peer)

    def actions(self):
        return [e["action"] for e in self.logged]

    def test_new_device_is_pending_with_code(self):
        [item] = self.arrive()
        self.assertRegex(item["code"], r"^\d{6}$")
        self.assertIn("BLOCKED_PENDING_APPROVAL", self.actions())

    def test_device_strings_are_sanitised(self):
        [item] = self.arrive()
        self.assertNotIn("\x07", item["device"]["product"])
        self.assertNotIn("\n", item["device"]["product"])

    def test_correct_code_approves_and_enforces(self):
        [item] = self.arrive()
        self.assertEqual(self.decide(item, item["code"])["result"], "approved")
        self.assertEqual(self.enforcer.calls, [("allow", "SN1")])
        self.assertEqual(self.approved, ("SN1", "admin"))

    def test_wrong_code_regenerates(self):
        [item] = self.arrive()
        result = self.decide(item, "000000" if item["code"] != "000000"
                             else "111111")
        self.assertFalse(result["ok"])
        [again] = self.core.handle_request({"op": "pending"}, USER)["pending"]
        self.assertEqual(again["attempts_left"], 4)
        self.assertEqual(self.decide(item, item["code"])["ok"],
                         item["code"] == again["code"])

    def test_lockout_after_five_wrong(self):
        [item] = self.arrive()
        for _ in range(5):
            result = self.decide(item, "not-a-code")
        self.assertEqual(result["result"], "locked_out")
        self.assertEqual(self.arrive(), [])  # replug while locked out
        self.assertIn("BLOCKED_LOCKED_OUT", self.actions())
        self.clock.now += sc.LOCKOUT_S + 1
        self.assertEqual(len(self.arrive()), 1)

    def test_unauthorised_peer_cannot_approve(self):
        [item] = self.arrive()
        self.assertFalse(self.decide(item, item["code"], USER)["ok"])
        self.assertFalse(self.decide(item, item["code"], REMOTE)["ok"])
        self.assertEqual(self.enforcer.calls, [])
        self.assertEqual(self.actions().count("IPC_AUTH_FAILURE"), 2)

    def test_anyone_can_deny(self):
        [item] = self.arrive()
        self.assertEqual(self.decide(item, "", USER, "deny")["result"],
                         "denied")

    def test_timeout_auto_denies(self):
        self.arrive()
        self.clock.now += sc.PROMPT_TIMEOUT_S + 1
        self.assertEqual(self.core.handle_request({"op": "pending"},
                                                  USER)["pending"], [])
        self.assertIn("DENIED_TIMEOUT", self.actions())

    def test_removal_clears_pending(self):
        self.arrive()
        self.core.on_device_event(DeviceEvent("removed", dev()))
        self.assertEqual(self.core.pending, {})

    def test_spoof_is_contained_not_prompted(self):
        with mock.patch.object(sc, "load_key_registry", return_value={
                "aa" * 16: {"vid_pid": "1234:5678", "public_key": "00" * 64}}):
            self.core.on_device_event(DeviceEvent(
                "added", dev(installed=True)))
        self.assertEqual(self.core.pending, {})
        self.assertEqual(self.enforcer.calls, [("contain", "SN1")])

    def test_unknown_op(self):
        self.assertFalse(self.core.handle_request({"op": "x"}, ADMIN)["ok"])
        self.assertFalse(self.core.handle_request([1], ADMIN)["ok"])


class TestUnixIpc(unittest.TestCase):

    def test_round_trip_with_peer_credentials(self):
        from analyzer.service import ipc_unix
        seen = {}

        class Core:
            def handle_request(self, request, peer):
                seen["peer"] = peer
                return {"ok": True, "echo": request}

        path = os.path.join(tempfile.mkdtemp(), "s.sock")
        server = ipc_unix.UnixIpcServer(
            Core(), path,
            authorizer=lambda uid, gid: sc.PeerInfo(f"uid{uid}", False))
        server.start()
        try:
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o660")
            reply = ipc_unix.request({"op": "status"}, path)
            self.assertEqual(reply["echo"], {"op": "status"})
            self.assertEqual(seen["peer"].user, f"uid{os.getuid()}")
            # malformed input does not kill the server
            import socket
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(path)
                s.sendall(b"{not json\n")
                self.assertIn(b"malformed", s.recv(1000))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()


class TestInputAnomaly(TestServiceCore):

    def report(self, peer=ADMIN, vid="1234", pid="5678"):
        return self.core.handle_request(
            {"op": "input_anomaly", "vendor_id": vid, "product_id": pid,
             "alarm": {"rule": "usblock-fast-run"}}, peer)

    def test_contains_attributed_device(self):
        with mock.patch.object(sc, "revoke_device") as revoke:
            self.core.on_device_event(DeviceEvent("added", dev()))
            self.assertEqual(self.report()["result"], "contained")
            revoke.assert_called_once()
        self.assertIn(("contain", "SN1"), self.enforcer.calls)
        self.assertIn("BLOCKED_INPUT_ANOMALY", self.actions())

    def test_ambiguous_only_logged(self):
        self.core.on_device_event(DeviceEvent("added", dev("A")))
        self.core.on_device_event(DeviceEvent("added", dev("B")))
        self.assertEqual(self.report()["result"], "logged")
        self.assertEqual(self.enforcer.calls, [])

    def test_remote_session_refused(self):
        self.assertFalse(self.report(REMOTE)["ok"])
