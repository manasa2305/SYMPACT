
import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from analyzer.baseline import approve_device, check_device
from analyzer.service import core as sc
from analyzer.service.client import prompt_text
from analyzer.shield import engine as st
from analyzer.shield import identity, simulate
from analyzer.shield.buffer import DOWN, REPEAT, UP, InputBuffer, KeyEvent
from analyzer.shield.controller import Shield
from analyzer.shield.incidents import build_incidents, unclean_stop
from analyzer.shield.policy import Policy, PolicyError, PolicyStore
from analyzer.shield.signals import Signals


def dev(serial="SN1", port="1-1", classes=("03",), vendor="1234", **extra):
    return {"vendor_id": vendor, "product_id": "5678", "bcd_device": "0100",
            "serial": serial, "interface_classes": list(classes),
            "port_path": port, "fingerprint": "fp", "product": "Keyboard",
            "structure_hash": "s1", **extra}


class Rig:
    """The real controller with a recorded sink, log and registry."""

    def __init__(self, known=(), **data):
        self.registry = {"version": 2, "devices": {}}
        for device in known:
            approve_device(device, self.registry, path=os.devnull)
        self.out, self.logged = [], []
        self.approved, self.revoked, self.blocked = [], [], []
        self.t = 1000.0
        store = SimpleNamespace(policy=Policy(data), reload=lambda: None)
        self.shield = Shield(
            store, lambda key, value: self.out.append((key, value)),
            lambda action, **f: self.logged.append(dict(f, action=action)),
            lambda: self.registry, approve=self.approved.append,
            revoke=self.revoked.append,
            block=lambda d: self.blocked.append(d) or True)

    def attach(self, device=None, name="kb", **context):
        self.shield.attach(name, device or dev(), self.t, **context)
        return self.state(name)

    def state(self, name="kb"):
        return self.shield.engine.keyboards[name].state

    def rule(self, name="kb"):
        return self.shield.engine.keyboards[name].rule

    def tap(self, *keys, name="kb", gap=150.0, hold=20.0):
        for key in keys:
            self.shield.key(name, f"KEY_{key}", DOWN, self.t)
            self.shield.key(name, f"KEY_{key}", UP, self.t + hold)
            self.t += gap

    def chord(self, *keys, name="kb"):
        for key in keys:
            self.shield.key(name, f"KEY_{key}", DOWN, self.t)
            self.t += 30
        for key in reversed(keys):
            self.shield.key(name, f"KEY_{key}", UP, self.t)
            self.t += 30

    def wait(self, ms):
        self.t += ms
        self.shield.tick(self.t)

    def code(self, name="kb"):
        return self.shield.verifier.prompts[name].code

    def typed(self):
        return [key[4:] for key, value in self.out if value == DOWN]


def rules(**settings):
    return {"rules": settings}


class TestArrivalRules(unittest.TestCase):

    def test_known_keyboard_is_allowed(self):
        rig = Rig(known=[dev()])
        self.assertEqual(rig.attach(), st.APPROVED)
        rig.tap("A", "B")
        self.assertEqual(rig.typed(), ["A", "B"])

    def test_r01_unexpected_device_type(self):
        rig = Rig()
        self.assertEqual(rig.attach(dev(classes=("03", "08"))), st.BLOCKED)
        self.assertEqual(rig.rule(), "R01")
        self.assertEqual(rig.logged[-1]["observed"], ["08"])

    def test_r01_spares_an_approved_composite_device(self):
        device = dev(classes=("03", "08"))
        self.assertEqual(Rig(known=[device]).attach(device), st.APPROVED)

    def test_r02_only_when_the_lock_state_is_known(self):
        self.assertEqual(Rig().attach(locked=True), st.BLOCKED)
        self.assertEqual(Rig().attach(locked=None), st.GATED)
        self.assertEqual(Rig(known=[dev()]).attach(locked=True), st.APPROVED)

    def test_r03_unknown(self):
        rig = Rig()
        self.assertEqual((rig.attach(), rig.rule()), (st.GATED, "R03"))

    def test_r04_names_what_changed(self):
        rig = Rig(known=[dev()])
        self.assertEqual(rig.attach(dev(port="1-9", structure_hash="s2")),
                         st.GATED)
        self.assertEqual(rig.logged[-1]["observed"],
                         ["port_path", "structure_hash"])

    def test_r04_can_ignore_a_field(self):
        rig = Rig(known=[dev()], **rules(R04={"fields": ["serial"]}))
        self.assertEqual(rig.attach(dev(port="1-9")), st.APPROVED)

    def test_r05_duplicate(self):
        rig = Rig(known=[dev()])
        self.assertEqual(rig.attach(others=[dev(port="1-2")]), st.GATED)
        self.assertEqual(rig.rule(), "R05")

    def test_most_severe_rule_wins(self):
        rig = Rig()
        rig.attach(dev(classes=("03", "08")), locked=True)
        self.assertEqual((rig.state(), rig.rule()), (st.BLOCKED, "R01"))

    def test_r11_blocks_the_port_for_a_time_only(self):
        rig = Rig(**rules(R11={"count": 2, "window_ms": 5000,
                               "block_ms": 10000}))
        for name in ("a", "b"):
            rig.attach(name=name)
            rig.shield.detach(name, rig.t)
            rig.t += 100
        self.assertEqual(rig.attach(name="c"), st.BLOCKED)
        self.assertEqual(rig.rule("c"), "R11")
        self.assertEqual(rig.attach(dev(port="1-2"), name="other"), st.GATED)
        rig.shield.detach("c", rig.t)
        rig.t += 10000
        self.assertEqual(rig.attach(name="d"), st.GATED)


class TestGate(unittest.TestCase):

    def test_nothing_typed_before_approval_is_ever_delivered(self):
        rig = Rig()
        rig.attach()
        rig.tap("A", "B", *rig.code())
        self.assertEqual(rig.state(), st.APPROVED)
        self.assertEqual(rig.out, [])
        rig.tap("C")
        self.assertEqual(rig.out, [("KEY_C", DOWN), ("KEY_C", UP)])
        self.assertEqual(rig.approved, [dev()])

    def test_keypad_digits_work(self):
        rig = Rig()
        rig.attach()
        rig.tap(*[f"KP{d}" for d in rig.code()])
        self.assertEqual(rig.state(), st.APPROVED)

    def test_wrong_code_changes_it_and_five_block(self):
        codes = [f"{n}" * 6 for n in range(1, 6)]
        with mock.patch("analyzer.shield.verify.new_code", side_effect=codes):
            rig = Rig()
            rig.attach()
            for code in codes:
                self.assertEqual((rig.state(), rig.code()), (st.GATED, code))
                rig.tap(*"000000")
        self.assertEqual(rig.state(), st.BLOCKED)
        self.assertEqual(rig.logged[-1]["reason"], "too many wrong codes")
        self.assertEqual((rig.out, rig.approved), ([], []))

    def test_other_keys_restart_the_code(self):
        rig = Rig()
        rig.attach()
        code = rig.code()
        rig.tap(*code[:3], "SPACE", *code[3:])
        self.assertEqual(rig.state(), st.GATED)

    def test_timeout_blocks(self):
        rig = Rig()
        rig.attach()
        rig.wait(59999)
        self.assertEqual(rig.state(), st.GATED)
        rig.wait(1)
        self.assertEqual(rig.state(), st.BLOCKED)
        self.assertEqual(rig.logged[-1]["reason"], "no answer in time")

    def test_full_queue_discards_and_blocks(self):
        rig = Rig(limits={"queue_events": 10})
        rig.attach()
        rig.tap(*"ABCDEFGH")
        self.assertEqual(rig.state(), st.BLOCKED)
        self.assertEqual(rig.logged[-1]["reason"], "input queue is full")
        self.assertEqual(rig.out, [])

    def test_trusted_keyboard_confirms_after_the_guard_time(self):
        rig = Rig()
        rig.attach()
        rig.shield.trusted_key("builtin", "KEY_F12", rig.t + 100)
        self.assertEqual(rig.state(), st.GATED)
        rig.shield.trusted_key("builtin", "KEY_A", rig.t + 600)
        self.assertEqual(rig.state(), st.GATED)
        rig.shield.trusted_key("builtin", "KEY_F12", rig.t + 600)
        self.assertEqual(rig.state(), st.APPROVED)

    def test_confirm_key_is_ignored_when_two_devices_ask(self):
        rig = Rig()
        rig.attach(name="a")
        rig.attach(dev("SN2", "1-2"), name="b")
        rig.shield.trusted_key("builtin", "KEY_F12", rig.t + 1000)
        self.assertEqual((rig.state("a"), rig.state("b")),
                         (st.GATED, st.GATED))


class TestInputRules(unittest.TestCase):

    def test_r07_blocks_and_revokes(self):
        rig = Rig(known=[dev()])
        rig.attach()
        rig.tap(*"ABCDEF", gap=5, hold=2)
        self.assertEqual(rig.typed(), ["A", "B"])
        self.assertEqual((rig.state(), rig.rule()), (st.BLOCKED, "R07"))
        self.assertEqual(rig.revoked, [dev()])
        self.assertEqual(rig.blocked, [dev()])
        record = next(r for r in rig.logged if r["action"] == "BLOCKED_SHIELD")
        self.assertEqual((record["observed"], record["limit"],
                          record["capability"]), (5.0, 20, "L1"))

    def test_auto_repeat_is_not_typing(self):
        rig = Rig(known=[dev()])
        rig.attach()
        rig.shield.key("kb", "KEY_A", DOWN, rig.t)
        for i in range(50):
            rig.shield.key("kb", "KEY_A", REPEAT, rig.t + i * 5)
        self.assertEqual(rig.state(), st.APPROVED)
        self.assertEqual(len(rig.out), 51)

    def test_r08_regular_typing_is_held_and_released_in_order(self):
        rig = Rig(known=[dev()],
                  **rules(R08={"variation": 0.05, "window": 4}))
        rig.attach()
        rig.tap(*"ABCDEFG", gap=100)
        self.assertEqual((rig.state(), rig.rule()), (st.STEP_UP, "R08"))
        self.assertEqual(rig.typed(), list("ABCD"))
        rig.shield.trusted_key("builtin", "KEY_F12", rig.t + 1000)
        self.assertEqual(rig.typed(), list("ABCDEFG"))
        self.assertEqual(rig.state(), st.APPROVED)

    def test_r09_recent_chord(self):
        rig = Rig(known=[dev()], **rules(R09={"age_ms": 60000}))
        rig.attach()
        rig.chord("LEFTMETA", "R")
        self.assertEqual((rig.state(), rig.rule()), (st.STEP_UP, "R09"))
        self.assertNotIn("R", rig.typed())
        # Nothing may stay stuck down while the user decides.
        self.assertEqual(rig.out, [("KEY_LEFTMETA", DOWN),
                                   ("KEY_LEFTMETA", UP)])
        rig.shield.trusted_key("builtin", "KEY_F12", rig.t + 1000)
        self.assertEqual(rig.out[2:], [
            ("KEY_LEFTMETA", DOWN), ("KEY_R", DOWN), ("KEY_R", UP),
            ("KEY_LEFTMETA", UP)])

    def test_r09_old_keyboard_is_not_asked(self):
        rig = Rig(known=[dev()], **rules(R09={"age_ms": 1000}))
        rig.attach()
        rig.wait(2000)
        rig.chord("LEFTMETA", "R")
        self.assertEqual(rig.state(), st.APPROVED)

    def test_chord_split_across_two_keyboards(self):
        second = dev("SN2", "1-2")
        rig = Rig(known=[dev(), second], **rules(R09={"age_ms": 60000}))
        rig.attach(name="a")
        rig.attach(second, name="b")
        rig.shield.key("a", "KEY_LEFTMETA", DOWN, rig.t)
        rig.shield.key("b", "KEY_R", DOWN, rig.t + 50)
        self.assertEqual(rig.state("b"), st.STEP_UP)

    def test_r10_chord_after_idle(self):
        rig = Rig(known=[dev()], **rules(R10={"idle_ms": 60000}))
        rig.attach()
        rig.tap("A")
        rig.chord("LEFTMETA", "R")
        self.assertEqual(rig.state(), st.APPROVED)
        rig.wait(61000)
        rig.chord("LEFTMETA", "R")
        self.assertEqual((rig.state(), rig.rule()), (st.STEP_UP, "R10"))

    def test_r10_not_when_another_keyboard_was_used(self):
        rig = Rig(known=[dev()], **rules(R10={"idle_ms": 60000}))
        rig.attach()
        for _ in range(3):
            rig.wait(30000)
            rig.shield.note_input(rig.t)
        rig.chord("LEFTMETA", "R")
        self.assertEqual(rig.state(), st.APPROVED)

    def test_r12_catches_pairs_that_r07_misses(self):
        rig = Rig(known=[dev()],
                  **rules(R12={"reference_ms": 60, "limit": 3}))
        rig.attach()
        for _ in range(20):
            if rig.state() != st.APPROVED:
                break
            rig.tap("A", "B", "C", gap=21, hold=5)
        self.assertEqual((rig.state(), rig.rule()), (st.STEP_UP, "R12"))

    def test_requester_cannot_confirm_itself(self):
        device = dev()
        rig = Rig(known=[device], trusted_keyboards=["1234:5678:sn=SN1"],
                  **rules(R09={"age_ms": 60000}))
        rig.attach()
        rig.chord("LEFTMETA", "R")
        rig.wait(1000)
        rig.tap("F12")
        self.assertEqual(rig.state(), st.STEP_UP)

    def test_changed_copy_of_a_trusted_keyboard_cannot_confirm(self):
        rig = Rig(known=[dev()], trusted_keyboards=["1234:5678:sn=SN1"])
        rig.attach(dev(port="1-7"), name="copy")
        rig.tap(*rig.code("copy"), name="copy")
        self.assertEqual(rig.state("copy"), st.APPROVED)
        rig.attach(dev("SN9", "1-2", vendor="9999"), name="new")
        rig.wait(1000)
        rig.tap("F12", name="copy")
        self.assertEqual(rig.state("new"), st.GATED)

    def test_payload_behind_a_held_chord_is_blocked(self):
        rig = Rig(known=[dev()], **rules(R09={"age_ms": 60000}))
        rig.attach()
        rig.chord("LEFTMETA", "R")
        rig.tap(*"CMD", gap=5, hold=2)
        self.assertEqual((rig.state(), rig.rule()), (st.BLOCKED, "R07"))
        self.assertEqual(rig.typed(), ["LEFTMETA"])


class TestDelay(unittest.TestCase):

    def policy(self, delay, clear=None):
        return rules(R06={"devices": ["*"], "delay_ms": delay,
                          "clear_after_keys": clear})

    def test_keys_arrive_late(self):
        rig = Rig(known=[dev()], **self.policy(100))
        self.assertEqual(rig.attach(), st.PROBATION)
        rig.shield.key("kb", "KEY_A", DOWN, rig.t)
        rig.wait(99)
        self.assertEqual(rig.out, [])
        rig.wait(1)
        self.assertEqual(rig.out, [("KEY_A", DOWN)])

    def test_budget_of_two_intervals_stops_everything(self):
        # H3: R07 needs 3 keys, so it decides (3 - 1) * 5 ms after the first.
        for delay, delivered in ((0, 2), (4, 2), (6, 1), (11, 0)):
            rig = Rig(known=[dev()], **self.policy(delay))
            rig.attach()
            for i in range(20):
                rig.shield.tick(rig.t)
                rig.tap(f"F{i % 9 + 1}", gap=5, hold=1)
            rig.wait(1000)
            self.assertEqual(len(rig.typed()), delivered, delay)

    def test_probation_ends_without_reordering(self):
        rig = Rig(known=[dev()], **self.policy(500, clear=3))
        rig.attach()
        rig.tap("A", "B", "C", "D")
        self.assertEqual(rig.state(), st.APPROVED)
        rig.wait(1000)
        self.assertEqual(rig.typed(), list("ABCD"))

    def test_chord_on_probation_needs_no_age(self):
        rig = Rig(known=[dev()], **self.policy(100))
        rig.attach()
        rig.chord("LEFTMETA", "R")
        self.assertEqual((rig.state(), rig.rule()), (st.STEP_UP, "R09"))


class TestBuffer(unittest.TestCase):

    def test_discard_lets_go_of_delivered_keys(self):
        out = []
        buffer = InputBuffer(lambda k, v: out.append((k, v)), 10, 1000)
        buffer.passthrough()
        buffer.push(KeyEvent("KEY_LEFTSHIFT", DOWN, 0))
        buffer.pump(0)
        buffer.discard()
        self.assertEqual(out, [("KEY_LEFTSHIFT", DOWN), ("KEY_LEFTSHIFT", UP)])
        buffer.push(KeyEvent("KEY_LEFTSHIFT", UP, 1))
        buffer.pump(1)
        self.assertEqual(len(out), 2)

    def test_release_can_be_paced(self):
        out = []
        buffer = InputBuffer(lambda k, v: out.append((k, v)), 10, 1000)
        for i, key in enumerate("AB"):
            buffer.push(KeyEvent(key, DOWN, i))
        buffer.release(100, interval_ms=50)
        buffer.push(KeyEvent("C", DOWN, 110))
        buffer.pump(110)
        self.assertEqual([k for k, _ in out], ["A"])
        buffer.pump(150)
        self.assertEqual([k for k, _ in out], ["A", "B", "C"])


class TestPolicy(unittest.TestCase):

    def test_unmeasured_rules_are_reported_not_guessed(self):
        self.assertEqual(Policy().uncalibrated(),
                         ["R06", "R08", "R10", "R11", "R12"])

    def test_bad_values_are_refused(self):
        for data in ({"nope": 1}, rules(R99={}), rules(R07={"keys": 1}),
                     rules(R07={"keys": True}), rules(R07={"keys": 2.5}),
                     rules(R08={"variation": float("nan")}),
                     rules(R04={"fields": ["colour"]}),
                     {"chords": ["HYPER+X"]}, {"chords": "META+R"},
                     {"limits": {"prompt_timeout_ms": None}},
                     {"rules": []}, {"confirm_key": 5}):
            with self.assertRaises(PolicyError, msg=data):
                Policy(data)

    def test_store_keeps_the_last_valid_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            store = PolicyStore(path)
            self.assertIsNone(store.reload())

            def write(text, mode=0o600):
                with open(path, "w", encoding="utf-8") as file:
                    file.write(text)
                os.chmod(path, mode)
                return store.reload()

            self.assertTrue(write('{"version": "one"}')["ok"])
            good = store.policy.hash
            self.assertIsNone(store.reload())
            self.assertFalse(write("{broken")["ok"])
            self.assertFalse(write("[1, 2]")["ok"])
            if os.name == "posix":
                self.assertFalse(write('{"version": "evil"}', 0o666)["ok"])
            os.unlink(path)
            self.assertFalse(store.reload()["ok"])
            self.assertEqual(store.policy.hash, good)


class TestIdentity(unittest.TestCase):

    KEYBOARD = bytes.fromhex(
        "12010002000000082706010000000102030109022200010108a0320904000001"
        "03010100092111010001223f0007058103080a07")

    def test_reads_sysfs(self):
        with tempfile.TemporaryDirectory() as folder:
            port = os.path.join(folder, "1-2")
            os.mkdir(port)
            for name, text in (("idVendor", "0627\n"), ("idProduct", "0001\n"),
                               ("bcdDevice", "0000\n"),
                               ("product", "Keyboard\n")):
                with open(os.path.join(port, name), "w") as file:
                    file.write(text)
            with open(os.path.join(port, "descriptors"), "wb") as file:
                file.write(self.KEYBOARD)
            device = identity.read_sysfs_device("1-2", folder)
        self.assertEqual(device["interface_classes"], ["03"])
        self.assertEqual(device["vendor_id"], "0627")
        self.assertIsNone(device["serial"])

    def test_malformed_descriptors_do_not_hang_or_crash(self):
        for raw in (b"", b"\x00\x04", b"\x09\x04\x00", b"\x01\x04" * 9,
                    self.KEYBOARD[:-3], os.urandom(200)):
            identity.interface_classes(raw)

    def test_structure_is_only_compared_when_both_are_known(self):
        registry = {"version": 2, "devices": {}}
        approve_device(dev(), registry, path=os.devnull)
        self.assertEqual(check_device(dev(structure_hash=None), registry)
                         ["status"], "TRUSTED")
        self.assertEqual(check_device(dev(structure_hash="other"), registry)
                         ["reasons"], ["USB descriptors changed."])


class TestLogAndReplay(unittest.TestCase):

    def session(self):
        rig = Rig(known=[dev()], **rules(R09={"age_ms": 60000}))
        rig.attach()
        rig.tap(*"SECRET")
        rig.chord("LEFTMETA", "R")
        rig.wait(1000)
        rig.shield.trusted_key("builtin", "KEY_F12", rig.t)
        rig.shield.detach("kb", rig.t)
        return rig

    def test_same_events_give_the_same_decisions(self):
        self.assertEqual(self.session().logged, self.session().logged)

    def test_records_explain_themselves_and_hold_no_keys(self):
        rig = self.session()
        for record in rig.logged:
            json.dumps(record)
            self.assertEqual(record["policy_hash"], rig.shield.policy.hash)
            for field in ("rule", "observed", "limit", "reason", "keys",
                          "capability", "identity_verdict"):
                self.assertIn(field, record)
        text = json.dumps(rig.logged)
        for key in "SECRT":
            self.assertNotIn(f"KEY_{key}", text)

    def test_incident_groups_one_connection(self):
        [incident] = build_incidents(
            [{"action": "SERVICE_STARTED"}, *self.session().logged])
        self.assertEqual([e["action"] for e in incident["events"]],
                         ["SHIELD_ALLOWED", "SHIELD_STEP_UP",
                          "SHIELD_ALLOWED", "SHIELD_REMOVED"])
        self.assertEqual(incident["outcome"], "approved")

    def test_unclean_stop(self):
        start = {"action": "SHIELD_STARTED", "timestamp": "1"}
        stop = {"action": "SHIELD_STOPPED", "timestamp": "2"}
        self.assertIsNone(unclean_stop([]))
        self.assertIsNone(unclean_stop([start, stop]))
        self.assertEqual(unclean_stop([start, stop, start]), "1")

    def test_summary_has_no_key_names(self):
        signals = Signals(0)
        for i in range(5):
            signals.press("KEY_Q", i * 100)
            signals.release("KEY_Q", i * 100 + 30)
        self.assertEqual(signals.summary(), {
            "presses": 5, "first_key_ms": 0, "mean_interval_ms": 100,
            "mean_hold_ms": 30, "overlaps": 0, "longest_burst": 5})


class TestSimulation(unittest.TestCase):

    def result(self, defence, scenario):
        return simulate.run(simulate.DEFENCES[defence],
                            *simulate.SCENARIOS[scenario])

    def test_design_checks(self):
        clone, slow = "A04 clone, original absent", "A04 clone, slow 80 ms"
        sent = len(simulate.PAYLOAD)
        for scenario in simulate.SCENARIOS:
            self.assertEqual(self.result("N0 none", scenario)[0], sent)
        # DC1: an identity list lets a perfect copy through.
        self.assertEqual(self.result("identity list", clone)[0], sent)
        # DC2: timing alone misses input slower than its threshold.
        self.assertEqual(self.result("timing only", slow)[0], sent)
        # H2: deciding after delivery leaks; H3: a long enough delay does not.
        self.assertEqual(self.result("timing only", clone)[0], 2)
        self.assertEqual(self.result("delay 25 ms", clone)[0], 0)
        self.assertEqual(self.result("gate", "A01 types at once, 5 ms")[0], 0)

    def test_person_is_not_stopped(self):
        for defence in simulate.DEFENCES:
            count, sent, *_ = self.result(defence,
                                          "Person on trusted keyboard")
            self.assertEqual(count, sent, defence)


class FakeShield:
    def __init__(self, device):
        self.posted = []
        self.device = device

    def post(self, *command):
        self.posted.append(command)

    def view(self):
        return {"keyboards": [], "prompts": [{
            "instance": "1-1/x", "kind": "gate", "rule": "R03",
            "code": "123456", "confirm_key": "KEY_F12",
            "device": self.device, "expires_in": 30}]}


class TestServiceIntegration(unittest.TestCase):

    def setUp(self):
        self.registry = {"version": 2, "devices": {}}
        for name, value in (("append_event", lambda e: None),
                            ("load_baseline", lambda: self.registry),
                            ("load_key_registry", lambda: {}),
                            ("approve_device", lambda d, b, approver=None:
                                self.approved.append((d, approver)))):
            patch = mock.patch.object(sc, name, side_effect=value)
            patch.start()
            self.addCleanup(patch.stop)
        self.approved = []
        self.core = sc.ServiceCore()
        self.device = dev(product="Evil\x07\nKeyboard")
        self.core.shield = FakeShield(self.device)

    def pending(self, peer):
        return self.core.handle_request({"op": "pending"}, peer)

    def test_one_question_and_the_code_only_for_approvers(self):
        self.core.on_device_event(sc.DeviceEvent("added", self.device))
        self.assertEqual(len(self.core.pending), 1)
        reply = self.pending(sc.PeerInfo("admin", True))
        self.assertEqual(reply["pending"], [])
        [prompt] = reply["shield_prompts"]
        self.assertEqual(prompt["code"], "123456")
        self.assertEqual(prompt["device"]["product"], "EvilKeyboard")
        self.assertIn("type 123456 on it", prompt_text(prompt))
        [prompt] = self.pending(sc.PeerInfo("guest", False))["shield_prompts"]
        self.assertIsNone(prompt["code"])
        self.assertNotIn("123456", prompt_text(prompt))

    def test_shield_approval_clears_the_service_question(self):
        self.core.on_device_event(sc.DeviceEvent("added", self.device))
        self.core.shield_approved(self.device)
        self.assertEqual(self.core.pending, {})
        self.assertEqual(self.approved, [(self.device, "hid-shield")])

    def test_agent_decision_reaches_the_shield(self):
        self.core.on_device_event(sc.DeviceEvent("added", self.device))
        [item] = self.core.pending.values()
        self.core.handle_request(
            {"op": "decide", "id": item["id"], "decision": "allow",
             "code": item["code"]}, sc.PeerInfo("admin", True))
        self.assertEqual(self.core.shield.posted[-1][:2], ("confirm", "1-1"))

    def test_incidents_need_an_approver(self):
        reply = self.core.handle_request({"op": "incidents"},
                                         sc.PeerInfo("guest", False))
        self.assertFalse(reply["ok"])


if __name__ == "__main__":
    unittest.main()
