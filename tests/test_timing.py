
import random
import unittest

from analyzer.timing.detector import KeystrokeDetector


def press(detector, source, times, keys=None):
    alarms = []
    keys = keys or [f"k{i % 26}" for i in range(len(times))]
    for key, t in zip(keys, times):
        alarm = detector.feed(source, key, True, t)
        detector.feed(source, key, False, t + 1)
        if alarm:
            alarms.append(alarm)
    return alarms


class TestDetector(unittest.TestCase):

    def test_injection_speed_trips_usblock_rule(self):
        d = KeystrokeDetector()
        alarms = press(d, "ducky", [0, 8, 16, 24, 32])
        self.assertEqual(len(alarms), 1)
        self.assertEqual(alarms[0].rule, "usblock-fast-run")
        self.assertEqual(alarms[0].keys, 3)

    def test_human_typing_does_not_trip(self):
        rng = random.Random(1)
        t, times = 0, []
        for _ in range(2000):
            t += rng.uniform(60, 400)  # 2.5-16 keys/s
            times.append(t)
        self.assertEqual(press(KeystrokeDetector(), "kbd", times), [])

    def test_two_fast_keys_are_fine(self):
        # A rolled bigram can be under 20 ms; two in a row is not enough.
        self.assertEqual(press(KeystrokeDetector(), "kbd",
                               [0, 15, 200, 212, 400]), [])

    def test_auto_repeat_ignored(self):
        d = KeystrokeDetector()
        for i in range(50):
            self.assertIsNone(d.feed("kbd", "a", True, i * 5))

    def test_burst_rule_with_jitter(self):
        # 12 ms average with jitter, so no 3-in-a-row under 20 ms is
        # guaranteed; 15 keys in <= 150 ms still trips.
        d = KeystrokeDetector(fast_ms=5)
        times = [i * 10 for i in range(15)]
        alarms = press(d, "jittered", times)
        self.assertEqual([a.rule for a in alarms], ["burst"])

    def test_sources_are_separate(self):
        d = KeystrokeDetector()
        press(d, "a", [0, 100, 200])
        alarms = press(d, "b", [0, 5, 10])
        self.assertEqual(alarms[0].source, "b")

    def test_alarm_once_per_source(self):
        d = KeystrokeDetector()
        self.assertEqual(len(press(d, "x", list(range(0, 400, 5)))), 1)
        d.reset("x")
        self.assertEqual(len(press(d, "x", list(range(1000, 1100, 5)))), 1)


if __name__ == "__main__":
    unittest.main()


class TestRawInputNames(unittest.TestCase):

    def test_parse(self):
        from analyzer.timing.sources import parse_raw_input_name
        info = parse_raw_input_name(
            r"\\?\HID#VID_1234&PID_5678&MI_00#8&1&0&0000#"
            r"{884b96c3-56ef-11d1-bc8c-00a0c91405dd}")
        self.assertEqual(info["instance_id"],
                         r"HID\VID_1234&PID_5678&MI_00\8&1&0&0000")
        self.assertEqual((info["vendor_id"], info["product_id"]),
                         ("1234", "5678"))
        self.assertIsNone(parse_raw_input_name("injected")["vendor_id"])


class TestWatcher(unittest.TestCase):

    def test_fake_source_triggers_callback(self):
        from analyzer.timing.watch import KeystrokeWatcher
        alarms = []

        def runner(on_key, stop):
            info = {"vendor_id": "1234", "product_id": "5678"}
            for i in range(5):
                on_key("dev", info, i, True, i * 5.0)
                on_key("dev", info, i, False, i * 5.0 + 1)

        watcher = KeystrokeWatcher(lambda a, i: alarms.append((a, i)),
                                   runner=runner)
        watcher.start().join(1)
        self.assertEqual(len(alarms), 1)
        self.assertEqual(alarms[0][1]["vendor_id"], "1234")
