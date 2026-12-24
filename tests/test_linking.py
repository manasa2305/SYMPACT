import contextlib
import io
import os
import tempfile
import unittest

from analyzer import silent_test
from analyzer.behaviour import Observation, is_local, program_name, replay
from analyzer.decision import MALICIOUS, SAFE
from analyzer.tracer import clock_offset, parse_line


def key(t):
    return {"kind": "key", "t": t}


def fork(t, parent, child, name):
    return {"kind": "fork", "t": t, "parent": parent, "child": child,
            "name": name}


def run(t, pid, name):
    return {"kind": "exec", "t": t, "pid": pid, "name": name}


def connect(t, pid, dest="203.0.113.5:4444"):
    return {"kind": "connect", "t": t, "pid": pid, "dest": dest}


class TestLinking(unittest.TestCase):
    def test_child_of_a_new_shell_is_linked(self):
        # The connection comes long after the last key.
        seen = replay([key(1), run(1.5, 10, "/usr/bin/zsh"),
                       fork(9, 10, 11, "zsh"), run(9.1, 11, "/usr/bin/nc"),
                       connect(9.2, 11)], 30)
        self.assertEqual(seen.evidence(), {"automatic_input": True,
                                           "suspicious_process": True,
                                           "unexpected_network": True})

    def test_shell_that_was_already_open(self):
        # A forked copy of the shell connects without starting a program.
        seen = replay([key(1), fork(1.2, 500, 501, "zsh"),
                       connect(1.3, 501)], 30)
        self.assertTrue(seen.evidence()["unexpected_network"])

    def test_unrelated_activity_is_not_linked(self):
        seen = replay([key(1), fork(10, 500, 501, "zsh"),
                       run(10.1, 501, "/usr/bin/curl"), connect(10.2, 501)], 30)
        self.assertFalse(seen.evidence()["suspicious_process"])
        self.assertFalse(seen.evidence()["unexpected_network"])

    def test_events_are_sorted_before_linking(self):
        seen = replay([connect(1.6, 10), run(1.5, 10, "bash"), key(1)], 30)
        self.assertEqual(len(seen.connects), 1)

    def test_local_connections_are_ignored(self):
        self.assertTrue(is_local("127.0.0.53:53"))
        self.assertTrue(is_local("[::1]:80"))
        self.assertFalse(is_local("[2001:db8::1]:443"))
        seen = Observation(30)
        seen.key(1)
        seen.process(1.1, 4, "bash")
        seen.connect(1.2, 4, "127.0.0.1:80")
        self.assertFalse(seen.evidence()["unexpected_network"])

    def test_reused_pid_loses_the_link(self):
        seen = replay([key(1), run(1.5, 10, "bash"),
                       fork(20, 999, 10, "cron"), connect(20.1, 10)], 30)
        self.assertEqual(seen.connects, [])

    def test_program_names(self):
        self.assertEqual(program_name("/usr/bin/python3.13"), "python3")


class TestTracerParsing(unittest.TestCase):
    def test_lines(self):
        self.assertEqual(parse_line("F|5|1|2|zsh\n"),
                         fork(5, 1, 2, "zsh"))
        self.assertEqual(parse_line("E|5|2|/usr/bin/curl"),
                         run(5, 2, "/usr/bin/curl"))
        self.assertEqual(parse_line("C|5|2|203.0.113.5|4444"), connect(5, 2))
        self.assertEqual(parse_line("C|5|2|2001:db8::1|443")["dest"],
                         "[2001:db8::1]:443")
        for noise in ("", "Attaching 4 probes...", "C|x|y", "@ready: 1"):
            self.assertIsNone(parse_line(noise))

    def test_clock_choice(self):
        # Suspended for 100 s: the two clocks differ by that much.
        self.assertEqual(clock_offset(600.0, 500.0, 600.0), 100.0)
        self.assertEqual(clock_offset(500.0, 500.0, 600.0), 0.0)


class TestSilentTest(unittest.TestCase):
    def test_port_from_sysfs(self):
        self.assertEqual(silent_test.port_from_sysfs(
            "/sys/devices/pci0000:00/usb1/1-2/1-2.3/1-2.3:1.0/input/input5"),
            "1-2.3")
        self.assertIsNone(silent_test.port_from_sysfs(
            "/sys/devices/platform/i8042/serio0/input/input0"))

    def test_window_is_random_and_in_range(self):
        values = {silent_test.random_window() for _ in range(20)}
        self.assertGreater(len(values), 1)
        self.assertTrue(all(20 <= v <= 40 for v in values))

    def test_recording_replays_to_the_same_result(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "sub", "run.jsonl")
            silent_test.save_recording(
                path, {"window_s": 30, "arrival_evidence": []}, [key(3)])
            meta, events = silent_test.load_recording(path)
            result, _ = silent_test.judge(events, meta["window_s"],
                                          meta["arrival_evidence"])
            self.assertEqual(result["decision"], MALICIOUS)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(silent_test.main(["--replay", path]), 0)
            self.assertIn("MALICIOUS", out.getvalue())

    def test_reads_a_latency_recording(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "latency.jsonl")
            with open(path, "w", encoding="utf-8") as file:
                file.write('{"type": "arrival", "t": 1000.0}\n'
                           '{"type": "key", "t": 6000.0, "down": true}\n'
                           '{"type": "key", "t": 6001.0, "down": false}\n')
            _, events = silent_test.load_recording(path)
        self.assertEqual(events, [key(5.0)])

    def test_nothing_happened_is_safe(self):
        self.assertEqual(silent_test.judge([], 30)[0]["decision"], SAFE)


if __name__ == "__main__":
    unittest.main()
