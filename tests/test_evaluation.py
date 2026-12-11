
import unittest

from eval import count_leaked, latency, summarize


class TestCountLeaked(unittest.TestCase):

    def test_nothing_leaked(self):
        self.assertEqual(count_leaked.analyse("")["characters_leaked"], 0)

    def test_partial(self):
        result = count_leaked.analyse("1 2 3 4 5 6 7 ")
        self.assertEqual(result["characters_leaked"], 14)
        self.assertEqual(result["highest_counter"], 7)
        self.assertFalse(result["complete_payload"])

    def test_complete(self):
        self.assertTrue(count_leaked.analyse(
            count_leaked.expected_text())["complete_payload"])


class TestLatency(unittest.TestCase):

    def test_policy_blocked(self):
        result = latency.summarise([
            {"type": "arrival", "t": 100.0, "installed": False},
            {"type": "blocked", "t": 100.0}])
        self.assertEqual(result["keystrokes_before_block"], 0)
        self.assertEqual(result["ms_arrival_to_block"], 0.0)

    def test_late_block(self):
        events = [{"type": "arrival", "t": 0.0, "installed": True}]
        events += [{"type": "key", "t": 30.0 + i * 8, "down": True}
                   for i in range(20)]
        events.append({"type": "blocked", "t": 100.0})
        result = latency.summarise(events)
        self.assertEqual(result["ms_arrival_to_first_key"], 30.0)
        self.assertEqual(result["keystrokes_before_block"], 9)


class TestSummarize(unittest.TestCase):

    def test_table(self):
        table = summarize.summarise([
            {"scenario": "S1", "variant": "installation-policy",
             "device": "pico", "leaked": 0, "ms_to_block": 0, "pass": True},
            {"scenario": "S1", "variant": "installation-policy",
             "device": "pico", "leaked": 0, "ms_to_block": 0, "pass": True},
            {"scenario": "S1", "variant": "no-defence", "device": "pico",
             "leaked": 1892, "pass": False},
        ])
        self.assertIn("| S1 | installation-policy | pico | 2 | 0, 0 | 0 | 2/2 |",
                      table)
        self.assertIn("1892", table)


if __name__ == "__main__":
    unittest.main()
