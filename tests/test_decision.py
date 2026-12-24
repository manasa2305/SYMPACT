import unittest

from analyzer import simulate
from analyzer.behaviour import Observation
from analyzer.decision import MALICIOUS, SAFE, SUSPICIOUS, decide
from analyzer.evaluate import VERDICT_BLOCK_RISK, evaluate_device


class TestDecision(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(decide({})["decision"], SAFE)
        self.assertEqual(decide({"duplicate_identity": True})["decision"],
                         SUSPICIOUS)
        self.assertEqual(decide({"duplicate_identity": True,
                                 "unexpected_hid": True})["decision"],
                         MALICIOUS)

    def test_self_typing_blocks_on_its_own(self):
        self.assertEqual(decide({"automatic_input": True})["decision"],
                         MALICIOUS)

    def test_high_score_blocks_at_arrival(self):
        dev = simulate.device(("03", "08"))
        result = evaluate_device(dev, None, {"version": 2, "devices": {}}, {},
                                 duplicates={"1234:5678:sn=SIM1"})
        self.assertEqual(result["verdict"], VERDICT_BLOCK_RISK)


class TestObservation(unittest.TestCase):
    def test_process_without_keys_is_not_linked(self):
        seen = Observation(30)
        seen.process(5, 1, "bash")
        self.assertFalse(seen.evidence()["suspicious_process"])

    def test_connection_needs_the_linked_shell(self):
        seen = Observation(30)
        seen.key(1)
        seen.process(1.5, 7, "bash")
        seen.connect(2, 8, "203.0.113.5:1")
        self.assertFalse(seen.evidence()["unexpected_network"])

    def test_scenarios(self):
        got = [simulate.run(d, k, a)[0]["decision"]
               for _, d, k, a in simulate.SCENARIOS]
        # The last one is the known miss: it waits longer than the window.
        self.assertEqual(got, [SAFE, MALICIOUS, MALICIOUS, SUSPICIOUS, SAFE])


if __name__ == "__main__":
    unittest.main()
