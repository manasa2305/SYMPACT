# SYMPACT - Run made-up devices through the real checks. No hardware needed.
#
#   python -m analyzer.simulate
#
# Nothing is blocked or changed on this computer. The devices, keys and
# processes are invented; only the decision logic is real.

from analyzer.behaviour import Observation
from analyzer.decision import MALICIOUS, decide
from analyzer.evaluate import evaluate_device
from analyzer.timing.detector import KeystrokeDetector

WINDOW_S = 30.0


def device(classes=("03",), serial="SIM1"):
    return {"vendor_id": "1234", "product_id": "5678", "bcd_device": "0100",
            "serial": serial, "interface_classes": list(classes),
            "port_path": "1-1", "fingerprint": "simulated"}


def typing(start, gap, count):
    return [start + i * gap for i in range(count)]


# name, device, key times, attacker opens a shell and connects out
SCENARIOS = [
    ("Normal keyboard, left alone", device(), [], False),
    ("Fast injector (5 ms)", device(), typing(1, 0.005, 60), True),
    ("Slow injector (50 ms)", device(), typing(8, 0.05, 60), True),
    ("Keyboard with hidden storage", device(("03", "08")), [], False),
    ("Sleeper: waits 90 s", device(), typing(90, 0.05, 60), True),
]


def speed_alarm(keys):
    detector = KeystrokeDetector()
    alarmed = False
    for i, t in enumerate(keys):
        alarmed |= bool(detector.feed("sim", i, True, t * 1000))
        detector.feed("sim", i, False, t * 1000 + 1)
    return alarmed


def run(dev, keys, attack):
    arrival = evaluate_device(dev, None, {"version": 2, "devices": {}}, {})
    seen = Observation(WINDOW_S)
    for t in keys:
        seen.key(t)
    if attack and keys:
        done = keys[-1]
        seen.process(done + 0.3, 4000, "bash")
        seen.connect(done + 0.9, 4000, "203.0.113.5:4444")
    evidence = {name: True for name in arrival["risk"]["evidence"]}
    evidence.update({k: v for k, v in seen.evidence().items() if v})
    return decide(evidence), seen.chain(), speed_alarm(keys)


def main():
    for name, dev, keys, attack in SCENARIOS:
        result, chain, alarm = run(dev, keys, attack)
        action = ("BLOCK" if result["decision"] == MALICIOUS
                  else "ask the user")
        print(f"\n{name}")
        print(f"  old speed alarm : {'yes' if alarm else 'no'}")
        print(f"  decision        : {result['decision']} "
              f"(score {result['score']}) -> {action}")
        if result["evidence"]:
            print(f"  evidence        : {', '.join(result['evidence'])}")
        if chain:
            print(f"  chain           : {' -> '.join(chain)}")


if __name__ == "__main__":
    main()
