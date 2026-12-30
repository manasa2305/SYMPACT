# SYMPACT - Compare defence designs on identical made-up input
#
#   python -m analyzer.shield.simulate
#
# Runs the real decision engine and buffers in virtual time against scripted
# attacks modelled on the research report's scenarios. It checks that the
# logic does what the design says. IT IS NOT A MEASUREMENT: there is no USB
# hardware, no arrival race and no kernel here, and the parameters marked
# "example" were chosen for this demonstration, not calibrated.

import random
from types import SimpleNamespace

from analyzer.baseline import approve_device
from analyzer.shield.controller import Shield
from analyzer.shield.policy import DEFAULTS, Policy

PAYLOAD = [f"KEY_{c}" for c in "SYMPACTMARKERTEXT"] * 6
HOLD_MS = 2.0  # how long each scripted key stays down

ALL_OFF = {name: {"enabled": False} for name in DEFAULTS["rules"]}


def policy(**rules):
    """A policy with only the given rules switched on."""
    return Policy({"version": "simulation",
                   "rules": {**ALL_OFF, **{
                       name: {"enabled": True, **settings}
                       for name, settings in rules.items()}}})


DEFENCES = {
    "N0 none": policy(),
    "identity list": policy(R03={}, R04={}),
    "timing only": policy(R07={}),
    "delay 25 ms": policy(R06={"devices": ["*"], "delay_ms": 25}, R07={}),
    "delay 100 ms": policy(R06={"devices": ["*"], "delay_ms": 100}, R07={}),
    "gate": policy(R03={}, R04={}, R05={}),
    # Example values for R08 and R12.
    "combined": policy(R01={}, R02={}, R03={}, R04={}, R05={}, R07={},
                       R08={"variation": 0.05, "window": 10},
                       R12={"reference_ms": 60, "limit": 5}),
}


def keyboard(serial="ATTACK", port="1-2", classes=("03",), vendor="16c0"):
    return {"vendor_id": vendor, "product_id": "5678", "bcd_device": "0100",
            "serial": serial, "interface_classes": list(classes),
            "port_path": port, "fingerprint": f"fp-{serial}"}


def steady(gap_ms, start_ms=5.0):
    return [start_ms + i * gap_ms for i in range(len(PAYLOAD))]


def jittered(low, high, seed=1):
    rng, t, times = random.Random(seed), 5.0, []
    for _ in PAYLOAD:
        times.append(t)
        t += rng.uniform(low, high)
    return times


def bursts(size=2, gap_ms=5.0, pause_ms=300.0):
    return [5.0 + (i // size) * pause_ms + (i % size) * gap_ms
            for i in range(len(PAYLOAD))]


TRUSTED = keyboard("TRUSTED", vendor="1234")

# name -> (device, press times, trusted keyboard still connected)
SCENARIOS = {
    "A01 types at once, 5 ms": (keyboard(), steady(5), False),
    "A02 waits 60 s, 5 ms": (keyboard(), steady(5, 60000), False),
    "A03 clone, original present": (dict(TRUSTED, port_path="1-3"), steady(5),
                                    True),
    "A04 clone, original absent": (TRUSTED, steady(5), False),
    "A04 clone, slow 80 ms": (TRUSTED, steady(80), False),
    "A05 keyboard with storage": (keyboard(classes=("03", "08")), steady(5),
                                  False),
    "A07 clone, jitter 40-120 ms": (TRUSTED, jittered(40, 120), False),
    "A08 clone, bursts of 2": (TRUSTED, bursts(), False),
    "Person on trusted keyboard": (TRUSTED, jittered(90, 350), False),
}


def run(rules, device, times, original_present=False):
    """Returns (keys delivered, keys sent, state, rule)."""
    registry = {"version": 2, "devices": {}}
    approve_device(TRUSTED, registry, path="/dev/null")
    delivered = []
    store = SimpleNamespace(policy=rules, reload=lambda: None)
    shield = Shield(store, lambda key, value: delivered.append((key, value)),
                    lambda action, **fields: None, lambda: registry)
    others = [TRUSTED] if original_present else []
    shield.attach("sim", device, 0.0, locked=False, others=others)

    events = sorted(
        [(t, 1, key) for t, key in zip(times, PAYLOAD)]
        + [(t + HOLD_MS, 0, key) for t, key in zip(times, PAYLOAD)])
    for t, value, key in events:
        due = shield.next_due()
        while due is not None and due <= t:
            shield.tick(due)
            due = shield.next_due()
        shield.key("sim", key, value, t)
    board = shield.engine.keyboards["sim"]
    state, rule = board.state, board.rule
    shield.tick(events[-1][0] + 1000)  # delayed keys that were not stopped
    return sum(v == 1 for _, v in delivered), len(times), state, rule


def main():
    print("SIMULATED input. Logic check only, not measured results.\n")
    width = max(map(len, SCENARIOS))
    print(" " * width + "".join(f" | {name:>13}" for name in DEFENCES))
    for name, scenario in SCENARIOS.items():
        cells = []
        for rules in DEFENCES.values():
            count, sent, state, rule = run(rules, *scenario)
            stopped = f" {rule}" if state in ("gated", "step_up", "blocked") \
                else ""
            cells.append(f"{count}/{sent}{stopped}")
        print(f"{name:<{width}}" + "".join(f" | {c:>13}" for c in cells))
    print("\nEach cell: keys delivered / keys sent, and the rule that stopped "
          "the rest.")


if __name__ == "__main__":
    main()
