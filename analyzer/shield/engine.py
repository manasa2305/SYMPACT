# SYMPACT - HID shield decision engine
#
# An ordered rule table and a state machine for each connected keyboard. The
# most severe matching action wins: BLOCK > HOLD > DELAY > ALLOW. There is no
# score. Every decision names the rule, the observed value and the limit.
#
# Nothing here calls the operating system or reads a clock: time comes from
# the events, so the same events and policy always give the same decisions.

import enum
from collections import namedtuple

from analyzer.shield.identity import (
    DUPLICATE,
    KNOWN_CHANGED,
    KNOWN_SAME,
    UNKNOWN,
)
from analyzer.shield.policy import MODIFIERS
from analyzer.shield.signals import Signals


class Action(enum.IntEnum):
    ALLOW = 0
    DELAY = 1
    HOLD = 2
    BLOCK = 3


NEW, GATED, PROBATION, APPROVED, STEP_UP, BLOCKED, REMOVED = (
    "new", "gated", "probation", "approved", "step_up", "blocked", "removed")

ACTION_IN_STATE = {GATED: Action.HOLD, PROBATION: Action.DELAY,
                   APPROVED: Action.ALLOW, STEP_UP: Action.HOLD,
                   BLOCKED: Action.BLOCK, REMOVED: Action.BLOCK}
FIRST_STATE = {Action.BLOCK: BLOCKED, Action.HOLD: GATED,
               Action.DELAY: PROBATION, Action.ALLOW: APPROVED}

Hit = namedtuple("Hit", "rule action observed limit reason")
Decision = namedtuple(
    "Decision", "instance t_ms previous state action rule observed limit "
                "reason")


def most_severe(hits):
    # max() keeps the first of equals, so rule order breaks ties.
    return max(hits, key=lambda hit: hit.action, default=None)


class Keyboard:
    def __init__(self, instance, device, verdict, t_ms):
        self.instance = instance
        self.device = device
        self.verdict = verdict
        self.signals = Signals(t_ms)
        self.state = NEW
        self.rule = None
        self.deadline = None


class Engine:
    def __init__(self, policy):
        self.policy = policy
        self.keyboards = {}
        self.port_failures = {}
        self.last_input_ms = None
        self.idle_before = 0.0  # idle time that the current input ended

    # ------------------------------------------------------------ arrival

    def attach(self, instance, device, verdict, t_ms, locked=None):
        """`locked` is None when the lock state could not be read."""
        board = Keyboard(instance, device, verdict, t_ms)
        self.keyboards[instance] = board
        hit = most_severe(self._arrival_hits(board, t_ms, locked))
        if hit is None:
            reason = ("known and unchanged" if verdict.name == KNOWN_SAME
                      else "no active rule matched")
            hit = Hit(None, Action.ALLOW, verdict.name, None, reason)
        return self._move(board, FIRST_STATE[hit.action], hit, t_ms)

    def _arrival_hits(self, board, t_ms, locked):
        device, verdict = board.device, board.verdict
        rules, active = self.policy.rules, self.policy.active
        hits = []

        unexpected = sorted(set(device.get("interface_classes") or [])
                            & set(rules["R01"]["classes"]))
        if active("R01") and unexpected and verdict.name != KNOWN_SAME:
            hits.append(Hit("R01", Action.BLOCK, unexpected,
                            rules["R01"]["classes"],
                            "keyboard on an unexpected device type"))
        if active("R02") and locked and verdict.name != KNOWN_SAME:
            hits.append(Hit("R02", Action.BLOCK, "locked", "unlocked",
                            "new keyboard while the screen is locked"))
        if active("R03") and verdict.name == UNKNOWN:
            hits.append(Hit("R03", Action.HOLD, UNKNOWN, KNOWN_SAME,
                            "unknown keyboard"))
        if active("R04") and verdict.name == KNOWN_CHANGED:
            counted = [f for f in verdict.changed if f in rules["R04"]["fields"]]
            if counted:
                hits.append(Hit("R04", Action.HOLD, counted, [],
                                "known keyboard, but its identity changed"))
        if active("R05") and verdict.name == DUPLICATE:
            hits.append(Hit("R05", Action.HOLD, DUPLICATE, KNOWN_SAME,
                            "this identity is already connected"))
        if active("R06") and self._on_probation(board):
            hits.append(Hit("R06", Action.DELAY, "on probation",
                            rules["R06"]["delay_ms"],
                            "policy puts this keyboard on probation"))
        if active("R11"):
            hits += self._port_hits(device.get("port_path"), t_ms)
        return hits

    def _on_probation(self, board):
        device = board.device
        names = {"*", board.verdict.record,
                 f"{device.get('vendor_id')}:{device.get('product_id')}"}
        return bool(names & set(self.policy.rules["R06"]["devices"]))

    def _port_hits(self, port, t_ms):
        rule = self.policy.rules["R11"]
        failures = self.port_failures.get(port, [])
        if not failures or t_ms - failures[-1] >= rule["block_ms"]:
            return []
        recent = [t for t in failures
                  if failures[-1] - t <= rule["window_ms"]]
        if len(recent) < rule["count"]:
            return []
        return [Hit("R11", Action.BLOCK, len(recent), rule["count"],
                    "repeated failed attempts on this port")]

    # -------------------------------------------------------------- input

    def key(self, instance, key, is_down, t_ms):
        """One press or release. Returns a Decision if the state changed."""
        board = self.keyboards[instance]
        self.note_input(t_ms, board.signals.attached_ms)
        if not is_down:
            board.signals.release(key, t_ms)
            return None
        if not board.signals.press(key, t_ms):
            return None

        hit = most_severe(self._input_hits(board, key, t_ms))
        if key not in MODIFIERS:
            self.idle_before = 0.0
        if hit is not None:
            state = BLOCKED if hit.action == Action.BLOCK else STEP_UP
            return self._move(board, state, hit, t_ms)

        needed = self.policy.rules["R06"]["clear_after_keys"]
        if board.state == PROBATION and needed \
                and board.signals.presses >= needed:
            return self._move(board, APPROVED, Hit(
                "R06", Action.ALLOW, board.signals.presses, needed,
                "enough input with no rule fired"), t_ms)
        return None

    def note_input(self, t_ms, since_ms=None):
        """Any key on any keyboard ends the user's idle time."""
        last = self.last_input_ms if self.last_input_ms is not None \
            else since_ms
        if last is not None:
            self.idle_before = max(self.idle_before, t_ms - last)
        self.last_input_ms = t_ms

    def _input_hits(self, board, key, t_ms):
        # While gated, nothing typed is ever delivered, so only the code, the
        # timeout and the queue limit matter.
        if board.state not in (PROBATION, APPROVED, STEP_UP):
            return []
        rules, active = self.policy.rules, self.policy.active
        signals = board.signals
        hits = []

        if active("R07"):
            rule = rules["R07"]
            slowest = signals.slowest_of_last(rule["keys"])
            if slowest is not None and slowest < rule["interval_ms"]:
                hits.append(Hit(
                    "R07", Action.BLOCK, round(slowest, 2),
                    rule["interval_ms"],
                    f"{rule['keys']} keys at machine speed"))
        if board.state == STEP_UP:
            # Confirming one action must not let a machine-speed payload
            # queued behind it through, so R07 still applies here.
            return hits

        if active("R08"):
            variation = signals.variation(rules["R08"]["window"])
            if variation is not None \
                    and variation < rules["R08"]["variation"]:
                hits.append(Hit("R08", Action.HOLD, round(variation, 4),
                                rules["R08"]["variation"],
                                "typing is too regular"))
        chord = self._chord(key)
        if chord:
            hits += self._chord_hits(board, chord, t_ms)
        if active("R12"):
            rule = rules["R12"]
            evidence = signals.accumulate(rule["reference_ms"])
            if evidence > rule["limit"]:
                hits.append(Hit(
                    "R12", Action.HOLD, round(evidence, 3), rule["limit"],
                    f"fast typing over {signals.evidence_keys} keys"))
        return hits

    def _chord(self, key):
        # Desktops combine modifiers from every keyboard, so a chord split
        # across two devices has to count.
        held = set()
        for board in self.keyboards.values():
            if board.state in (PROBATION, APPROVED):
                held |= board.signals.modifiers()
        for text, modifiers, last in self.policy.chords:
            if key == last and modifiers <= held:
                return text
        return None

    def _chord_hits(self, board, chord, t_ms):
        rules, active = self.policy.rules, self.policy.active
        hits = []
        if active("R09"):
            limit = rules["R09"]["age_ms"]
            age = t_ms - board.signals.attached_ms
            if limit is not None and age < limit:
                hits.append(Hit("R09", Action.HOLD, round(age, 1), limit,
                                f"{chord} from a recently attached keyboard"))
            elif board.state == PROBATION:
                hits.append(Hit("R09", Action.HOLD, PROBATION, APPROVED,
                                f"{chord} from a keyboard on probation"))
        if active("R10") and board.state == APPROVED \
                and self.idle_before >= rules["R10"]["idle_ms"]:
            hits.append(Hit("R10", Action.HOLD, round(self.idle_before, 1),
                            rules["R10"]["idle_ms"],
                            f"{chord} after a long idle time"))
        return hits

    # ------------------------------------------------- answers and timers

    def confirm(self, instance, t_ms, reason):
        board = self.keyboards.get(instance)
        if board is None or board.state not in (GATED, STEP_UP):
            return None
        board.signals.reset_timing()
        return self._move(board, APPROVED, Hit(
            board.rule, Action.ALLOW, "confirmed", None, reason), t_ms)

    def reject(self, instance, t_ms, reason, observed=None, limit=None):
        board = self.keyboards.get(instance)
        if board is None or board.state in (BLOCKED, REMOVED):
            return None
        return self._move(board, BLOCKED, Hit(
            board.rule, Action.BLOCK, observed, limit, reason), t_ms)

    def tick(self, t_ms):
        """Block every keyboard whose question was not answered in time."""
        limit = self.policy.limits["prompt_timeout_ms"]
        return [self.reject(board.instance, t_ms, "no answer in time",
                            limit, limit)
                for board in list(self.keyboards.values())
                if board.deadline is not None and t_ms >= board.deadline]

    def detach(self, instance, t_ms, reason):
        board = self.keyboards.pop(instance, None)
        if board is None:
            return None
        if board.state == GATED:
            self._port_failed(board, t_ms)
        return self._move(board, REMOVED, Hit(
            board.rule, Action.BLOCK, None, None, reason), t_ms)

    def _port_failed(self, board, t_ms):
        port = board.device.get("port_path")
        self.port_failures.setdefault(port, []).append(t_ms)
        del self.port_failures[port][:-1000]

    def _move(self, board, state, hit, t_ms):
        previous, board.state = board.state, state
        board.rule = hit.rule
        board.deadline = None
        if state in (GATED, STEP_UP):
            board.deadline = t_ms + self.policy.limits["prompt_timeout_ms"]
        # R11's own blocks do not count, or the port would never recover.
        if state == BLOCKED and hit.rule != "R11":
            self._port_failed(board, t_ms)
        return Decision(board.instance, t_ms, previous, state,
                        ACTION_IN_STATE[state], hit.rule, hit.observed,
                        hit.limit, hit.reason)
