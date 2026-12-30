# SYMPACT - Behaviour signals for one connected keyboard
#
# Key names are looked at to recognise auto-repeat and chords, and forgotten
# when the key is released. What is kept is timing and counts, never content.

import statistics
from collections import deque

from analyzer.shield.policy import MAX_WINDOW, MODIFIERS

BURST_GAP_MS = 500  # only used to describe a session; no rule depends on it


class Signals:
    def __init__(self, attached_ms):
        self.attached_ms = attached_ms
        self.down = {}  # key -> press time, only while held
        self.presses = 0
        self.first_key_ms = None
        self.overlaps = 0
        self.holds = deque(maxlen=MAX_WINDOW)
        self.burst = self.longest_burst = 0
        self._last_press = None
        self.reset_timing()

    def reset_timing(self):
        """Start the timing evidence again, e.g. after the user confirmed."""
        self.intervals = deque(maxlen=MAX_WINDOW)
        self.evidence = 0.0
        self.evidence_keys = 0
        self._last_press = None

    def press(self, key, t_ms):
        """Returns False for auto-repeat, which is not a new press."""
        if key in self.down:
            return False
        if self.down:
            self.overlaps += 1
        self.down[key] = t_ms
        self.presses += 1
        if self.first_key_ms is None:
            self.first_key_ms = t_ms - self.attached_ms

        interval = None
        if self._last_press is not None:
            interval = t_ms - self._last_press
            self.intervals.append(interval)
        self._last_press = t_ms
        near = interval is not None and interval < BURST_GAP_MS
        self.burst = self.burst + 1 if near else 1
        self.longest_burst = max(self.longest_burst, self.burst)
        return True

    def release(self, key, t_ms):
        pressed = self.down.pop(key, None)
        if pressed is not None:
            self.holds.append(t_ms - pressed)

    def modifiers(self):
        return {MODIFIERS[key] for key in self.down if key in MODIFIERS}

    def slowest_of_last(self, keys):
        """Longest interval between the last `keys` presses, or None."""
        if len(self.intervals) < keys - 1:
            return None
        return max(list(self.intervals)[-(keys - 1):])

    def variation(self, window):
        """Standard deviation / mean of the last `window` intervals."""
        if len(self.intervals) < window:
            return None
        recent = list(self.intervals)[-window:]
        mean = statistics.fmean(recent)
        return statistics.pstdev(recent) / mean if mean > 0 else 0.0

    def accumulate(self, reference_ms):
        """
        One-sided cumulative sum: intervals shorter than the reference add
        evidence, longer ones remove it. One interval removes at most 1, so a
        single long pause does not clear a burst.
        """
        if self.intervals:
            step = max(-1.0, (reference_ms - self.intervals[-1])
                       / reference_ms)
            self.evidence = max(0.0, self.evidence + step)
            self.evidence_keys = self.evidence_keys + 1 if self.evidence else 0
        return self.evidence

    def summary(self):
        def mean(values):
            return round(statistics.fmean(values), 2) if values else None
        return {"presses": self.presses,
                "first_key_ms": self.first_key_ms and
                round(self.first_key_ms, 1),
                "mean_interval_ms": mean(self.intervals),
                "mean_hold_ms": mean(self.holds),
                "overlaps": self.overlaps,
                "longest_burst": self.longest_burst}
