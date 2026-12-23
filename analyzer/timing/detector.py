
# SYMPACT - Keystroke timing detector
#
# Catches a device that behaved during approval and starts injecting later.
# Rules:
#   USBlock: 3 consecutive key presses each under 20 ms apart. Reported zero
#            false positives over 466,000 real keypresses.
#   Burst:   15 key presses within 150 ms (about 100 keys/s). Humans peak
#            around 15-20 keys/s; an O.MG cable types 890 keys/s.
# Auto-repeat (holding a key down) is ignored: a repeated press of the same
# key without a release in between is not counted.
# Thresholds are configurable; timing is a signal, and Ducky Script can add
# delays and jitter to stay under any threshold.

from collections import deque


class Alarm:
    def __init__(self, source, rule, keys, window_ms, mean_ms):
        self.source = source
        self.rule = rule
        self.keys = keys
        self.window_ms = window_ms
        self.mean_ms = mean_ms

    def as_dict(self):
        return {"source": self.source, "rule": self.rule, "keys": self.keys,
                "window_ms": round(self.window_ms, 1),
                "mean_interval_ms": round(self.mean_ms, 2)}

    def __repr__(self):
        return f"Alarm({self.as_dict()})"


class _SourceState:
    def __init__(self, burst_keys):
        self.times = deque(maxlen=burst_keys)
        self.fast_run = 0
        self.down = set()
        self.alarmed = False


class KeystrokeDetector:
    def __init__(self, fast_ms=20.0, fast_run=3, burst_keys=15,
                 burst_window_ms=150.0):
        self.fast_ms = fast_ms
        self.fast_run = fast_run
        self.burst_keys = burst_keys
        self.burst_window_ms = burst_window_ms
        self.sources = {}

    def reset(self, source):
        self.sources.pop(source, None)

    def feed(self, source, key, is_down, t_ms):
        """
        Feed one key event. `source` identifies the physical device,
        `t_ms` is a monotonic timestamp in milliseconds.
        Returns an Alarm the first time a source trips a rule, else None.
        """
        state = self.sources.get(source)
        if state is None:
            state = self.sources[source] = _SourceState(self.burst_keys)

        if not is_down:
            state.down.discard(key)
            return None
        if key in state.down:
            return None  # auto-repeat
        state.down.add(key)

        if state.times:
            interval = t_ms - state.times[-1]
            # fast_run counts consecutive fast intervals; "3 key presses
            # each under 20 ms apart" means fast_run - 1 such intervals.
            state.fast_run = state.fast_run + 1 if interval < self.fast_ms else 0
        state.times.append(t_ms)

        if state.alarmed:
            return None

        if state.fast_run >= self.fast_run - 1 and state.fast_run > 0:
            recent = list(state.times)[-self.fast_run:]
            return self._alarm(state, source, "usblock-fast-run", recent)

        if len(state.times) == self.burst_keys:
            window = state.times[-1] - state.times[0]
            if window <= self.burst_window_ms:
                return self._alarm(state, source, "burst", list(state.times))
        return None

    def get_intervals(self, source):
        state = self.sources.get(source)
        if state is None or len(state.times) < 2:
            return []
        times = list(state.times)
        return [times[i + 1] - times[i] for i in range(len(times) - 1)]

    def _alarm(self, state, source, rule, times):
        state.alarmed = True
        window = times[-1] - times[0]
        mean = window / max(len(times) - 1, 1)
        return Alarm(source, rule, len(times), window, mean)
