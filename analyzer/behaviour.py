# SYMPACT - Silent input test and keystroke-to-process correlation.
#
# The device is observed for a while during which the user is told not to
# touch it. Any key it sends in that window was not typed by a person, however
# slowly it types. A device that waits longer than the window is NOT caught.
#
# A process started shortly after such a key is linked to it, and so is a
# network connection made by that process. This is correlation by time, not
# proof of cause. Times are in seconds since the device arrived.

LINK_WINDOW_S = 2.0
SHELLS = {"sh", "bash", "zsh", "dash", "cmd.exe", "powershell.exe", "pwsh"}


class Observation:
    def __init__(self, window_s):
        self.window_s = window_s
        self.keys = []
        self.shells = {}     # pid -> (time, name)
        self.connects = []   # (time, destination)

    def key(self, t):
        if 0 <= t <= self.window_s:
            self.keys.append(t)

    def process(self, t, pid, name):
        if name.lower() in SHELLS and self._after_key(t):
            self.shells[pid] = (t, name)

    def connect(self, t, pid, destination):
        if pid in self.shells and t >= self.shells[pid][0]:
            self.connects.append((t, destination))

    def _after_key(self, t):
        return any(0 <= t - k <= LINK_WINDOW_S for k in self.keys)

    def evidence(self):
        return {"automatic_input": bool(self.keys),
                "suspicious_process": bool(self.shells),
                "unexpected_network": bool(self.connects)}

    def chain(self):
        steps = []
        if self.keys:
            steps.append(f"{len(self.keys)} keys from {self.keys[0]:.2f}s")
        steps += [f"{name} started at {t:.2f}s"
                  for t, name in self.shells.values()]
        steps += [f"connection to {dest} at {t:.2f}s"
                  for t, dest in self.connects]
        return steps
