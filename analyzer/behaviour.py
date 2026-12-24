# SYMPACT - Silent input test and keystroke-to-process linking.
#
# The device is observed for a while during which the user is told not to
# touch it. Any key it sends in that window was not typed by a person, however
# slowly it types. A device that waits longer than the window is NOT caught.
#
# A program started shortly after such a key is linked to it, and so are that
# program's children and their network connections. This is correlation by
# time, not proof of cause. Times are in seconds since the test started.

import ipaddress
import os

LINK_WINDOW_S = 2.0
SHELLS = {"sh", "bash", "zsh", "dash", "cmd.exe", "powershell.exe", "pwsh"}
TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp",
         "python", "python3", "perl", "ruby", "php"}


def program_name(path):
    name = os.path.basename(str(path)).lower()
    # "python3.13" is still python3.
    return "python3" if name.startswith("python3") else name


def is_local(destination):
    """True for connections that never leave this computer."""
    host = str(destination).rsplit(":", 1)[0].strip("[]")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


class Observation:
    def __init__(self, window_s):
        self.window_s = window_s
        self.keys = []
        self.linked = set()   # pids tied to the device's typing
        self.programs = []    # (time, pid, name)
        self.connects = []    # (time, destination)

    def key(self, t):
        if 0 <= t <= self.window_s:
            self.keys.append(t)

    def fork(self, t, parent, child, parent_name=""):
        """A process copied itself. The copy inherits the link."""
        if parent in self.linked or (
                program_name(parent_name) in SHELLS and self._after_key(t)):
            self.linked.add(child)
        else:
            self.linked.discard(child)  # the pid was reused

    def process(self, t, pid, name):
        """A new program started running."""
        if pid in self.linked or self._after_key(t):
            self.linked.add(pid)
            self.programs.append((t, pid, program_name(name)))

    def connect(self, t, pid, destination):
        if pid in self.linked and not is_local(destination):
            self.connects.append((t, destination))

    def _after_key(self, t):
        return any(0 <= t - k <= LINK_WINDOW_S for k in self.keys)

    def _suspicious(self):
        return [p for p in self.programs if p[2] in SHELLS | TOOLS]

    def evidence(self):
        return {"automatic_input": bool(self.keys),
                "suspicious_process": bool(self._suspicious()),
                "unexpected_network": bool(self.connects)}

    def chain(self):
        steps = []
        if self.keys:
            steps.append((self.keys[0],
                          f"{len(self.keys)} key(s) from {self.keys[0]:.2f}s"))
        steps += [(t, f"{name} started at {t:.2f}s")
                  for t, _, name in self._suspicious()]
        steps += [(t, f"connection to {dest} at {t:.2f}s")
                  for t, dest in self.connects]
        return [text for _, text in sorted(steps, key=lambda s: s[0])]


def replay(events, window_s):
    """
    Feed recorded events to a fresh Observation in time order. Keyboard and
    process events come from different sources, so they are sorted first.
    """
    seen = Observation(window_s)
    for event in sorted(events, key=lambda e: e["t"]):
        kind, t = event["kind"], event["t"]
        if kind == "key":
            seen.key(t)
        elif kind == "fork":
            seen.fork(t, event["parent"], event["child"], event.get("name", ""))
        elif kind == "exec":
            seen.process(t, event["pid"], event["name"])
        elif kind == "connect":
            seen.connect(t, event["pid"], event["dest"])
    return seen
