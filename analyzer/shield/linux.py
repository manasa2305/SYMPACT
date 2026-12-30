# SYMPACT - HID shield backend for Linux (root)
#
# Captures each external USB keyboard with EVIOCGRAB and delivers approved
# keys through one uinput keyboard. If the service stops, the kernel releases
# the grabs; see docs/hid-shield.md for what is then exposed.

import errno
import fcntl
import os
import queue
import re
import secrets
import select
import struct
import subprocess
import threading
import time

from analyzer.baseline import load_baseline
from analyzer.shield.controller import Shield
from analyzer.shield.identity import SYSFS_USB, read_sysfs_device
from analyzer.shield.incidents import read_log, unclean_stop
from analyzer.shield.policy import PolicyStore
from analyzer.silent_test import PORT_RE, usb_port

SHIELD_KEYBOARD = "SYMPACT virtual keyboard"
INPUT_DIR = "/dev/input"
NODE_RE = re.compile(r"^event\d+$")

EVIOCSCLOCKID = 0x400445A0  # _IOW('E', 0xa0, int)

# Esc to keypad dot: every key that types, edits or moves the cursor.
TYPING_CODES = frozenset(range(1, 84))
BUTTONS = frozenset(range(0x100, 0x160)) | frozenset(range(0x2C0, 0x300))
BUILTIN_BUSES = {0x11, 0x18, 0x19, 0x1C}  # i8042, I2C, host, SPI

RESCAN_S = 1.0
WAIT_S = 0.25


def key_names():
    """code -> one name, and back."""
    from evdev import ecodes
    names = {}
    for code in range(1, 0x300):
        if code in BUTTONS:
            continue
        name = ecodes.bytype[ecodes.EV_KEY].get(code, f"CODE_{code}")
        names[code] = name if isinstance(name, str) else name[0]
    return names, {name: code for code, name in names.items()}


def screen_locked():
    """True or False, or None when the desktop does not say."""
    def ask(*args):
        return subprocess.run(["loginctl", *args], shell=False, check=True,
                              capture_output=True, text=True,
                              timeout=1).stdout.strip()
    try:
        session = ask("show-seat", "seat0", "-p", "ActiveSession", "--value")
        if not session:
            return None
        answer = ask("show-session", session, "-p", "LockedHint", "--value")
    except (OSError, subprocess.SubprocessError):
        return None
    return {"yes": True, "no": False}.get(answer)


def device_number(port):
    """Changes every time the device on this port enumerates again."""
    try:
        return (SYSFS_USB / port / "devnum").read_text().strip()
    except OSError:
        return None


def attached_devices(except_port):
    return [read_sysfs_device(entry.name) for entry in SYSFS_USB.iterdir()
            if PORT_RE.match(entry.name) and entry.name != except_port]


class Captured:
    def __init__(self, instance, port, number):
        self.instance = instance
        self.port = port
        self.number = number
        self.nodes = {}  # path -> InputDevice


class LinuxShield:
    def __init__(self, core, enforcer=None, need_recovery=True,
                 release_after_s=None):
        self.core = core
        self.enforcer = enforcer
        self.need_recovery = need_recovery
        self.release_after_s = release_after_s
        self.captured = {}   # port -> Captured
        self.watched = {}    # path -> built-in keyboard, read but not grabbed
        self.examined = {}   # path -> inode, nodes that need no action
        self.refused = {}    # port -> reason given by the service
        self.commands = queue.Queue()
        self.stopped = threading.Event()
        self.virtual = self.monitor = None
        self.wake_r = self.wake_w = None
        self._view = {"prompts": [], "keyboards": []}
        self.shield = Shield(
            PolicyStore(), self._deliver, self._log, load_baseline,
            approve=core.shield_approved, revoke=core.shield_revoked,
            block=self._switch_off)

    # --------------------------------------------------- called by threads

    def post(self, command, port, reason=""):
        """Thread-safe: the shield thread does the work."""
        self.commands.put((command, port, reason))
        if self.wake_w is not None:
            os.write(self.wake_w, b"x")

    def view(self):
        return self._view

    # --------------------------------------------------------- life cycle

    def open(self):
        from evdev import UInput, ecodes
        self.names, self.codes = key_names()
        self._watch_builtin()
        if self.need_recovery and not self.watched:
            raise RuntimeError(
                "no built-in keyboard found, so a mistake could lock you "
                "out. See 'Recovery' in docs/hid-shield.md.")
        self.virtual = UInput({ecodes.EV_KEY: sorted(self.names)},
                              name=SHIELD_KEYBOARD)
        self.wake_r, self.wake_w = os.pipe()
        os.set_blocking(self.wake_r, False)
        os.set_blocking(self.wake_w, False)
        try:
            import pyudev
            # The kernel's own events come before udev has run its rules.
            self.monitor = pyudev.Monitor.from_netlink(
                pyudev.Context(), source="kernel")
            self.monitor.filter_by("input")
            self.monitor.start()
        except ImportError:
            pass  # rescans still find new keyboards, only later

        gap = unclean_stop(read_log())
        if gap:
            self._log("SHIELD_GAP", last_record=gap)
        self.shield.reload_policy(self._now())
        self._log("SHIELD_STARTED", builtin_keyboards=len(self.watched),
                  inactive_rules=self.shield.policy.uncalibrated(),
                  policy_version=self.shield.policy.version,
                  policy_hash=self.shield.policy.hash)

    def run(self, stop_event):
        reason = "service stopped"
        try:
            self._loop(stop_event)
            if not stop_event.is_set():
                reason = "automatic release"
        except Exception as error:
            reason = f"error: {error}"
            raise
        finally:
            self._close(reason)
            self._view = {"prompts": [], "keyboards": [], "stopped": reason}
            self._log("SHIELD_STOPPED", reason=reason)
            self.stopped.set()

    def _loop(self, stop_event):
        end = self.release_after_s and time.monotonic() + self.release_after_s
        self._scan(wait_for_keys_up=True)
        next_scan = time.monotonic() + RESCAN_S
        while not stop_event.is_set():
            if end and time.monotonic() >= end:
                return
            arrived = self._wait()
            self._run_commands()
            if arrived or time.monotonic() >= next_scan:
                self._scan()
                self.shield.reload_policy(self._now())
                next_scan = time.monotonic() + RESCAN_S
            self.shield.tick(self._now())
            self._view = self.shield.snapshot(self._now())

    def _close(self, reason):
        for entry in list(self.captured.values()):
            self._drop(entry, reason)
        for device in self.watched.values():
            device.close()
        if self.virtual:
            self.virtual.close()

    @staticmethod
    def _now():
        return time.monotonic() * 1000.0

    # ------------------------------------------------------------- waiting

    def _wait(self):
        due = self.shield.next_due()
        timeout = WAIT_S if due is None else \
            min(WAIT_S, max(0.0, (due - self._now()) / 1000.0))
        readers = {self.wake_r: None}
        for entry in self.captured.values():
            for path, device in entry.nodes.items():
                readers[device.fd] = (entry, path, device)
        for path, device in self.watched.items():
            readers[device.fd] = (None, path, device)
        if self.monitor:
            readers[self.monitor.fileno()] = None

        arrived = False
        for fd in select.select(list(readers), [], [], timeout)[0]:
            if fd == self.wake_r:
                os.read(fd, 4096)
            elif readers[fd] is None:
                while self.monitor.poll(0):
                    arrived = True
            else:
                self._read(*readers[fd])
        return arrived

    def _run_commands(self):
        while True:
            try:
                command, port, reason = self.commands.get_nowait()
            except queue.Empty:
                return
            if command == "forget":
                self.refused.pop(port, None)
            elif command == "reject":
                self.refused[port] = f"service decision: {reason}"
                self.shield.reject_port(port, self._now(), self.refused[port])
            elif command == "confirm":
                self.refused.pop(port, None)
                self.shield.confirm_port(port, self._now(), reason)

    def _read(self, entry, path, device):
        from evdev import ecodes
        try:
            events = list(device.read())
        except BlockingIOError:
            return
        except OSError:
            self._lost(entry, path)
            return
        for event in events:
            if event.type == ecodes.EV_SYN and event.code == ecodes.SYN_DROPPED:
                if entry:
                    self.shield.resync(entry.instance)
            if event.type != ecodes.EV_KEY or event.code not in self.names:
                continue
            name = self.names[event.code]
            t_ms = event.sec * 1000.0 + event.usec / 1000.0
            if entry:
                self.shield.key(entry.instance, name, event.value, t_ms)
            elif event.value == 1:
                self.shield.note_input(t_ms)
                if "builtin" in self.shield.policy.trusted_keyboards:
                    self.shield.trusted_key("builtin", name, t_ms)

    def _lost(self, entry, path):
        if entry is None:
            self.watched.pop(path).close()
            return
        entry.nodes.pop(path).close()
        if not entry.nodes:
            self._drop(entry)

    def _drop(self, entry, reason="disconnected"):
        for device in entry.nodes.values():
            device.close()
        entry.nodes.clear()
        if self.captured.get(entry.port) is entry:
            del self.captured[entry.port]
        self.shield.detach(entry.instance, self._now(), reason)

    # ----------------------------------------------------------- capturing

    def _new_nodes(self):
        found = {}
        for name in os.listdir(INPUT_DIR):
            if NODE_RE.match(name):
                path = f"{INPUT_DIR}/{name}"
                try:
                    found[path] = os.stat(path).st_ino
                except OSError:
                    pass
        self.examined = {p: i for p, i in self.examined.items()
                         if found.get(p) == i}
        return [p for p in found if p not in self.examined]

    def _watch_builtin(self):
        from evdev import InputDevice, ecodes
        for path in self._new_nodes():
            if usb_port(path):
                continue
            node = os.path.realpath(
                f"/sys/class/input/{os.path.basename(path)}")
            device = InputDevice(path)
            keys = device.capabilities().get(ecodes.EV_KEY, [])
            if "/devices/virtual/" in node \
                    or device.info.bustype not in BUILTIN_BUSES \
                    or not TYPING_CODES & set(keys):
                device.close()
                continue
            self._use_monotonic_clock(device)
            self.watched[path] = device
            self.examined[path] = os.stat(path).st_ino

    @staticmethod
    def _use_monotonic_clock(device):
        fcntl.ioctl(device.fd, EVIOCSCLOCKID,
                    struct.pack("i", time.CLOCK_MONOTONIC))

    def _scan(self, wait_for_keys_up=False):
        """Capture every external keyboard that is not captured yet."""
        started = self._now()
        by_port = {}
        for path in self._new_nodes():
            port = usb_port(path)
            if port is None:
                self.examined[path] = self._inode(path)
            else:
                by_port.setdefault(port, []).append(path)
        for port, paths in by_port.items():
            self._scan_port(port, paths, started, wait_for_keys_up)

    @staticmethod
    def _inode(path):
        try:
            return os.stat(path).st_ino
        except OSError:
            return None

    def _scan_port(self, port, paths, started, wait_for_keys_up):
        from evdev import InputDevice, ecodes
        number = device_number(port)
        entry = self.captured.get(port)
        if entry and entry.number != number:
            # Unplugged and back before the old nodes reported it. It must
            # not inherit the old connection's approval.
            self._drop(entry)
            entry = None

        opened = {}
        for path in paths:
            try:
                device = InputDevice(path)
                caps = device.capabilities()
            except OSError:
                continue  # already gone again
            opened[path] = (device, set(caps.get(ecodes.EV_KEY, [])),
                            ecodes.EV_REL in caps or ecodes.EV_ABS in caps)

        typing = [p for p, (_, keys, _) in opened.items()
                  if keys & TYPING_CODES]
        # Other key nodes of a captured keyboard are captured with it. A mouse
        # or a media remote on its own is not (see the limits in the docs).
        wanted = [p for p, (_, keys, pointer) in opened.items()
                  if p in typing or ((entry or typing) and keys
                                     and not pointer)]
        for path, (device, _, _) in opened.items():
            if path not in wanted:
                device.close()
                if entry or typing:
                    self.examined[path] = self._inode(path)
        if not wanted:
            return

        created = entry is None
        if created:
            entry = Captured(f"{port}/{secrets.token_hex(4)}", port, number)
        failed = False
        for path in wanted:
            device = opened[path][0]
            if wait_for_keys_up:
                # Grabbing while Enter is still down leaves it stuck.
                for _ in range(20):
                    if not device.active_keys():
                        break
                    time.sleep(0.05)
            self.examined[path] = self._inode(path)
            try:
                device.grab()
                self._use_monotonic_clock(device)
            except OSError as error:
                device.close()
                if error.errno != errno.ENODEV:
                    failed = True
                    self._log("SHIELD_CAPTURE_FAILED", port_path=port,
                              error=str(error))
                continue
            entry.nodes[path] = device
        capture_ms = round(self._now() - started, 2)

        if created and entry.nodes:
            self._attach(entry, None if wait_for_keys_up else capture_ms)
        if failed:
            # Something else reads this keyboard, so holding cannot work.
            self._switch_off({"port_path": port})

    def _attach(self, entry, capture_ms):
        # The keyboard is already captured, so nothing here is a race with
        # what it types: its keys wait in the kernel.
        device = read_sysfs_device(entry.port)
        if device_number(entry.port) != entry.number:
            for node in entry.nodes.values():
                node.close()
            self.examined = {p: i for p, i in self.examined.items()
                             if p not in entry.nodes}
            return  # it changed while we looked; the next scan gets it
        self.captured[entry.port] = entry
        now = self._now()
        self.shield.attach(entry.instance, device, now,
                           locked=screen_locked(),
                           others=attached_devices(entry.port),
                           capture_ms=capture_ms)
        if entry.port in self.refused:
            self.shield.reject_port(entry.port, now,
                                    self.refused[entry.port])

    # ----------------------------------------------------------- callbacks

    def _deliver(self, key, value):
        from evdev import ecodes
        self.virtual.write(ecodes.EV_KEY, self.codes[key], value)
        self.virtual.syn()

    def _log(self, action, **fields):
        self.core.log(action, **fields)

    def _switch_off(self, device):
        self.core.drop_pending(device.get("port_path"))
        if self.enforcer is None:
            return False
        try:
            self.enforcer.contain(device)
        except Exception as error:
            self._log("ENFORCEMENT_ERROR", operation="contain",
                      port_path=device.get("port_path"), error=str(error))
            return False
        return not getattr(self.enforcer, "dry_run", False)
