
# Test doubles: a fake machine.Pin, a loader for the Pico firmware, and a fake
# serial port that answers using the real firmware command handler.

import importlib.util
import sys
import types
from pathlib import Path
from unittest import mock

FIRMWARE_PATH = (
    Path(__file__).resolve().parent.parent
    / "firmware" / "pico_controller" / "main.py"
)


class FakePin:
    OUT = 1
    IN = 0
    instances = []

    def __init__(self, pin_id, mode=None, value=None):
        self.pin_id = pin_id
        self.mode = mode
        self.history = []
        self._level = 0
        self.stuck_at = None  # simulate a readback failure
        if value is not None:
            self._level = value
            self.history.append(value)
        FakePin.instances.append(self)

    def value(self, level=None):
        if level is None:
            return self.stuck_at if self.stuck_at is not None else self._level
        self._level = level
        self.history.append(level)
        return None


def load_firmware():
    """Import firmware/pico_controller/main.py with a fake machine module."""
    FakePin.instances = []
    machine = types.ModuleType("machine")
    machine.Pin = FakePin
    with mock.patch.dict(sys.modules, {"machine": machine}):
        spec = importlib.util.spec_from_file_location(
            "sympact_pico_firmware", FIRMWARE_PATH
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


class FakePico:
    """The Pico's side: real firmware Gate + handle_command, fake GPIO."""

    def __init__(self, installed=True, active_high=True, boot_id="1a2b3c4d"):
        self.firmware = load_firmware()
        self.installed = installed
        self.active_high = active_high
        self.boot(boot_id)

    def boot(self, boot_id):
        """Simulate a (re)boot: new Gate, new boot id, banner queued."""
        self.boot_id = boot_id
        self.gate = self.firmware.Gate(
            self.installed, 15, self.active_high, pin_class=FakePin
        )

    def reply(self, command):
        return self.firmware.handle_command(command, self.gate, self.boot_id)


class FakeSerial:
    """
    Fake pyserial port. By default it forwards commands to a FakePico.
    `scripted` is a list of reply-line lists used instead (one per command).
    """

    def __init__(self, pico=None, scripted=None, silent=False):
        self.pico = pico
        self.scripted = list(scripted) if scripted else []
        self.silent = silent
        self.write_error = None
        self.read_error = None
        self.pending = []
        self.written = []
        self.closed = False

    def reset_input_buffer(self):
        self.pending.clear()

    def write(self, data):
        if self.write_error:
            raise self.write_error
        self.written.append(data)
        command = data.decode("ascii").rstrip("\n")
        if self.silent:
            return
        if self.scripted:
            self.pending.extend(self.scripted.pop(0))
        elif self.pico is not None:
            # MicroPython print() over USB CDC ends lines with \r\n.
            self.pending.append(self.pico.reply(command) + "\r\n")

    def flush(self):
        pass

    def readline(self):
        if self.read_error:
            raise self.read_error
        if self.pending:
            line = self.pending.pop(0)
            return line if isinstance(line, bytes) else line.encode()
        return b""  # pyserial returns empty bytes on timeout

    def close(self):
        self.closed = True


class SerialFactory:
    """Returns prepared FakeSerial objects in order; records each open."""

    def __init__(self, *ports):
        self.ports = list(ports)
        self.opened = []

    def __call__(self, port, baudrate, timeout=None):
        if not self.ports:
            raise OSError("could not open port")
        connection = self.ports.pop(0) if len(self.ports) > 1 else self.ports[0]
        self.opened.append(connection)
        return connection

    def all_written(self):
        seen, written = set(), []
        for connection in self.opened:
            if id(connection) not in seen:
                seen.add(id(connection))
                written.extend(connection.written)
        return written
