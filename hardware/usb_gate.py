
# SYMPACT - USB Isolation Gate Controller (host side)
#
# This module talks to the Raspberry Pi Pico that drives the enable line of an
# external USB data switch. The Pico firmware lives in
# firmware/pico_controller/main.py and speaks a tiny line-based protocol:
#
#   host -> Pico      Pico -> host
#   STATUS            STATUS:<BLOCKED|ENABLED|UNKNOWN>:<HW|SIM>:<boot_id>
#   BLOCK             GATE_BLOCKED:<HW|SIM>:<boot_id>   (or GATE_UNKNOWN:...)
#   APPROVE           GATE_ENABLED:<HW|SIM>:<boot_id>   (or ERROR:<reason>:...)
#   anything else     ERROR:UNKNOWN_COMMAND:<HW|SIM>:<boot_id>
#
# <HW|SIM> tells us whether the Pico believes real switch hardware is wired up.
# <boot_id> is a random value chosen each time the Pico boots, so a change in
# boot_id means the Pico was reset or power-cycled.
#
# Safety rules implemented here:
#   * The requested state always starts as BLOCKED.
#   * Mock mode never claims hardware confirmation.
#   * Any timeout, disconnect, invalid reply or Pico reset makes the state
#     UNKNOWN. UNKNOWN is never treated as "probably blocked"; the caller must
#     run recover() (which re-sends BLOCK and waits for an acknowledgement).
#   * allow_usb() only sends APPROVE when given an explicit Approval object and
#     the gate is currently in an acknowledged BLOCKED state.
#
# IMPORTANT: "hardware-confirmed" means the Pico acknowledged that it drove its
# enable GPIO to the requested level and read the same level back. It is not an
# independent measurement of the USB D+/D- lines. Real isolation also depends
# on the external switch circuit defaulting to "disconnected".

import os
import re
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

BLOCKED = "BLOCKED"
ENABLED = "ENABLED"
UNKNOWN = "UNKNOWN"

MODE_MOCK = "mock"
MODE_HARDWARE = "hardware"

# How a gate state was established.
CONFIRM_SIMULATED = "SIMULATED"     # mock mode: nothing physical happened
CONFIRM_HARDWARE = "HARDWARE_ACK"   # Pico (with gate hardware) acknowledged it
CONFIRM_NONE = "NONE"               # no valid acknowledgement

# Maximum number of lines read while waiting for one reply. The only extra line
# we tolerate is the Pico's boot banner (SYMPACT_GATE_READY).
MAX_REPLY_LINES = 3

_REPLY_PATTERN = re.compile(
    r"^(?P<token>GATE_BLOCKED|GATE_ENABLED|GATE_UNKNOWN|STATUS|ERROR|SYMPACT_GATE_READY)"
    r"(?::(?P<detail>[A-Z_]{1,32}))?"
    r":(?P<mode>HW|SIM)"
    r":(?P<boot>[0-9a-f]{8})$"
)

# Tokens that must (or must not) carry a detail field.
_TOKENS_WITH_DETAIL = {"STATUS", "ERROR", "SYMPACT_GATE_READY"}
_GATE_STATES = {BLOCKED, ENABLED, UNKNOWN}


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class GateConfig:
    """Gate settings. Use GateConfig.from_env() to read environment variables."""

    mode: str = MODE_MOCK
    port: str = None
    baudrate: int = 115200
    timeout: float = 2.0
    open_delay: float = 2.0

    @classmethod
    def from_env(cls, env=None):
        """
        Read configuration from environment variables:

          SYMPACT_GATE_MODE          mock (default) or hardware
          SYMPACT_SERIAL_PORT        e.g. /dev/ttyACM0 or COM5 (hardware mode)
          SYMPACT_SERIAL_BAUD        default 115200
          SYMPACT_SERIAL_TIMEOUT     seconds to wait for a reply, default 2.0
          SYMPACT_SERIAL_OPEN_DELAY  seconds to wait after opening, default 2.0
        """
        env = os.environ if env is None else env

        mode = env.get("SYMPACT_GATE_MODE", MODE_MOCK).strip().lower()
        if mode not in (MODE_MOCK, MODE_HARDWARE):
            raise ValueError(
                f"SYMPACT_GATE_MODE must be '{MODE_MOCK}' or '{MODE_HARDWARE}', "
                f"got {mode!r}"
            )

        port = env.get("SYMPACT_SERIAL_PORT", "").strip() or None

        return cls(
            mode=mode,
            port=port,
            baudrate=int(env.get("SYMPACT_SERIAL_BAUD", "115200")),
            timeout=float(env.get("SYMPACT_SERIAL_TIMEOUT", "2.0")),
            open_delay=float(env.get("SYMPACT_SERIAL_OPEN_DELAY", "2.0")),
        )


@dataclass(frozen=True)
class GateStatus:
    """The last acknowledged gate state and how it was established."""

    state: str
    requested_state: str
    mode: str
    confirmation: str
    acknowledgement: str = None
    error: str = None
    needs_recovery: bool = False
    boot_id: str = None
    updated_at: str = None

    @property
    def simulated(self):
        return self.confirmation == CONFIRM_SIMULATED

    @property
    def hardware_confirmed(self):
        return self.confirmation == CONFIRM_HARDWARE

    @property
    def physically_blocked(self):
        """True only when the hardware acknowledged the BLOCKED state."""
        return self.state == BLOCKED and self.hardware_confirmed

    def to_dict(self):
        data = asdict(self)
        data["simulated"] = self.simulated
        data["hardware_confirmed"] = self.hardware_confirmed
        return data


@dataclass(frozen=True)
class Approval:
    """
    An explicit approval decision for one device.

    The gate workflow creates this only after the operator approves a device.
    allow_usb() refuses anything that is not an Approval with decision
    "APPROVED" and a device identifier.
    """

    device_id: str
    fingerprint: str
    decision: str = "APPROVED"


class UsbGate:
    """Controls the USB data switch through the Pico, or simulates it."""

    def __init__(self, config=None, serial_factory=None, sleep=time.sleep):
        self.config = config if config is not None else GateConfig.from_env()
        self._serial_factory = serial_factory
        self._sleep = sleep
        self._connection = None
        self._boot_id = None
        self._hardware_reported = False
        # False until the first valid acknowledgement from the Pico.
        self._contacted = False

        if self.config.mode == MODE_MOCK:
            # Nothing physical exists, so the default BLOCKED state is simulated.
            self._status = self._make_status(BLOCKED, BLOCKED, CONFIRM_SIMULATED)
        else:
            # The requested default is BLOCKED, but nothing has confirmed it
            # yet. Call initialize() (or block_usb()) before relying on it.
            self._status = self._make_status(
                UNKNOWN, BLOCKED, CONFIRM_NONE,
                error="NOT_INITIALIZED", needs_recovery=True,
            )

    # ------------------------------------------------------------------ API

    def initialize(self):
        """Open the connection and request BLOCKED. Same as recover()."""
        return self.recover()

    def recover(self):
        """
        Re-establish a known state after an error, disconnect or Pico reset.

        Closes the serial port, forgets the previous Pico boot id and requests
        BLOCKED again. The result is only BLOCKED if the Pico acknowledges it.
        """
        self._close()
        self._boot_id = None
        return self.block_usb()

    def block_usb(self):
        """Request physical USB data isolation."""
        if self.config.mode == MODE_MOCK:
            self._status = self._make_status(BLOCKED, BLOCKED, CONFIRM_SIMULATED)
            return self._status

        return self._send("BLOCK", expected_token="GATE_BLOCKED",
                          new_state=BLOCKED)

    def allow_usb(self, approval=None):
        """
        Request that the device's data lines be connected.

        Only works with an explicit Approval and when the gate is in an
        acknowledged BLOCKED state. Otherwise nothing is sent to the Pico and
        the current status is returned with an error message.
        """
        problem = self._approval_problem(approval)
        if problem:
            self._status = self._replace_status(error=problem)
            return self._status

        if self.config.mode == MODE_MOCK:
            self._status = self._make_status(ENABLED, ENABLED, CONFIRM_SIMULATED)
            return self._status

        return self._send("APPROVE", expected_token="GATE_ENABLED",
                          new_state=ENABLED)

    def refresh_status(self):
        """
        Ask the Pico for its state (read-only: never changes the gate).

        On first contact the Pico's reported state is adopted. After that the
        reported state must match the last acknowledgement, otherwise the gate
        becomes UNKNOWN. After a failure, use recover() instead.
        """
        if self.config.mode == MODE_MOCK:
            return self._status
        if self._contacted and self._status.needs_recovery:
            return self._status

        return self._send("STATUS", expected_token="STATUS",
                          new_state=self._status.state)

    def get_gate_status(self):
        """Return the last acknowledged gate state (no serial traffic)."""
        return self._status

    def is_hardware_connected(self):
        """
        True only in hardware mode, with the serial port open, when the Pico's
        last valid reply said that real gate hardware is configured (HW).
        """
        return (
            self.config.mode == MODE_HARDWARE
            and self._connection is not None
            and self._hardware_reported
        )

    def close(self):
        self._close()

    # ------------------------------------------------------------ internals

    def _approval_problem(self, approval):
        if not isinstance(approval, Approval):
            return "APPROVAL_REQUIRED: allow_usb() needs an explicit Approval"
        if approval.decision != "APPROVED":
            return "APPROVAL_REQUIRED: approval decision is not APPROVED"
        if not approval.device_id or not approval.fingerprint:
            return "APPROVAL_REQUIRED: approval does not identify a device"

        current = self._status
        if current.needs_recovery or current.state != BLOCKED:
            return (
                "GATE_NOT_BLOCKED: the gate must be in an acknowledged BLOCKED "
                "state before approval (run recovery first)"
            )
        if self.config.mode == MODE_HARDWARE and not current.hardware_confirmed:
            return "GATE_NOT_CONFIRMED: BLOCKED state was not hardware-confirmed"
        return None

    def _send(self, command, expected_token, new_state):
        requested = new_state if command != "STATUS" else self._status.requested_state

        if not self.config.port:
            return self._fail(requested, "NO_SERIAL_PORT_CONFIGURED: set SYMPACT_SERIAL_PORT")

        try:
            connection = self._open()
            connection.reset_input_buffer()
            connection.write((command + "\n").encode("ascii"))
            connection.flush()

            reply = None
            expected_boot = self._boot_id
            for _ in range(MAX_REPLY_LINES):
                raw = connection.readline()
                if not raw:
                    return self._fail(requested, f"TIMEOUT: no reply to {command}")

                parsed = parse_reply(raw)
                if parsed is None:
                    # Do not log the raw bytes; only their length.
                    return self._fail(
                        requested, f"INVALID_RESPONSE: {len(raw)} bytes not understood"
                    )

                if expected_boot is None:
                    expected_boot = parsed["boot"]
                elif parsed["boot"] != expected_boot:
                    return self._fail(
                        requested, "PICO_RESET_DETECTED: boot id changed; recovery required"
                    )

                if parsed["token"] == "SYMPACT_GATE_READY":
                    # Boot banner seen on first contact; keep reading.
                    continue

                reply = parsed
                break

            if reply is None:
                return self._fail(requested, "INVALID_RESPONSE: no command reply received")

        except OSError as error:
            # pyserial's SerialException is a subclass of OSError.
            return self._fail(
                requested, f"SERIAL_ERROR: {type(error).__name__}: {error}"
            )

        return self._accept_reply(command, expected_token, requested, reply)

    def _accept_reply(self, command, expected_token, requested, reply):
        if reply["mode"] != "HW":
            self._hardware_reported = False
            return self._fail(
                requested,
                "FIRMWARE_SIMULATION_MODE: Pico reports no gate hardware installed",
            )

        self._hardware_reported = True

        if reply["token"] == "ERROR":
            return self._fail(requested, f"PICO_ERROR: {reply['detail']}")

        if reply["token"] != expected_token:
            return self._fail(
                requested,
                f"UNEXPECTED_REPLY: {reply['token']} in response to {command}",
            )

        if command == "STATUS":
            if reply["detail"] == UNKNOWN:
                return self._fail(requested, "PICO_REPORTED_UNKNOWN")
            if self._contacted and reply["detail"] != self._status.state:
                return self._fail(
                    requested,
                    f"STATE_MISMATCH: Pico reports {reply['detail']}, "
                    f"last acknowledged {self._status.state}",
                )
            state = reply["detail"]
            if not self._contacted:
                requested = state  # first contact: nothing was requested yet
        else:
            state = requested

        self._boot_id = reply["boot"]
        self._contacted = True
        self._status = self._make_status(
            state, requested, CONFIRM_HARDWARE, acknowledgement=reply["line"],
        )
        return self._status

    def _fail(self, requested, error):
        """Any failure leaves the gate UNKNOWN and requires recovery."""
        self._close()
        self._status = self._make_status(
            UNKNOWN, requested, CONFIRM_NONE, error=error, needs_recovery=True,
        )
        return self._status

    def _open(self):
        if self._connection is None:
            factory = self._serial_factory or _default_serial_factory
            self._connection = factory(
                self.config.port, self.config.baudrate, timeout=self.config.timeout
            )
            if self.config.open_delay:
                self._sleep(self.config.open_delay)
        return self._connection

    def _close(self):
        connection, self._connection = self._connection, None
        self._hardware_reported = False
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass

    def _make_status(self, state, requested, confirmation, acknowledgement=None,
                     error=None, needs_recovery=False):
        return GateStatus(
            state=state,
            requested_state=requested,
            mode=self.config.mode,
            confirmation=confirmation,
            acknowledgement=acknowledgement,
            error=error,
            needs_recovery=needs_recovery,
            boot_id=self._boot_id,
            updated_at=_utc_now(),
        )

    def _replace_status(self, **changes):
        data = asdict(self._status)
        data.update(changes)
        data["updated_at"] = _utc_now()
        return GateStatus(**data)


def parse_reply(raw):
    """
    Validate one line from the Pico. Returns a dict, or None when the line is
    not a well-formed protocol reply.
    """
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("ascii")
        except UnicodeDecodeError:
            return None

    line = raw.strip()
    match = _REPLY_PATTERN.match(line)
    if not match:
        return None

    token = match.group("token")
    detail = match.group("detail")

    if (token in _TOKENS_WITH_DETAIL) != (detail is not None):
        return None
    if token in ("STATUS", "SYMPACT_GATE_READY") and detail not in _GATE_STATES:
        return None

    return {
        "token": token,
        "detail": detail,
        "mode": match.group("mode"),
        "boot": match.group("boot"),
        "line": line,
    }


def _default_serial_factory(port, baudrate, timeout):
    # Imported here so mock mode and the tests do not require pyserial.
    import serial

    return serial.Serial(port, baudrate, timeout=timeout)


# ------------------------------------------------- module-level convenience

_default_gate = None


def get_default_gate():
    """Create (once) a gate configured from environment variables."""
    global _default_gate
    if _default_gate is None:
        _default_gate = UsbGate(GateConfig.from_env())
    return _default_gate


def block_usb():
    return get_default_gate().block_usb()


def allow_usb(approval=None):
    return get_default_gate().allow_usb(approval)


def get_gate_status():
    return get_default_gate().get_gate_status()


def is_hardware_connected():
    return get_default_gate().is_hardware_connected()
