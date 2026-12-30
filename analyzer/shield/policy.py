# SYMPACT - HID shield policy
#
# One JSON file, writable by the administrator only. Its version and hash go
# into every decision record.
#
# A parameter set to null is NOT CALIBRATED and its rule stays inactive. The
# research report leaves these values blank until pilot measurements exist, so
# they are not filled in here with invented numbers. The one exception is R07,
# which reuses the published USBlock threshold already used by
# analyzer/timing/detector.py.

import copy
import hashlib
import json
import math
import os
from pathlib import Path

from analyzer.baseline import RISKY_WITH_HID, TUPLE_FIELDS
from analyzer.paths import data_dir

MODIFIERS = {
    "KEY_LEFTCTRL": "CTRL", "KEY_RIGHTCTRL": "CTRL",
    "KEY_LEFTSHIFT": "SHIFT", "KEY_RIGHTSHIFT": "SHIFT",
    "KEY_LEFTALT": "ALT", "KEY_RIGHTALT": "ALT",
    "KEY_LEFTMETA": "META", "KEY_RIGHTMETA": "META",
}

DEFAULTS = {
    "version": "uncalibrated",
    "rules": {
        "R01": {"enabled": True, "classes": sorted(RISKY_WITH_HID)},
        "R02": {"enabled": True},
        "R03": {"enabled": True},
        "R04": {"enabled": True, "fields": list(TUPLE_FIELDS)},
        "R05": {"enabled": True},
        "R06": {"enabled": True, "devices": [], "delay_ms": None,
                "clear_after_keys": None},
        "R07": {"enabled": True, "interval_ms": 20, "keys": 3},
        "R08": {"enabled": True, "variation": None, "window": None},
        "R09": {"enabled": True, "age_ms": None},
        "R10": {"enabled": True, "idle_ms": None},
        "R11": {"enabled": True, "count": None, "window_ms": None,
                "block_ms": None},
        "R12": {"enabled": True, "reference_ms": None, "limit": None},
    },
    "chords": ["META+R", "ALT+F2", "CTRL+ALT+T"],
    # "builtin" is any keyboard that is neither USB nor virtual. Other
    # entries are registry record ids, e.g. "046d:c31c:sn=1234".
    "trusted_keyboards": ["builtin"],
    "confirm_key": "KEY_F12",
    "limits": {"prompt_timeout_ms": 60000, "code_attempts": 5,
               "queue_events": 512, "queue_age_ms": 60000,
               "release_interval_ms": 0},
}

# Without these a rule has nothing to compare against. R09 is not listed: it
# still covers keyboards on probation when no age is set.
REQUIRED = {
    "R06": ("delay_ms",),
    "R07": ("interval_ms", "keys"),
    "R08": ("variation", "window"),
    "R10": ("idle_ms",),
    "R11": ("count", "window_ms", "block_ms"),
    "R12": ("reference_ms", "limit"),
}

MAX_WINDOW = 256
COUNTS = {"keys": (2, MAX_WINDOW), "window": (2, MAX_WINDOW),
          "count": (1, 1000), "clear_after_keys": (1, 10 ** 6),
          "code_attempts": (1, 20), "queue_events": (1, 10 ** 5)}
MAY_BE_ZERO = {"delay_ms", "release_interval_ms"}


class PolicyError(ValueError):
    pass


def parse_chord(text):
    """'CTRL+ALT+T' -> (frozenset({'CTRL', 'ALT'}), 'KEY_T')"""
    parts = [p.strip().upper() for p in str(text).split("+")]
    if not all(parts):
        raise PolicyError(f"bad chord {text!r}")
    modifiers = frozenset(parts[:-1])
    if not modifiers <= set(MODIFIERS.values()):
        raise PolicyError(f"bad modifier in chord {text!r}")
    return modifiers, f"KEY_{parts[-1]}"


def _check_number(where, name, value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value):
        raise PolicyError(f"{where}.{name} must be a number")
    if name in COUNTS:
        low, high = COUNTS[name]
        if not isinstance(value, int) or not low <= value <= high:
            raise PolicyError(
                f"{where}.{name} must be a whole number from {low} to {high}")
    elif value < 0 or (value == 0 and name not in MAY_BE_ZERO):
        raise PolicyError(f"{where}.{name} must be positive")


def _check_strings(where, value, allowed=None):
    if not isinstance(value, list) or \
            not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of strings")
    if allowed is not None and not set(value) <= set(allowed):
        raise PolicyError(f"{where} has an unknown entry")


def _merge(default, given, where):
    if not isinstance(given, dict):
        raise PolicyError(f"{where} must be an object")
    unknown = set(given) - set(default)
    if unknown:
        raise PolicyError(f"unknown setting {where}.{sorted(unknown)[0]}")
    return {**default, **given}


class Policy:
    def __init__(self, data=None):
        merged = _merge(copy.deepcopy(DEFAULTS), data or {}, "policy")
        rules = _merge(DEFAULTS["rules"], merged["rules"], "rules")
        merged["rules"] = {
            name: _merge(DEFAULTS["rules"][name], rule, name)
            for name, rule in rules.items()}
        merged["limits"] = _merge(DEFAULTS["limits"], merged["limits"],
                                  "limits")
        self._validate(merged)

        self.data = merged
        self.rules = merged["rules"]
        self.limits = merged["limits"]
        self.version = merged["version"]
        self.confirm_key = merged["confirm_key"]
        self.trusted_keyboards = frozenset(merged["trusted_keyboards"])
        self.chords = [(text, *parse_chord(text)) for text in merged["chords"]]
        self.hash = hashlib.sha256(json.dumps(
            merged, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    @staticmethod
    def _validate(data):
        if not isinstance(data["version"], str):
            raise PolicyError("version must be text")
        if not str(data["confirm_key"]).startswith("KEY_"):
            raise PolicyError("confirm_key must be a key name like KEY_F12")
        _check_strings("chords", data["chords"])
        _check_strings("trusted_keyboards", data["trusted_keyboards"])
        for name, rule in data["rules"].items():
            for key, value in rule.items():
                if key == "enabled":
                    if not isinstance(value, bool):
                        raise PolicyError(f"{name}.enabled must be true/false")
                elif key == "fields":
                    _check_strings(f"{name}.{key}", value, TUPLE_FIELDS)
                elif key in ("classes", "devices"):
                    _check_strings(f"{name}.{key}", value)
                elif value is not None:
                    _check_number(name, key, value)
        for key, value in data["limits"].items():
            _check_number("limits", key, value)

    def active(self, name):
        rule = self.rules[name]
        return rule["enabled"] and all(
            rule[key] is not None for key in REQUIRED.get(name, ()))

    def uncalibrated(self):
        """Rules that are switched on but have no measured parameters yet."""
        return [name for name, rule in self.rules.items()
                if rule["enabled"] and not self.active(name)]

    def disabled(self):
        """Rules the administrator switched off."""
        return [n for n, rule in self.rules.items() if not rule["enabled"]]

    def partial(self):
        """R09 without an age only covers keyboards on probation."""
        return ["R09"] if self.active("R09") \
            and self.rules["R09"]["age_ms"] is None else []


class PolicyStore:
    """Loads the policy file and keeps the last valid one if it goes bad."""

    def __init__(self, path=None):
        self.path = Path(path or data_dir() / "shield_policy.json")
        self.policy = Policy()
        self._seen = None

    def reload(self):
        """
        Re-read the file if it changed. Returns None when nothing changed,
        otherwise {"ok": bool, ...} for the log.
        """
        try:
            info = os.stat(self.path)
            stamp = (info.st_mtime_ns, info.st_size, info.st_mode, info.st_uid)
        except FileNotFoundError:
            info = stamp = "missing"
        if stamp == self._seen:
            return None
        first, self._seen = self._seen is None, stamp

        if stamp == "missing":
            # Deleting the file must not silently relax a running policy.
            return None if first else {"ok": False,
                                       "error": "policy file was removed"}
        try:
            if os.name == "posix" and (info.st_mode & 0o022 or
                                       info.st_uid not in (0, os.geteuid())):
                raise PolicyError("policy file is writable by other users")
            self.policy = Policy(
                json.loads(self.path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as error:
            return {"ok": False, "error": str(error)}
        return {"ok": True}
