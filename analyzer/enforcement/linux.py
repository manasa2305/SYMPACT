
# SYMPACT - Linux enforcer (kernel USB authorization through sysfs)
#
# authorized_default = 0 on every root hub: new devices are enumerated but
# not configured, so no driver binds and no /dev/input node appears.
# Writing 1 to a device's `authorized` file admits it. Needs root.
# For a maintained daemon with persistent rules, USBGuard does the same
# thing; this enforcer keeps the project dependency-free.

import re
from pathlib import Path

from analyzer.enforcement.base import EnforcementError, Enforcer

SYSFS = Path("/sys/bus/usb/devices")
PORT_RE = re.compile(r"^\d+-\d+(\.\d+)*$")


class LinuxSysfsEnforcer(Enforcer):
    name = "linux-usb-authorization"

    def __init__(self, dry_run=False, sysfs=SYSFS):
        super().__init__(dry_run)
        self.sysfs = Path(sysfs)

    def _write(self, path, value):
        return self._do(f"echo {value} > {path}",
                        Path(path).write_text, str(value))

    def _roots(self):
        return sorted(self.sysfs.glob("usb[0-9]*"))

    def _device_path(self, device):
        port = device.get("port_path")
        if not port or not PORT_RE.match(port):
            raise EnforcementError(f"Bad or missing port path {port!r}")
        return self.sysfs / port

    def bootstrap(self, devices=None):
        roots = self._roots()
        if not roots:
            raise EnforcementError("No USB root hubs found in sysfs.")
        # Already-attached devices keep their authorization; only new
        # arrivals are held.
        for root in roots:
            self._write(root / "authorized_default", 0)
        return [r.name for r in roots]

    def allow(self, device):
        self._write(self._device_path(device) / "authorized", 1)

    def revoke(self, device):
        self._write(self._device_path(device) / "authorized", 0)

    def contain(self, device):
        self.revoke(device)

    def recover(self):
        for root in self._roots():
            self._write(root / "authorized_default", 1)

    def status(self):
        values = {}
        for root in self._roots():
            try:
                values[root.name] = (root / "authorized_default").read_text().strip()
            except OSError:
                values[root.name] = "?"
        return {
            "enforcer": self.name,
            "blocking_enabled": bool(values) and all(v == "0" for v in values.values()),
            "authorized_default": values,
            "dry_run": self.dry_run,
        }
