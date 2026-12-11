
# SYMPACT - Windows enforcer (Device Installation Restriction policy)
#
# Needs an elevated (Administrator / SYSTEM) process. Test in a VM with
# snapshots first: a wrong allow list can block your own keyboard and mouse.
# Break-glass: `python -m analyzer.enforce recover`, or in Safe Mode delete
# HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions.

import ctypes
import os
import subprocess
import time

from analyzer.devices.windows_ids import is_valid_instance_id
from analyzer.enforcement import windows_policy as policy
from analyzer.enforcement.base import EnforcementError, Enforcer

CM_DISABLE_PERSIST = 0x00000008


class WinRegistry:
    """HKLM access through winreg (64-bit view)."""

    def __init__(self):
        import winreg
        self.winreg = winreg
        self.access = winreg.KEY_WOW64_64KEY

    def read_values(self, key):
        winreg = self.winreg
        values = {}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                                winreg.KEY_READ | self.access) as handle:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(handle, index)
                    except OSError:
                        break
                    values[name] = value
                    index += 1
        except FileNotFoundError:
            pass
        return values

    def set_value(self, key, name, value):
        winreg = self.winreg
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0,
                                winreg.KEY_SET_VALUE | self.access) as handle:
            kind = winreg.REG_DWORD if isinstance(value, int) else winreg.REG_SZ
            winreg.SetValueEx(handle, name, 0, kind, value)

    def delete_value(self, key, name):
        winreg = self.winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                                winreg.KEY_SET_VALUE | self.access) as handle:
                winreg.DeleteValue(handle, name)
        except FileNotFoundError:
            pass

    def delete_key(self, key):
        winreg = self.winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                                winreg.KEY_READ | self.access) as handle:
                subkeys = []
                index = 0
                while True:
                    try:
                        subkeys.append(winreg.EnumKey(handle, index))
                    except OSError:
                        break
                    index += 1
            for sub in subkeys:
                self.delete_key(key + "\\" + sub)
            winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, key, self.access, 0)
        except FileNotFoundError:
            pass


def pnputil(*args):
    """Run pnputil with an argument list (never a shell string)."""
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                       "System32", "pnputil.exe")
    result = subprocess.run([exe, *args], shell=False, capture_output=True,
                            text=True, timeout=60)
    return result.returncode, result.stdout + result.stderr


class WindowsPolicyEnforcer(Enforcer):
    name = "windows-device-installation-policy"

    def __init__(self, dry_run=False, registry=None, cfgmgr=None,
                 runner=None, extra_classes=()):
        super().__init__(dry_run)
        self.registry = registry or (policy.MemoryRegistry() if dry_run
                                     else WinRegistry())
        self._cm = cfgmgr
        self.run = runner or pnputil
        self.extra_classes = tuple(extra_classes)

    @property
    def cm(self):
        if self._cm is None:
            from analyzer.devices.windows import CfgMgr
            self._cm = CfgMgr()
        return self._cm

    # ---------------------------------------------------------------- helpers

    def _rescan(self, instance_id):
        if not is_valid_instance_id(instance_id):
            raise EnforcementError(f"Malformed instance ID {instance_id!r}")
        return self._do(f"pnputil /scan-devices /instanceid {instance_id}",
                        self.run, "/scan-devices", "/instanceid", instance_id)

    def _present_ids(self):
        ids = []
        for enumerator in ("USB", "HID"):
            ids += [i for i in self.cm.device_ids(enumerator)
                    if is_valid_instance_id(i)]
        return ids

    def _stale_ids(self):
        """Devnodes installed earlier but not attached now: they would
        bypass the policy if that device came back, so remove them."""
        present = {i.lower() for i in self._present_ids()}
        stale = []
        for enumerator in ("USB", "HID"):
            for instance_id in self.cm.device_ids(enumerator,
                                                  present_only=False):
                if instance_id.lower() not in present and \
                        is_valid_instance_id(instance_id):
                    stale.append(instance_id)
        return stale

    def _hid_children_of(self, parent_ids):
        """Present HID\\ devnodes whose ancestor is one of parent_ids."""
        wanted = {p.lower() for p in parent_ids}
        children = []
        for instance_id in self.cm.device_ids("HID"):
            devinst = self.cm.locate(instance_id)
            node, depth = devinst, 0
            while node and depth < 4:
                node = self.cm.parent(node)
                parent_id = self.cm.instance_id(node) if node else None
                if parent_id and parent_id.lower() in wanted:
                    children.append(instance_id)
                    break
                depth += 1
        return children

    # ------------------------------------------------------------- interface

    def bootstrap(self, devices=None):
        """
        1. remove stale USB/HID devnodes, 2. allow every attached USB/HID
        devnode (controllers, hubs, your keyboard and mouse), 3. turn on the
        layered class deny. Devices attached now stay usable.
        """
        for instance_id in self._stale_ids():
            self._do(f"pnputil /remove-device {instance_id}",
                     self.run, "/remove-device", instance_id)
        present = self._present_ids()
        if not present:
            raise EnforcementError(
                "No attached USB/HID devices found; refusing to enable "
                "blocking (it could lock out every input device).")
        self._do(f"allow {len(present)} attached devnodes",
                 policy.add_allowed_ids, self.registry, present)
        self._do("enable layered deny of USB/HID/keyboard/mouse classes",
                 policy.enable_blocking, self.registry, self.extra_classes)
        return present

    def allow(self, device, wait_children_s=5.0):
        parent = device.get("instance_id")
        ids = [parent] + list(device.get("child_instance_ids") or [])
        self._do(f"allow {parent} (+{len(ids) - 1} interfaces)",
                 policy.add_allowed_ids, self.registry, ids)
        self._rescan(parent)

        # The HID collections below an approved interface only appear after
        # it installs; they are approved because they descend from it.
        if self.dry_run:
            return ids
        deadline = time.monotonic() + wait_children_s
        approved = list(ids)
        while time.monotonic() < deadline:
            new = [c for c in self._hid_children_of(approved)
                   if c.lower() not in {a.lower() for a in approved}]
            if new:
                policy.add_allowed_ids(self.registry, new)
                approved += new
                for child in new:
                    self._rescan(child)
            time.sleep(0.5)
        return approved

    def revoke(self, device):
        ids = [device.get("instance_id")] + list(
            device.get("child_instance_ids") or [])
        self._do(f"revoke {ids[0]}", policy.remove_allowed_ids,
                 self.registry, ids)
        # Without removing the devnode it stays installed and would bypass
        # the policy next time.
        for instance_id in ids:
            if is_valid_instance_id(instance_id):
                self._do(f"pnputil /remove-device {instance_id}",
                         self.run, "/remove-device", instance_id)

    def contain(self, device):
        """
        Post-input fallback for a devnode that was already installed:
        disable its parent persistently. The agent should also call
        LockWorkStation so leaked keys land on the lock screen.
        """
        instance_id = device.get("instance_id")
        if not is_valid_instance_id(instance_id):
            raise EnforcementError(f"Malformed instance ID {instance_id!r}")

        def disable():
            devinst = self.cm.locate(instance_id)
            if devinst is None:
                return False
            dll = ctypes.WinDLL("cfgmgr32.dll")
            return dll.CM_Disable_DevNode(devinst, CM_DISABLE_PERSIST) == 0
        return self._do(f"CM_Disable_DevNode({instance_id}, PERSIST)", disable)

    def recover(self):
        self._do("delete DeviceInstall\\Restrictions policy",
                 policy.remove_policy, self.registry)
        self._do("pnputil /scan-devices", self.run, "/scan-devices")

    def status(self):
        return {
            "enforcer": self.name,
            "blocking_enabled": policy.blocking_enabled(self.registry),
            "allowed_instance_ids": len(policy.allowed_ids(self.registry)),
            "dry_run": self.dry_run,
        }
