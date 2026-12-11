# Blocking Before the Driver Loads

A Rubber Ducky can type about 25 ms after the host is ready. Disabling a device
after it appears loses that race. SYMPACT therefore stops new devices from getting
a driver at all, then admits them after approval.

> ⚠️ **Test in a VM with a snapshot first.** A wrong allow list can block your own
> keyboard and mouse. Keep a second way in (RDP, the laptop's internal keyboard)
> until you have verified bootstrap on that machine.

## Windows 11 (demo target)

Uses the built-in **Device Installation Restriction** policy under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`:

| Value | Setting | Why |
|---|---|---|
| `AllowDenyLayered` | 1 | Instance ID allow beats class deny |
| `DenyDeviceClasses` + list | 1 + HIDClass, Keyboard, Mouse, USB, USBDevice | New BadUSB devices land in these classes |
| `DenyDeviceClassesRetroactive` | 0 | Never touch installed devices (lockout risk) |
| `AllowInstanceIDs` + list | 1 + every attached devnode, then each approval | Bootstrap and approvals |
| `AllowAdminInstall` | 0 | Admins must not silently bypass the gate |

From an **elevated** prompt:

```bat
python -m analyzer.enforce bootstrap            :: dry run: prints the plan
python -m analyzer.enforce bootstrap --apply    :: trust attached devices, enable blocking
python -m analyzer.monitor --interactive --enforce
python -m analyzer.enforce status
```

Bootstrap first removes stale USB/HID devnodes with `pnputil /remove-device`. A
device that was installed before keeps its devnode and would bypass the policy.
On approval, the parent and its `&MI_xx` interfaces are added to the allow list and
`pnputil /scan-devices /instanceid <parent>` is run. The HID collections that appear
next are approved automatically because they descend from the approved parent.
Every instance ID is validated against a strict pattern and passed to `pnputil` as an
argument list (no shell, no PowerShell).

A device that was already installed and fails the crypto check is **contained**.
Its parent is disabled with `CM_Disable_DevNode(..., CM_DISABLE_PERSIST)`. That
happens after input starts, so it's a fallback only.

### Week-1 spike: does approval work without a reboot?

No Microsoft document says whether an allow-list change takes effect without a
reboot. Test it first:

```bat
python -m analyzer.enforce bootstrap --apply
python -m analyzer.enforce spike --apply
:: now plug in a device that has never been connected to this PC
```

It prints `installed N s after approval, no reboot needed` or says a replug/reboot
is needed. The result is written to the audit log. If a reboot is needed, fall back
to "blocked until replug/reboot" and report it honestly.

### Break-glass and uninstall

- `python -m analyzer.enforce recover --apply` deletes the whole policy key and
  rescans.
- If no input device works: boot into Safe Mode and delete
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`.
- **Run `recover` before uninstalling or before a Windows feature update.**
  Otherwise every new device stays blocked.

## Linux

`LinuxSysfsEnforcer` sets `authorized_default = 0` on every root hub. New devices
enumerate but are not configured, so no driver binds. Approval writes `1` to
`/sys/bus/usb/devices/<port>/authorized`. Already-attached devices are untouched,
and `recover` sets `authorized_default` back to 1. This setting does not survive a
reboot. For persistence, use the boot parameter `usbcore.authorized_default=0` or
USBGuard.
