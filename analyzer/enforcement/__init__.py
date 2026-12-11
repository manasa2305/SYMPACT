
# SYMPACT - Enforcement layer
#
# Blocks unapproved USB devices *before* a driver binds, so a BadUSB board
# types nothing, then lets approved devices in.
#
#   Windows: Device Installation Restriction policy (layered evaluation, deny
#            the USB/HID/keyboard/mouse setup classes, allow by instance ID)
#   Linux:   kernel USB authorization (authorized_default = 0)

import sys


def get_enforcer(**kwargs):
    if sys.platform.startswith("win"):
        from analyzer.enforcement.windows import WindowsPolicyEnforcer
        return WindowsPolicyEnforcer(**kwargs)
    from analyzer.enforcement.linux import LinuxSysfsEnforcer
    return LinuxSysfsEnforcer(**kwargs)
