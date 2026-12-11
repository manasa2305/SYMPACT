
# SYMPACT - Platform device sources
#
# A device source lists attached USB devices as identity dicts (the same
# shape on every OS) and reports arrivals and removals. Windows reads the
# PnP tree through CfgMgr32, which also sees devices that Windows refused to
# install; Linux uses PyUSB and udev.

import sys


def get_device_source():
    if sys.platform.startswith("win"):
        from analyzer.devices.windows import WindowsDeviceSource
        return WindowsDeviceSource()
    from analyzer.devices.linux import LinuxDeviceSource
    return LinuxDeviceSource()
