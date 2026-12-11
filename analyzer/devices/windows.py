
# SYMPACT - Windows device source (CfgMgr32 through ctypes)
#
# Reads the PnP device tree directly instead of spawning PowerShell, which is
# both faster and immune to the command-injection risk of putting
# device-supplied IDs into a command string. It also sees devices that
# Windows refused to install because of the Device Installation policy:
# those are present but have a problem code and no driver.

import ctypes
import hashlib
import json
import uuid
from ctypes import wintypes

from analyzer.devices.base import DeviceSource
from analyzer.devices.windows_ids import (
    bcd_from_hardware_ids,
    classes_from_compatible_ids,
    group_composite,
    is_valid_instance_id,
    parse_instance_id,
    port_from_location,
)

CR_SUCCESS = 0x00
CR_BUFFER_SMALL = 0x1A
CM_GETIDLIST_FILTER_ENUMERATOR = 0x00000001
CM_GETIDLIST_FILTER_PRESENT = 0x00000100
CM_LOCATE_DEVNODE_NORMAL = 0x00000000

# CM_DRP_* = SPDRP_* + 1
CM_DRP_DEVICEDESC = 0x01
CM_DRP_HARDWAREID = 0x02
CM_DRP_COMPATIBLEIDS = 0x03
CM_DRP_CLASSGUID = 0x09
CM_DRP_MFG = 0x0C
CM_DRP_LOCATION_INFORMATION = 0x0E
CM_DRP_LOCATION_PATHS = 0x24

DN_STARTED = 0x00000008
DN_HAS_PROBLEM = 0x00000400


class DEVPROPKEY(ctypes.Structure):
    _fields_ = [("fmtid", ctypes.c_byte * 16), ("pid", wintypes.ULONG)]


def _propkey(guid, pid):
    key = DEVPROPKEY()
    ctypes.memmove(key.fmtid, uuid.UUID(guid).bytes_le, 16)
    key.pid = pid
    return key


# The product string the device itself reported (USB iProduct).
DEVPKEY_Device_BusReportedDeviceDesc = _propkey(
    "540b947e-8b40-45bc-a8a2-6a0b894cbda2", 4
)


class CfgMgr:
    def __init__(self):
        self.dll = ctypes.WinDLL("cfgmgr32.dll")

    def device_ids(self, enumerator="USB", present_only=True):
        flags = CM_GETIDLIST_FILTER_ENUMERATOR
        if present_only:
            flags |= CM_GETIDLIST_FILTER_PRESENT
        size = wintypes.ULONG(0)
        for _ in range(5):
            if self.dll.CM_Get_Device_ID_List_SizeW(
                    ctypes.byref(size), enumerator, flags) != CR_SUCCESS:
                return []
            buffer = ctypes.create_unicode_buffer(size.value)
            result = self.dll.CM_Get_Device_ID_ListW(
                enumerator, buffer, size.value, flags)
            if result == CR_SUCCESS:
                raw = ctypes.wstring_at(ctypes.addressof(buffer), size.value)
                return [item for item in raw.split("\0") if item]
            if result != CR_BUFFER_SMALL:
                return []
        return []

    def locate(self, instance_id):
        devinst = wintypes.DWORD(0)
        if self.dll.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id,
                                       CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS:
            return None
        return devinst.value

    def instance_id(self, devinst):
        buffer = ctypes.create_unicode_buffer(512)
        if self.dll.CM_Get_Device_IDW(devinst, buffer, 512, 0) != CR_SUCCESS:
            return None
        return buffer.value

    def parent(self, devinst):
        parent = wintypes.DWORD(0)
        if self.dll.CM_Get_Parent(ctypes.byref(parent), devinst, 0) \
                != CR_SUCCESS:
            return None
        return parent.value

    def status(self, devinst):
        status, problem = wintypes.ULONG(0), wintypes.ULONG(0)
        if self.dll.CM_Get_DevNode_Status(ctypes.byref(status),
                                          ctypes.byref(problem),
                                          devinst, 0) != CR_SUCCESS:
            return None, None
        return status.value, problem.value

    def registry_property(self, devinst, prop):
        reg_type, size = wintypes.ULONG(0), wintypes.ULONG(0)
        self.dll.CM_Get_DevNode_Registry_PropertyW(
            devinst, prop, ctypes.byref(reg_type), None, ctypes.byref(size), 0)
        if size.value == 0:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        if self.dll.CM_Get_DevNode_Registry_PropertyW(
                devinst, prop, ctypes.byref(reg_type), buffer,
                ctypes.byref(size), 0) != CR_SUCCESS:
            return None
        text = buffer.raw[:size.value].decode("utf-16-le", errors="replace")
        if reg_type.value == 7:  # REG_MULTI_SZ
            return [item for item in text.split("\0") if item]
        return text.rstrip("\0")

    def string_property(self, devinst, key):
        prop_type, size = wintypes.ULONG(0), wintypes.ULONG(0)
        self.dll.CM_Get_DevNode_PropertyW(
            devinst, ctypes.byref(key), ctypes.byref(prop_type), None,
            ctypes.byref(size), 0)
        if size.value == 0:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        if self.dll.CM_Get_DevNode_PropertyW(
                devinst, ctypes.byref(key), ctypes.byref(prop_type), buffer,
                ctypes.byref(size), 0) != CR_SUCCESS:
            return None
        return buffer.raw[:size.value].decode("utf-16-le",
                                              errors="replace").rstrip("\0")


def build_identity(parent, children):
    """Combine a parent devnode record and its interface children."""
    parsed = parent["parsed"]
    classes = classes_from_compatible_ids(parent.get("compatible_ids"))
    for child in children:
        classes |= classes_from_compatible_ids(child.get("compatible_ids"))

    identity = {
        "vendor_id": parsed["vendor_id"],
        "product_id": parsed["product_id"],
        "bcd_device": bcd_from_hardware_ids(parent.get("hardware_ids")),
        # Windows does not expose the iManufacturer string; the INF
        # manufacturer is not device-supplied, so it is left out.
        "manufacturer": None,
        "product": parent.get("bus_reported_desc"),
        "serial": parsed["serial"],
        "interface_classes": sorted(classes),
        "port_path": port_from_location(parent.get("location_paths"),
                                        parent.get("location_information")),
        "instance_id": parent["instance_id"],
        "child_instance_ids": sorted(c["instance_id"] for c in children),
        "installed": parent.get("started", False),
        "problem_code": parent.get("problem"),
    }
    canonical = json.dumps({
        "vendor_id": identity["vendor_id"],
        "product_id": identity["product_id"],
        "manufacturer": identity["manufacturer"],
        "product": identity["product"],
    }, sort_keys=True)
    identity["fingerprint"] = hashlib.sha256(
        canonical.encode("utf-8")).hexdigest()
    return identity


class WindowsDeviceSource(DeviceSource):
    name = "windows"

    def __init__(self):
        self.cm = CfgMgr()

    def _record(self, instance_id):
        devinst = self.cm.locate(instance_id)
        if devinst is None:
            return None
        status, problem = self.cm.status(devinst)
        parent = self.cm.parent(devinst)
        return {
            "instance_id": instance_id,
            "parsed": parse_instance_id(instance_id),
            "parent_id": self.cm.instance_id(parent) if parent else None,
            "hardware_ids": self.cm.registry_property(devinst,
                                                      CM_DRP_HARDWAREID),
            "compatible_ids": self.cm.registry_property(devinst,
                                                        CM_DRP_COMPATIBLEIDS),
            "location_paths": self.cm.registry_property(devinst,
                                                        CM_DRP_LOCATION_PATHS),
            "location_information": self.cm.registry_property(
                devinst, CM_DRP_LOCATION_INFORMATION),
            "bus_reported_desc": self.cm.string_property(
                devinst, DEVPKEY_Device_BusReportedDeviceDesc),
            "started": bool(status and status & DN_STARTED),
            "problem": problem if status and status & DN_HAS_PROBLEM else None,
        }

    def enumerate(self):
        records = []
        for instance_id in self.cm.device_ids("USB"):
            if not is_valid_instance_id(instance_id):
                # Malformed or hostile IDs are reported, never used.
                records.append({"error": f"Rejected device ID {instance_id!r}"})
                continue
            record = self._record(instance_id)
            if record is not None:
                records.append(record)

        errors = [r for r in records if "error" in r]
        good = [r for r in records if "error" not in r]
        results = [(error, None) for error in errors]
        for group in group_composite(good).values():
            if group["parent"] is None:
                continue
            identity = build_identity(group["parent"], group["children"])
            # Reaching endpoint 0 on Windows needs a WinUSB interface; until
            # the trusted device exposes one, no crypto transport is used.
            results.append((identity, None))
        return results
