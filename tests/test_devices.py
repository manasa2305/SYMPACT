
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from analyzer.devices import windows_ids as wid
from analyzer.devices.base import DeviceEvent, DeviceSource


class TestWindowsIds(unittest.TestCase):

    def test_parse_with_serial(self):
        parsed = wid.parse_instance_id(r"USB\VID_046D&PID_C31C\ABC123")
        self.assertEqual(parsed["vendor_id"], "046d")
        self.assertEqual(parsed["product_id"], "c31c")
        self.assertEqual(parsed["serial"], "ABC123")
        self.assertIsNone(parsed["interface"])

    def test_parse_without_serial(self):
        parsed = wid.parse_instance_id(r"USB\VID_046D&PID_C31C\5&2A3B4C&0&2")
        self.assertIsNone(parsed["serial"])

    def test_parse_interface(self):
        parsed = wid.parse_instance_id(r"USB\VID_046D&PID_C52B&MI_01\6&1&0&0001")
        self.assertEqual(parsed["interface"], "01")
        self.assertIsNone(parsed["serial"])

    def test_injection_strings_rejected(self):
        for bad in [
            r'USB\VID_046D&PID_C31C\A"; Remove-Item C:\ -Recurse',
            r"USB\VID_046D&PID_C31C\A B",
            r"USB\VID_046D&PID_C31C\$(calc)",
            "USB\\VID_046D&PID_C31C\\" + "A" * 300,
            "",
            None,
        ]:
            self.assertFalse(wid.is_valid_instance_id(bad), bad)
            with self.assertRaises(ValueError):
                wid.parse_instance_id(bad)

    def test_bcd_and_classes(self):
        self.assertEqual(wid.bcd_from_hardware_ids(
            [r"USB\VID_046D&PID_C31C&REV_6400", r"USB\VID_046D&PID_C31C"]),
            "6400")
        self.assertEqual(wid.classes_from_compatible_ids(
            [r"USB\Class_03&SubClass_01&Prot_01", r"USB\Class_03",
             r"USB\DevClass_00"]), {"03"})

    def test_port(self):
        self.assertEqual(wid.port_from_location(
            ["PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(2)", "ACPI(_SB_)#..."]),
            "PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(2)")
        self.assertEqual(wid.port_from_location(None, "Port_#0003.Hub_#0001"),
                         "hub1-port3")

    def test_group_composite(self):
        def rec(iid, parent=None, compat=None):
            return {"instance_id": iid, "parsed": wid.parse_instance_id(iid),
                    "parent_id": parent, "compatible_ids": compat or []}
        parent = rec(r"USB\VID_1234&PID_5678\SN1",
                     compat=[r"USB\COMPOSITE"])
        kbd = rec(r"USB\VID_1234&PID_5678&MI_00\7&1&0&0000",
                  parent=parent["instance_id"], compat=[r"USB\Class_03"])
        msc = rec(r"USB\VID_1234&PID_5678&MI_01\7&1&0&0001",
                  parent=parent["instance_id"], compat=[r"USB\Class_08"])
        groups = wid.group_composite([parent, kbd, msc])
        self.assertEqual(list(groups), [parent["instance_id"]])
        self.assertEqual(len(groups[parent["instance_id"]]["children"]), 2)

        from analyzer.devices.windows import build_identity
        identity = build_identity(parent, [kbd, msc])
        self.assertEqual(identity["interface_classes"], ["03", "08"])
        self.assertEqual(identity["serial"], "SN1")


class FakeSource(DeviceSource):
    name = "fake"
    poll_interval_s = 0.01

    def __init__(self, frames):
        self.frames = list(frames)
        self.last = []

    def enumerate(self):
        if self.frames:
            self.last = self.frames.pop(0)
        return [(d, None) for d in self.last]


def dev(serial, port="1-1"):
    return {"vendor_id": "1234", "product_id": "5678", "serial": serial,
            "port_path": port, "interface_classes": ["03"],
            "fingerprint": "fp", "bcd_device": "0100"}


class TestWatch(unittest.TestCase):

    def run_frames(self, frames, initial=False):
        source = FakeSource(frames)
        events, stop = [], threading.Event()

        def callback(event):
            events.append((event.action, event.device["serial"]))
            if not source.frames:
                stop.set()

        timer = threading.Timer(1.0, stop.set)
        timer.start()
        source.watch(callback, stop, initial=initial)
        timer.cancel()
        return events

    def test_arrival_and_reenumeration(self):
        events = self.run_frames([[dev("A")], [dev("A"), dev("B")],
                                  [dev("A")], [dev("A"), dev("B")]])
        self.assertEqual(events, [("added", "B"), ("removed", "B"),
                                  ("added", "B")])

    def test_initial_devices_optional(self):
        events = self.run_frames([[dev("A")], [dev("A")]], initial=True)
        self.assertEqual(events[0], ("added", "A"))


class TestMonitor(unittest.TestCase):

    def test_duplicate_detected_across_arrivals(self):
        from analyzer import monitor as mon
        tmp = Path(tempfile.mkdtemp())
        with mock.patch.object(mon, "log_event"), \
                mock.patch.object(mon, "load_baseline",
                                  return_value={"version": 2, "devices": {}}), \
                mock.patch.object(mon, "load_key_registry", return_value={}), \
                mock.patch("builtins.print"):
            m = mon.Monitor(FakeSource([]))
            first = m.handle(DeviceEvent("added", dev("X", "1-1")))
            second = m.handle(DeviceEvent("added", dev("X", "1-2")))
        self.assertFalse(first["duplicate_identity"])
        self.assertTrue(second["duplicate_identity"])
        self.assertEqual(second["verdict"], "NEEDS_APPROVAL")


if __name__ == "__main__":
    unittest.main()
