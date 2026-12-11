
# SYMPACT - Linux device source (PyUSB for identity, udev for hotplug)

from analyzer.crypto_auth import UsbControlTransport
from analyzer.devices.base import DeviceEvent, DeviceSource


class LinuxDeviceSource(DeviceSource):
    name = "linux"

    def enumerate(self):
        from analyzer.usb_identity import iter_usb_devices
        results = []
        for identity, usb_device in iter_usb_devices():
            transport = UsbControlTransport(usb_device) if usb_device else None
            results.append((identity, transport))
        return results

    def _lookup(self, busnum, devnum):
        import usb.core
        from analyzer.usb_identity import describe_device
        device = usb.core.find(bus=busnum, address=devnum)
        if device is None:
            return None, None
        return describe_device(device), UsbControlTransport(device)

    def watch(self, callback, stop_event, initial=False):
        """Event-driven with pyudev when installed, else polling."""
        try:
            import pyudev
        except ImportError:
            return super().watch(callback, stop_event, initial)

        if initial:
            for device, transport in self.enumerate():
                if "error" not in device:
                    callback(DeviceEvent(DeviceEvent.ADDED, device, transport))

        context = pyudev.Context()
        monitor = pyudev.Monitor.from_netlink(context)
        monitor.filter_by(subsystem="usb", device_type="usb_device")
        seen = {}
        while not stop_event.is_set():
            event = monitor.poll(timeout=0.5)
            if event is None:
                continue
            path = event.sys_path
            if event.action == "add":
                try:
                    busnum = int(event.attributes.asstring("busnum"))
                    devnum = int(event.attributes.asstring("devnum"))
                except (KeyError, ValueError):
                    continue
                device, transport = self._lookup(busnum, devnum)
                if device is not None:
                    seen[path] = device
                    callback(DeviceEvent(DeviceEvent.ADDED, device, transport))
            elif event.action == "remove" and path in seen:
                callback(DeviceEvent(DeviceEvent.REMOVED, seen.pop(path)))
