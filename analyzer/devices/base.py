
# SYMPACT - Device source interface

import time


class DeviceEvent:
    ADDED = "added"
    REMOVED = "removed"

    def __init__(self, action, device, transport=None):
        self.action = action
        self.device = device
        self.transport = transport
        self.time = time.time()

    def __repr__(self):
        return f"DeviceEvent({self.action}, {self.device.get('record_hint')})"


class DeviceSource:
    """Base class. Subclasses implement enumerate() and may override watch()."""

    name = "generic"
    poll_interval_s = 0.25

    def enumerate(self):
        """Return a list of (identity, transport) pairs."""
        raise NotImplementedError

    @staticmethod
    def _key(device):
        return device.get("instance_id") or (
            f"{device.get('vendor_id')}:{device.get('product_id')}"
            f"@{device.get('port_path')}#{device.get('serial')}"
        )

    def watch(self, callback, stop_event, initial=False):
        """
        Call callback(DeviceEvent) on every arrival and removal until
        stop_event is set. The default implementation diffs enumerate()
        results, so a device that re-enumerates (for example a Rubber Ducky
        switching ATTACKMODE) produces a removal and a new arrival, as long
        as it stays away for longer than one poll interval.
        """
        known = {}
        first = True
        while not stop_event.is_set():
            current = {}
            for device, transport in self.enumerate():
                if "error" in device:
                    continue
                current[self._key(device)] = (device, transport)

            for key in current.keys() - known.keys():
                if first and not initial:
                    continue
                device, transport = current[key]
                callback(DeviceEvent(DeviceEvent.ADDED, device, transport))
            for key in known.keys() - current.keys():
                callback(DeviceEvent(DeviceEvent.REMOVED, known[key][0]))

            known = current
            first = False
            stop_event.wait(self.poll_interval_s)
