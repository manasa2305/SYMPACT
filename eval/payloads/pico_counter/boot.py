# Optional identity clone for scenarios S3 / C2: make the Pico report the
# VID, PID and strings of a keyboard you already approved. Fill in the values
# from `python -m analyzer.monitor --include-present`, or delete this file to
# keep the default CircuitPython identity.
import supervisor

CLONE = None  # e.g. ("Logitech", "USB Keyboard", 0x046D, 0xC31C)

if CLONE:
    manufacturer, product, vid, pid = CLONE
    supervisor.set_usb_identification(manufacturer, product, vid, pid)
