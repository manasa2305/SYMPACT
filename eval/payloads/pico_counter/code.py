# SYMPACT evaluation payload: Raspberry Pi Pico (CircuitPython + adafruit_hid).
# Harmless: types "1 2 3 ..." immediately after enumeration, no delay.
# Focus an empty Notepad window first, then count with eval/count_leaked.py.
# Optional: set SPOOF_VID_PID in boot.py (supervisor.set_usb_identification)
# to clone an approved keyboard for scenario S3 / C2.
# Use only on machines you own, for the SYMPACT evaluation.

import usb_hid
from adafruit_hid.keyboard import Keyboard
from adafruit_hid.keyboard_layout_us import KeyboardLayoutUS

keyboard = Keyboard(usb_hid.devices)
layout = KeyboardLayoutUS(keyboard)

for counter in range(1, 501):
    layout.write(f"{counter} ")
