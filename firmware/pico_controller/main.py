
# SYMPACT - Pico Trust-State Controller

from machine import Pin
import sys
import time

led = Pin("LED", Pin.OUT)

state = "UNTRUSTED"

print("SYMPACT_CONTROLLER_READY")

while True:
    command = sys.stdin.readline().strip().upper()

    if command == "STATUS":
        print("CURRENT_STATE:" + state)

    elif command in ("UNTRUSTED", "TESTING", "SAFE", "BLOCKED"):
        state = command

        if state == "SAFE":
            led.on()
        elif state == "TESTING":
            led.toggle()
        else:
            led.off()

        print("STATE_CHANGED:" + state)

    elif command:
        print("ERROR:UNKNOWN_COMMAND")

    time.sleep(0.05)
