import time
import serial

PORT = "/dev/ttyACM0"
BAUD_RATE = 115200


def set_state(command):
    with serial.Serial(PORT, BAUD_RATE, timeout=2) as pico:
        time.sleep(2)
        pico.reset_input_buffer()
        pico.write((command.upper() + "\n").encode())
        pico.flush()

        response = pico.readline().decode(
            "utf-8", errors="replace"
        ).strip()

        print("Pico response:", response)


if __name__ == "__main__":
    print("1. UNTRUSTED")
    print("2. TESTING")
    print("3. SAFE")
    print("4. BLOCKED")

    choice = input("Choose a state: ").strip()

    states = {
        "1": "UNTRUSTED",
        "2": "TESTING",
        "3": "SAFE",
        "4": "BLOCKED",
    }

    if choice in states:
        set_state(states[choice])
    else:
        print("Invalid choice.")
