
# SYMPACT evaluation - count keystrokes that leaked through
#
#   python eval/count_leaked.py notepad_output.txt
#
# The counter payload types "1 2 3 ... 500 ". Every character that landed is
# a keystroke the defence failed to stop.

import re
import sys

PAYLOAD_TOTAL = 500


def expected_text(n=PAYLOAD_TOTAL):
    return "".join(f"{i} " for i in range(1, n + 1))


def analyse(text, total=PAYLOAD_TOTAL):
    numbers = [int(n) for n in re.findall(r"\d+", text)]
    return {
        "characters_leaked": len(text.rstrip("\r\n")),
        "highest_counter": max(numbers) if numbers else 0,
        "payload_characters": len(expected_text(total)),
        "complete_payload": text.strip() == expected_text(total).strip(),
    }


def main(argv):
    if len(argv) != 2:
        print("Usage: python eval/count_leaked.py <saved notepad file>")
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as file:
        result = analyse(file.read())
    for key, value in result.items():
        print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
