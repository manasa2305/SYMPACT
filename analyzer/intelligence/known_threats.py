from datetime import datetime, timezone
from typing import Optional

from analyzer.intelligence.provider import IntelProvider, IntelResult

KNOWN_HID_ATTACK_DEVICES = {
    "16c0:0477": {
        "name": "Digispark ATtiny85",
        "indicators": [
            "Digispark / Teensy-compatible microcontroller",
            "Commonly used for USB HID injection attacks",
            "Supports automated keystroke payloads",
        ],
    },
    "1b4f:9206": {
        "name": "SparkFun Pro Micro",
        "indicators": [
            "Arduino-compatible HID-capable microcontroller",
            "Frequently used in custom HID injection tools",
        ],
    },
    "2e8a:0005": {
        "name": "Raspberry Pi Pico (HID mode)",
        "indicators": [
            "Raspberry Pi Pico in USB HID device mode",
            "Supports CircuitPython HID payloads",
            "Common platform for HID attack research",
        ],
    },
    "2341:8037": {
        "name": "Arduino Micro",
        "indicators": [
            "Arduino Micro with native USB HID support",
            "Capable of emulating keyboard and mouse",
            "Used in HID injection proof-of-concept tools",
        ],
    },
}

_ADVISORY = (
    "This VID:PID is associated with devices commonly used in security "
    "research and HID injection. This does NOT confirm malicious intent. "
    "These are legitimate development boards that can also be programmed "
    "as attack tools. Verify the device's purpose before trusting it."
)


class KnownThreatProvider(IntelProvider):
    name = "sympact-known-threats"

    def lookup_device(self, vendor_id: str, product_id: str) -> Optional[IntelResult]:
        key = f"{vendor_id.lower()}:{product_id.lower()}"
        entry = KNOWN_HID_ATTACK_DEVICES.get(key)
        if entry is None:
            return None
        return IntelResult(
            source=self.name,
            confidence=0.3,
            is_known_malicious=False,
            indicators=list(entry["indicators"]),
            advisories=[_ADVISORY],
            reputation_score=0.5,
            last_updated=datetime.now(timezone.utc).isoformat(),
        )

    def is_available(self) -> bool:
        return True
