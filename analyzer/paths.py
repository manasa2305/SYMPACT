
# SYMPACT - Data locations
#
# Development default: ./reports. The service sets SYMPACT_DATA_DIR to an
# admin-only folder (C:\ProgramData\SYMPACT or /var/lib/sympact) so normal
# users cannot edit the registry, keys or audit log.

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def data_dir():
    return Path(os.environ.get("SYMPACT_DATA_DIR") or BASE_DIR / "reports")
