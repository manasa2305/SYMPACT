import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional


class IntelCache:
    def __init__(self, cache_dir: Path, default_ttl_seconds: int = 3600):
        self.cache_dir = Path(cache_dir)
        self.default_ttl_seconds = default_ttl_seconds
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get(self, key: str) -> Optional[dict]:
        path = self._path(key)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            expires_at = datetime.fromisoformat(data["expires_at"])
            if datetime.now(timezone.utc) > expires_at:
                path.unlink(missing_ok=True)
                return None
            return data["data"]
        except (json.JSONDecodeError, KeyError, ValueError, OSError):
            path.unlink(missing_ok=True)
            return None

    def set(self, key: str, value: dict, ttl_seconds: Optional[int] = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        now = datetime.now(timezone.utc)
        entry = {
            "data": value,
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=ttl)).isoformat(),
        }
        path = self._path(key)
        fd, tmp = tempfile.mkstemp(dir=self.cache_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(entry, f)
            os.replace(tmp, path)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def invalidate(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    def clear_expired(self) -> int:
        removed = 0
        now = datetime.now(timezone.utc)
        for path in self.cache_dir.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                expires_at = datetime.fromisoformat(data["expires_at"])
                if now > expires_at:
                    path.unlink(missing_ok=True)
                    removed += 1
            except (json.JSONDecodeError, KeyError, ValueError, OSError):
                path.unlink(missing_ok=True)
                removed += 1
        return removed
