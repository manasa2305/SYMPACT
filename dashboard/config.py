import os
import secrets
from pathlib import Path

from analyzer.paths import data_dir


class Settings:
    SECRET_KEY: str = os.environ.get("SYMPACT_SECRET_KEY", secrets.token_hex(32))
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    DB_PATH: Path = Path(os.environ.get(
        "SYMPACT_DB_PATH", str(data_dir() / "dashboard.db")))
    AUDIT_LOG_PATH: Path = data_dir() / "audit_log.jsonl"

    CORS_ORIGINS: list[str] = os.environ.get(
        "SYMPACT_CORS_ORIGINS", "http://localhost:3000").split(",")

    SERVICE_SOCKET: str = os.environ.get("SYMPACT_SERVICE_SOCKET", "")

    MAX_WS_CONNECTIONS: int = 50
    WS_HEARTBEAT_SECONDS: int = 30

    RATE_LIMIT_REQUESTS: int = 100
    RATE_LIMIT_WINDOW_SECONDS: int = 60


settings = Settings()
