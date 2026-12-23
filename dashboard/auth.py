import hashlib
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

from dashboard.config import settings
from dashboard.database import get_db

security = HTTPBearer()

ROLES = {"admin", "analyst", "viewer"}
ROLE_PERMISSIONS = {
    "admin": {"read", "write", "manage_users", "manage_trust", "manage_enforcement"},
    "analyst": {"read", "write", "manage_trust"},
    "viewer": {"read"},
}

_rate_limits: dict[str, list[float]] = {}


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())


def create_access_token(user_id: int, username: str, role: str) -> str:
    expires = datetime.now(timezone.utc) + timedelta(
        minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": expires,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, settings.SECRET_KEY,
                          algorithms=[settings.ALGORITHM])
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    payload = decode_token(credentials.credentials)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    with get_db() as db:
        user = db.execute(
            "SELECT * FROM users WHERE id=? AND is_active=1",
            (int(user_id),),
        ).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return dict(user)


def require_role(*roles):
    flat = []
    for r in roles:
        if isinstance(r, (list, tuple, set)):
            flat.extend(r)
        else:
            flat.append(r)

    def checker(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] not in flat:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user['role']}' lacks permission for this action",
            )
        return user
    return checker


def require_permission(permission: str):
    def checker(user: dict = Depends(get_current_user)) -> dict:
        user_perms = ROLE_PERMISSIONS.get(user["role"], set())
        if permission not in user_perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission}' required",
            )
        return user
    return checker


def check_rate_limit(client_id: str) -> bool:
    now = time.monotonic()
    window = settings.RATE_LIMIT_WINDOW_SECONDS
    limit = settings.RATE_LIMIT_REQUESTS

    timestamps = _rate_limits.get(client_id, [])
    timestamps = [t for t in timestamps if now - t < window]
    if len(timestamps) >= limit:
        return False
    timestamps.append(now)
    _rate_limits[client_id] = timestamps
    return True


def create_initial_admin(
    username: str = "admin",
    password: str | None = None,
):
    import os
    password = password or os.environ.get("SYMPACT_ADMIN_PASSWORD", "sympact-admin")
    with get_db() as db:
        existing = db.execute(
            "SELECT id FROM users WHERE username=?", (username,)
        ).fetchone()
        if existing:
            return
        db.execute(
            """INSERT INTO users (username, email, password_hash, role, is_active,
               created_at) VALUES (?, ?, ?, 'admin', 1, ?)""",
            (
                username,
                None,
                hash_password(password),
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
