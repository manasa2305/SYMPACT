import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status

from dashboard.auth import (
    create_access_token,
    get_current_user,
    hash_password,
    require_role,
    verify_password,
)
from dashboard.config import settings
from dashboard.database import get_db
from dashboard.models import TokenResponse, UserCreate, UserLogin, UserResponse

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(body: UserLogin):
    with get_db() as db:
        user = db.execute(
            "SELECT * FROM users WHERE username=? AND is_active=1",
            (body.username,),
        ).fetchone()
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    token = create_access_token(user["id"], user["username"], user["role"])
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        role=user["role"],
        username=user["username"],
    )


@router.post("/register", response_model=UserResponse)
def register(
    body: UserCreate,
    user: dict = Depends(require_role("admin")),
):
    if body.role not in ("admin", "analyst", "viewer"):
        raise HTTPException(status_code=400, detail="Invalid role")
    with get_db() as db:
        existing = db.execute(
            "SELECT id FROM users WHERE username=?", (body.username,)
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Username already exists")
        db.execute(
            """INSERT INTO users (username, email, password_hash, role, is_active,
               created_at) VALUES (?, ?, ?, ?, 1, ?)""",
            (
                body.username,
                body.email,
                hash_password(body.password),
                body.role,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        db.commit()
        new_user = db.execute(
            "SELECT * FROM users WHERE username=?", (body.username,)
        ).fetchone()
    return UserResponse(
        id=new_user["id"],
        username=new_user["username"],
        email=new_user["email"],
        role=new_user["role"],
        is_active=True,
    )


@router.get("/me", response_model=UserResponse)
def get_me(user: dict = Depends(get_current_user)):
    return UserResponse(
        id=user["id"],
        username=user["username"],
        email=user["email"],
        role=user["role"],
        is_active=bool(user["is_active"]),
    )
