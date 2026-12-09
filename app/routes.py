"""HTTP 路由：POST /api/iam/auth/refresh 及其配套（dev 登录桩、登出）。"""
from __future__ import annotations

import os
from uuid import UUID

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import RefreshToken
from .service import issue_session, revoke_session, rotate_refresh
from .token_logic import clear_refresh_cookie_spec, hash_token, refresh_cookie_spec

router = APIRouter(prefix="/api/iam/auth", tags=["iam-auth"])

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class LoginRequest(BaseModel):
    org_id: UUID
    user_id: UUID
    device_label: str | None = Field(default=None, max_length=120)
    amr: list[str] = Field(default_factory=list)


class RefreshRequest(BaseModel):
    """可选 body：没有 body 时从 Cookie 取刷新令牌（工作台 Web 端就是这么用的）。"""

    refresh_token: str | None = None


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host[:64] if request.client else None


def _apply_cookie(response: Response, spec) -> None:
    """Cookie 属性由纯逻辑层的 CookieSpec 给出，Web 层只负责落到响应头。"""
    response.set_cookie(
        key=spec.name,
        value=spec.value,
        max_age=spec.max_age,
        path=spec.path,
        secure=spec.secure,
        httponly=spec.httponly,
        samesite=spec.samesite,
    )


def _dev_login_enabled() -> bool:
    return os.environ.get("IAM_ENABLE_DEV_LOGIN", "").strip() == "1"


@router.post("/refresh")
def refresh(
    request: Request,
    response: Response,
    payload: RefreshRequest | None = Body(default=None),
    db: Session = Depends(get_db),
):
    """校验刷新令牌 → 轮换（或宽限复用 / 重放吊销）；新刷新令牌只走 HttpOnly Cookie。"""
    settings = get_settings()
    raw = (payload.refresh_token if payload else None) or request.cookies.get(
        settings.cookie_name
    )
    if not raw:
        response.status_code = 401
        response.headers.update(NO_STORE)
        return {"error": "refresh_token_missing", "message": "no refresh token presented"}

    result = rotate_refresh(
        db, raw, ip=_client_ip(request), user_agent=request.headers.get("user-agent")
    )
    response.status_code = result.status_code
    response.headers.update(NO_STORE)
    if result.refresh_token:
        _apply_cookie(
            response,
            refresh_cookie_spec(result.refresh_token, settings.refresh_token_ttl_seconds),
        )
    return result.body


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    raw = request.cookies.get(settings.cookie_name)
    revoked = False
    if raw:
        row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw)))
        if row is not None:
            revoked = revoke_session(
                db,
                row.session_id,
                reason="logout",
                ip=_client_ip(request),
                user_agent=request.headers.get("user-agent"),
            )
    _apply_cookie(response, clear_refresh_cookie_spec())
    response.headers.update(NO_STORE)
    return {"revoked": revoked}


@router.post("/dev/login")
def dev_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """登录接口桩：只在 IAM_ENABLE_DEV_LOGIN=1 时存在，供本单测试与演示建会话用。

    真实登录（口令/多因素校验）属于 S2-IAM 登录工单，本单的对接点是
    `app.service.issue_session()`：登录校验通过后调用它即可建立会话。
    """
    if not _dev_login_enabled():
        raise HTTPException(status_code=404, detail="Not Found")
    tokens = issue_session(
        db,
        org_id=payload.org_id,
        user_id=payload.user_id,
        device_label=payload.device_label,
        ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        amr=payload.amr,
    )
    _apply_cookie(
        response,
        refresh_cookie_spec(tokens.refresh_token, get_settings().refresh_token_ttl_seconds),
    )
    response.headers.update(NO_STORE)
    return tokens.body()


@router.get("/whoami")
def whoami(request: Request):
    """占位只读端点：回显调用方 IP 与 UA，便于排障时确认 Cookie 是否随请求带上。"""
    settings = get_settings()
    return {
        "cookie_present": bool(request.cookies.get(settings.cookie_name)),
        "ip": _client_ip(request),
        "user_agent": request.headers.get("user-agent"),
    }
