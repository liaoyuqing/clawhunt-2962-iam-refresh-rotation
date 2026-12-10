"""HTTP 路由：POST /api/iam/auth/refresh 及其配套（登出）。

本服务不提供任何开发登录端点：登录校验属于登录工单，登录成功后由服务端调用
`app.service.issue_session()` 建立会话；测试用同一函数直接建会话，不经过 HTTP 后门。
刷新令牌只从 HttpOnly Cookie 读取；请求体里出现任何令牌字段一律 400。
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import RefreshToken
from .service import revoke_session, rotate_refresh
from .token_logic import (
    access_cookie_spec,
    clear_access_cookie_spec,
    clear_refresh_cookie_spec,
    hash_token,
    refresh_cookie_spec,
)

router = APIRouter(prefix="/api/iam/auth", tags=["iam-auth"])

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
REQUEST_ID_HEADER = "X-Request-Id"
TOKEN_BODY_KEYS = frozenset(
    {"refresh_token", "refreshtoken", "token", "access_token", "accesstoken"}
)


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host[:64] if request.client else None


def _token_field(value) -> str | None:
    """递归找 JSON body 里的令牌字段名；找到即拒绝，绝不从 body 取令牌。"""
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in TOKEN_BODY_KEYS:
                return key
            found = _token_field(item)
            if found:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _token_field(item)
            if found:
                return found
    return None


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


def _refresh_response(response: Response, result, settings) -> dict:
    """Write both tokens only as cookies; the body never carries a token."""
    response.status_code = result.status_code
    response.headers.update(NO_STORE)
    if result.access_token:
        spec = access_cookie_spec(result.access_token, result.expires_in)
        response.set_cookie(
            key=spec.name, value=spec.value, max_age=spec.max_age, path=spec.path,
            secure=spec.secure, httponly=spec.httponly, samesite=spec.samesite,
        )
        response.headers["X-Access-Token-Expires-In"] = str(result.expires_in)
    if result.refresh_token:
        spec = refresh_cookie_spec(result.refresh_token, settings.refresh_token_ttl_seconds)
        response.set_cookie(
            key=spec.name, value=spec.value, max_age=spec.max_age, path=spec.path,
            secure=spec.secure, httponly=spec.httponly, samesite=spec.samesite,
        )
    return {"ok": True, "rotated": True} if result.status_code == 200 else result.body


@router.post("/refresh")
async def refresh(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """只从 HttpOnly Cookie 取刷新令牌；body 出现令牌字段直接 400。"""
    settings = get_settings()
    try:
        payload = json.loads(await request.body() or b"{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload = {}
    field = _token_field(payload)
    if field:
        response.status_code = 400
        response.headers.update(NO_STORE)
        return {"error": "TOKEN_IN_BODY_REJECTED", "message": f"token field {field} is not accepted"}
    request_id = (request.headers.get(REQUEST_ID_HEADER) or "").strip()
    if not 8 <= len(request_id) <= 64:
        response.status_code = 400
        response.headers.update(NO_STORE)
        return {
            "error": "INVALID_REQUEST_ID",
            "message": "X-Request-Id header is required and must be 8-64 characters",
        }
    raw = request.cookies.get(settings.cookie_name)
    if not raw:
        response.status_code = 401
        response.headers.update(NO_STORE)
        return {"error": "refresh_token_missing", "message": "no refresh token presented"}

    result = rotate_refresh(
        db,
        raw,
        request_id=request_id,
        ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    return _refresh_response(response, result, settings)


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
    _apply_cookie(response, clear_access_cookie_spec())
    response.headers.update(NO_STORE)
    return {"revoked": revoked}


@router.get("/whoami")
def whoami(request: Request):
    """占位只读端点：回显调用方 IP 与 UA，便于排障时确认 Cookie 是否随请求带上。"""
    settings = get_settings()
    return {
        "cookie_present": bool(request.cookies.get(settings.cookie_name)),
        "ip": _client_ip(request),
        "user_agent": request.headers.get("user-agent"),
    }
