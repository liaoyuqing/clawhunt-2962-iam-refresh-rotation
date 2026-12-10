"""HTTP 路由：POST /api/iam/auth/refresh 及其配套（登出）。

本服务不提供任何开发登录端点：登录校验属于登录工单，登录成功后由服务端调用
`app.service.issue_session()` 建立会话；测试用同一函数直接建会话，不经过 HTTP 后门。
刷新令牌只从 HttpOnly Cookie 读取并只经 Set-Cookie 下发；访问令牌只放在响应体里，
由前端存内存，绝不写 Cookie。请求体里出现任何令牌字段一律 400。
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
    clear_refresh_cookie_spec,
    hash_token,
    refresh_cookie_spec,
)

router = APIRouter(prefix="/api/iam/auth", tags=["iam-auth"])

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
TOKEN_BODY_KEYS = frozenset(
    {"refresh_token", "refreshtoken", "token", "access_token", "accesstoken"}
)


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host[:64] if request.client else None


_UA_MAX = 400


def _user_agent(request: Request) -> str | None:
    """User-Agent 按题面原样入库，只按列宽 400 截断，避免超长头在数据库层报错。"""
    value = request.headers.get("user-agent")
    return value[:_UA_MAX] if value else None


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
    """Body 只回访问令牌（前端存内存）；刷新令牌只经 Set-Cookie，两处都不串味。"""
    response.status_code = result.status_code
    response.headers.update(NO_STORE)
    if result.refresh_token:
        spec = refresh_cookie_spec(result.refresh_token, settings.refresh_token_ttl_seconds)
        response.set_cookie(
            key=spec.name, value=spec.value, max_age=spec.max_age, path=spec.path,
            secure=spec.secure, httponly=spec.httponly, samesite=spec.samesite,
        )
    # 200 的 body 由 service 构造，只含 access_token/token_type/expires_in；
    # 刷新令牌绝不进 body，访问令牌绝不进 Cookie。
    return result.body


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
    raw = request.cookies.get(settings.cookie_name)
    if not raw:
        response.status_code = 401
        response.headers.update(NO_STORE)
        return {"error": "refresh_token_missing", "message": "no refresh token presented"}

    result = rotate_refresh(
        db,
        raw,
        ip=_client_ip(request),
        user_agent=_user_agent(request),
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
                user_agent=_user_agent(request),
            )
    _apply_cookie(response, clear_refresh_cookie_spec())
    response.headers.update(NO_STORE)
    return {"revoked": revoked}


@router.get("/whoami")
def whoami(request: Request):
    """占位只读端点：回显调用方 IP 与 UA，便于排障时确认 Cookie 是否随请求带上。"""
    settings = get_settings()
    return {
        "cookie_present": bool(request.cookies.get(settings.cookie_name)),
        "ip": _client_ip(request),
        "user_agent": _user_agent(request),
    }
