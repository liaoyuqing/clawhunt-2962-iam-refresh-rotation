"""测试辅助：用服务端签发函数建会话、发刷新请求、从响应头里取 Cookie。

登录态不经过任何 HTTP 后门：直接调用 `app.service.issue_session()`（登录工单的对接点）
在库里建会话，再把刷新令牌按浏览器的方式放进 Cookie。
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi.testclient import TestClient

from app.db import get_sessionmaker
from app.service import issue_session
from app.token_logic import iso

COOKIE_NAME = "rt"
ACCESS_COOKIE_NAME = "iam_access"
REQUEST_ID_HEADER = "X-Request-Id"
DEFAULT_REQUEST_ID = "req-00000001"


@dataclass
class LoginResult:
    org_id: uuid.UUID
    user_id: uuid.UUID
    access_token: str
    refresh_token: str
    session_id: uuid.UUID
    refresh_expires_at: str


def set_cookie_header(response, name: str = COOKIE_NAME) -> str:
    """取响应里指定 Cookie 的 Set-Cookie（一个响应可能有多条）。"""
    headers = [h for h in response.headers.get_list("set-cookie") if h.startswith(f"{name}=")]
    assert headers, f"no {name} Set-Cookie in response: {response.headers.get_list('set-cookie')}"
    return headers[0]


def cookie_value(response, name: str = COOKIE_NAME) -> str:
    """从 Set-Cookie 里取令牌值（不含属性）。"""
    header = set_cookie_header(response, name)
    return header.split(";", 1)[0].split("=", 1)[1]


def access_cookie_value(response) -> str:
    return cookie_value(response, ACCESS_COOKIE_NAME)


def login(
    client: TestClient | None = None,
    *,
    device_label: str = "pytest-workbench",
    amr: list[str] | None = None,
    ip: str = "198.51.100.10",
) -> LoginResult:
    """正向夹具：服务端签发会话 + 刷新令牌，返回测试所需的最小信息。"""
    org_id, user_id = uuid.uuid4(), uuid.uuid4()
    session = get_sessionmaker()()
    try:
        tokens = issue_session(
            session,
            org_id=org_id,
            user_id=user_id,
            device_label=device_label,
            ip=ip,
            user_agent="pytest/1.0",
            amr=amr or ["pwd"],
        )
    finally:
        session.close()
    return LoginResult(
        org_id=org_id,
        user_id=user_id,
        access_token=tokens.access_token,
        refresh_token=tokens.refresh_token,
        session_id=tokens.session_id,
        refresh_expires_at=iso(tokens.refresh_expires_at),
    )


def refresh(
    client: TestClient,
    token: str | None,
    *,
    request_id: str = DEFAULT_REQUEST_ID,
    headers: dict[str, str] | None = None,
):
    """按工作台 Web 端的方式只用 Cookie 调刷新接口。"""
    cookies = {COOKIE_NAME: token} if token else {}
    merged = {REQUEST_ID_HEADER: request_id}
    if headers:
        merged.update(headers)
    return client.post("/api/iam/auth/refresh", cookies=cookies, headers=merged)
