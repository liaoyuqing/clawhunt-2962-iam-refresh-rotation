"""测试辅助：登录、发刷新请求、从响应头里取 Cookie。"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi.testclient import TestClient

COOKIE_NAME = "iam_refresh"


@dataclass
class LoginResult:
    response: object
    org_id: uuid.UUID
    user_id: uuid.UUID
    access_token: str
    refresh_token: str
    session_id: uuid.UUID
    refresh_expires_at: str


def set_cookie_header(response) -> str:
    """取响应里 iam_refresh 那条 Set-Cookie（一个响应可能有别的 cookie）。"""
    headers = [h for h in response.headers.get_list("set-cookie") if h.startswith(f"{COOKIE_NAME}=")]
    assert headers, f"no {COOKIE_NAME} Set-Cookie in response: {response.headers.get_list('set-cookie')}"
    return headers[0]


def cookie_value(response) -> str:
    """从 Set-Cookie 里取令牌值（不含属性）。"""
    header = set_cookie_header(response)
    return header.split(";", 1)[0].split("=", 1)[1]


def login(
    client: TestClient,
    *,
    device_label: str = "pytest-workbench",
    amr: list[str] | None = None,
) -> LoginResult:
    org_id, user_id = uuid.uuid4(), uuid.uuid4()
    response = client.post(
        "/api/iam/auth/dev/login",
        json={
            "org_id": str(org_id),
            "user_id": str(user_id),
            "device_label": device_label,
            "amr": amr or ["pwd"],
        },
        headers={"user-agent": "pytest/1.0"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return LoginResult(
        response=response,
        org_id=org_id,
        user_id=user_id,
        access_token=body["access_token"],
        refresh_token=cookie_value(response),
        session_id=uuid.UUID(body["session_id"]),
        refresh_expires_at=body["refresh_expires_at"],
    )


def refresh(client: TestClient, token: str | None):
    """按工作台 Web 端的方式只用 Cookie 调刷新接口。"""
    cookies = {COOKIE_NAME: token} if token else {}
    return client.post("/api/iam/auth/refresh", cookies=cookies)
