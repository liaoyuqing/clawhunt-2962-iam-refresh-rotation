"""响应体契约：body 只回访问令牌（前端存内存），刷新令牌只经 Set-Cookie。"""
from __future__ import annotations

import json

from app.token_logic import COOKIE_NAME
from tests.support import access_token, cookie_value, login, refresh


def test_body_has_access_token_but_no_refresh_token(client):
    """body 恰好三项；刷新令牌原文既不进 body 也不回显，访问令牌不进 Cookie。"""
    issued = login(client)
    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200, rotated.text

    body = rotated.json()
    assert set(body) == {"access_token", "token_type", "expires_in"}
    assert body["token_type"] == "Bearer" and body["expires_in"] == 900
    assert body["access_token"] == access_token(rotated)

    text = json.dumps(body, ensure_ascii=False)
    new_refresh = cookie_value(rotated)
    assert new_refresh not in text and issued.refresh_token not in text

    cookies = rotated.headers.get_list("set-cookie")
    assert len(cookies) == 1, cookies
    assert cookies[0].startswith(f"{COOKIE_NAME}=")
    assert "iam_access" not in "".join(cookies), "访问令牌不得写 Cookie"


def test_grace_body_returns_same_access_token(client):
    """宽限命中：也是同一枚访问令牌与同一组刷新令牌，仍然只发一条 Cookie。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    duplicate = refresh(client, issued.refresh_token)
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    assert access_token(duplicate) == access_token(first)
    assert cookie_value(duplicate) == cookie_value(first)
    assert duplicate.json() == first.json()
    assert len(duplicate.headers.get_list("set-cookie")) == 1
    assert issued.refresh_token not in duplicate.text


def test_token_in_body_is_rejected(client):
    """刷新令牌只能来自 HttpOnly Cookie；JSON body 里带令牌字段一律 400。"""
    issued = login(client)
    for field in ("refresh_token", "access_token", "token"):
        response = client.post(
            "/api/iam/auth/refresh",
            json={field: issued.refresh_token},
            cookies={"rt": issued.refresh_token},
        )
        assert response.status_code == 400, response.text
        assert response.json()["error"] == "TOKEN_IN_BODY_REJECTED"
        assert issued.refresh_token not in response.text


def test_logout_clears_only_refresh_cookie(client):
    """登出只清刷新 Cookie，响应里不得出现访问令牌 Cookie。"""
    issued = login(client)
    out = client.post("/api/iam/auth/logout", cookies={"rt": issued.refresh_token})
    cookies = out.headers.get_list("set-cookie")
    assert len(cookies) == 1, cookies
    assert cookies[0].startswith("rt=")
    assert "iam_access" not in "".join(cookies)
