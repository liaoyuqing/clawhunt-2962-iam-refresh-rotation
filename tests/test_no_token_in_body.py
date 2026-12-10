"""r11：刷新接口的响应体不回传任何令牌，令牌只经 HttpOnly Cookie 下发。"""
from __future__ import annotations

import json
import re

from tests.support import access_cookie_value, cookie_value, login, refresh

TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def _assert_no_token(body: dict, *raw_tokens: str) -> None:
    assert body == {"ok": True, "rotated": True}, body
    assert not [k for k in body if "token" in k.lower() or "refresh" in k.lower()]
    text = json.dumps(body, ensure_ascii=False)
    for raw in raw_tokens:
        assert raw not in text
    assert not TOKEN_SHAPE.search(text), f"响应体出现 43 字符令牌形状: {text}"


def test_response_body_contains_no_token(client):
    """轮换成功：body 只有 ok/rotated，访问与刷新令牌都只在 Set-Cookie。"""
    issued = login(client)
    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200, rotated.text
    _assert_no_token(rotated.json(), issued.refresh_token)
    assert issued.refresh_token not in rotated.text
    assert cookie_value(rotated) and cookie_value(rotated) != issued.refresh_token
    assert access_cookie_value(rotated)
    assert rotated.headers["X-Access-Token-Expires-In"] == "900"


def test_grace_body_also_has_no_token(client):
    """宽限命中：body 仍只有 ok/rotated，令牌只经 Set-Cookie。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    duplicate = refresh(client, issued.refresh_token)
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    _assert_no_token(duplicate.json(), issued.refresh_token, cookie_value(first))
    assert cookie_value(duplicate) == cookie_value(first)
    assert access_cookie_value(duplicate) == access_cookie_value(first)
    assert issued.refresh_token not in duplicate.text

def test_token_in_body_is_rejected(client):
    """刷新令牌只能来自 HttpOnly Cookie；JSON body 里带令牌字段一律 400。"""
    issued = login(client)
    for field in ("refresh_token", "access_token", "token"):
        response = client.post(
            "/api/iam/auth/refresh",
            json={field: issued.refresh_token},
            cookies={"rt": issued.refresh_token},
            headers={"X-Request-Id": "req-body-0001"},
        )
        assert response.status_code == 400, response.text
        assert response.json()["error"] == "TOKEN_IN_BODY_REJECTED"
        assert issued.refresh_token not in response.text
