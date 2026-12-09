"""AC4：Set-Cookie 头包含 HttpOnly、Secure、SameSite=Strict。"""
from __future__ import annotations

from app.token_logic import COOKIE_NAME, cookie_flags
from tests.support import cookie_value, login, refresh, set_cookie_header


def test_ac4_set_cookie_has_httponly_secure_samesite_strict(client):
    """登录与刷新两条响应都必须带齐 Cookie 安全属性，且 Path 限定在 /api/iam/auth。"""
    issued = login(client)
    header = set_cookie_header(issued.response)
    flags = cookie_flags(header)

    assert header.startswith(f"{COOKIE_NAME}=")
    assert flags["httponly"] is True, f"缺少 HttpOnly: {header}"
    assert flags["secure"] is True, f"缺少 Secure: {header}"
    assert flags["samesite"].lower() == "strict", f"SameSite 不是 Strict: {header}"
    assert flags["path"] == "/api/iam/auth", f"Path 不对: {header}"
    assert flags["max_age"] == "1209600", f"Cookie 有效期应为 14 天: {header}"

    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200
    rotated_flags = cookie_flags(set_cookie_header(rotated))
    assert rotated_flags["httponly"] is True
    assert rotated_flags["secure"] is True
    assert rotated_flags["samesite"].lower() == "strict"
    assert rotated_flags["path"] == "/api/iam/auth"


def test_ac4_flags_check_detects_insecure_cookie():
    """反向对照：把同样的断言套在一条不安全的 Cookie 上必须报出缺项。"""
    insecure = "iam_refresh=placeholder-value; Path=/; Max-Age=1209600"
    flags = cookie_flags(insecure)
    assert flags["httponly"] is False
    assert flags["secure"] is False
    assert flags["samesite"] == ""
    assert not (flags["httponly"] and flags["secure"] and flags["samesite"].lower() == "strict")


def test_ac4_refresh_cookie_rotation_sets_new_value(client):
    """刷新响应必须下发新的 Cookie 值（旧值不能续用）。"""
    issued = login(client)
    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200
    new_value = cookie_value(rotated)
    assert new_value and new_value != issued.refresh_token
