"""AC4：刷新令牌 Cookie 必须 HttpOnly + Secure + SameSite=Strict，Path=/api/iam/auth；
访问令牌不得写 Cookie（它只在响应体里，由前端存内存）。
"""
from __future__ import annotations

from app.token_logic import COOKIE_NAME, cookie_flags
from tests.support import cookie_value, login, refresh, set_cookie_header


def test_ac4_refresh_cookie_has_all_four_flags(client):
    """一次成功刷新：Cookie 四条属性齐备，响应里只有这一条 Set-Cookie。"""
    issued = login(client)
    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200, rotated.text
    header = set_cookie_header(rotated)
    flags = cookie_flags(header)

    assert header.startswith(f"{COOKIE_NAME}=")
    assert flags["httponly"] is True, f"缺少 HttpOnly: {header}"
    assert flags["secure"] is True, f"缺少 Secure: {header}"
    assert flags["samesite"].lower() == "strict", f"SameSite 不是 Strict: {header}"
    assert flags["path"] == "/api/iam/auth", f"Path 不对: {header}"
    assert flags["max_age"] == "1209600", f"Cookie 有效期应为 14 天: {header}"

    assert len(rotated.headers.get_list("set-cookie")) == 1
    assert "iam_access" not in header, "访问令牌不得写 Cookie"


def test_ac4_no_access_cookie_on_refresh_or_logout(client):
    """刷新与登出都不得下发访问令牌 Cookie；令牌只可能是 rt。"""
    issued = login(client)
    rotated = refresh(client, issued.refresh_token)
    cleared = client.post("/api/iam/auth/logout", cookies={COOKIE_NAME: cookie_value(rotated)})
    for response in (rotated, cleared):
        names = {item.split("=", 1)[0] for item in response.headers.get_list("set-cookie")}
        assert names <= {COOKIE_NAME}, names


def test_ac4_logout_cookie_is_cleared(client):
    """登出把刷新 Cookie 立即清掉（Max-Age=0），属性仍齐备。"""
    issued = login(client)
    rotated = refresh(client, issued.refresh_token)
    cleared = client.post("/api/iam/auth/logout", cookies={COOKIE_NAME: cookie_value(rotated)})
    flags = cookie_flags(set_cookie_header(cleared))
    assert flags["max_age"] == "0", "登出必须把 Cookie 立即清掉"
    assert flags["httponly"] is True and flags["secure"] is True
    assert flags["samesite"].lower() == "strict" and flags["path"] == "/api/iam/auth"


def test_ac4_flags_check_detects_insecure_cookie():
    """反向对照：同样的断言套在一条不安全的 Cookie 上必须报出缺项。"""
    insecure = "rt=placeholder-value; Path=/; Max-Age=1209600"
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
