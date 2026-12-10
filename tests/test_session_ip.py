"""题面列：auth_sessions.ip 与 user_agent 原样保存（不掩码、不摘要，题面无指纹列）。

入库前只做两件事：剥离控制字符/换行，按列宽截断（ip 45、user_agent 400）。
ip 还要求是合法 IP 字面量——非法或超长的头一律丢弃，绝不让任意文本落进 45 字符的列。
"""
from __future__ import annotations

from app.models import AuthSession
from app.token_logic import IP_MAX, USER_AGENT_MAX, clean_ip_literal, clean_user_agent
from tests.support import login, refresh


def test_session_ip_and_ua_are_stored_raw(client, db):
    """写入什么读回什么：题面要求会话行保留 ip / user_agent 原文。"""
    issued = login(client, ip="203.0.113.77")
    db.expire_all()
    row = db.get(AuthSession, issued.session_id)
    assert row is not None
    assert row.ip == "203.0.113.77", row.ip
    assert row.user_agent == "pytest/1.0"
    assert row.device_label == "pytest-workbench"
    assert not hasattr(row, "client_fp"), "题面没有 client_fp 列"


def test_session_ipv6_fits_the_column(client, db):
    """IPv6 原文 45 字符内可存，不做 /48 截断。"""
    issued = login(client, ip="2001:db8:abcd:1234::1")
    db.expire_all()
    row = db.get(AuthSession, issued.session_id)
    assert row.ip == "2001:db8:abcd:1234::1"


def test_clean_user_agent_strips_control_chars_then_clips():
    """控制字符与换行先被剥掉，再按列宽截断；纯空白归一成 None。"""
    assert clean_user_agent("browser/1.0\r\nInjected: 1") == "browser/1.0Injected: 1"
    assert clean_user_agent("a\x00b\x1fc") == "abc"
    assert clean_user_agent("   ") is None
    assert clean_user_agent(None) is None
    clipped = clean_user_agent("U" * 5000)
    assert clipped is not None and len(clipped) == USER_AGENT_MAX == 400


def test_clean_ip_literal_accepts_only_real_addresses():
    """只放行合法 IP 字面量且不超过列宽；其余一律 None。"""
    assert clean_ip_literal("198.51.100.10") == "198.51.100.10"
    assert clean_ip_literal("2001:db8::1") == "2001:db8::1"
    assert clean_ip_literal(" 198.51.100.10 ") == "198.51.100.10"
    assert clean_ip_literal("example.invalid") is None
    assert clean_ip_literal("1.2.3.4; DROP TABLE auth_sessions") is None
    assert clean_ip_literal("9" * 200) is None
    assert clean_ip_literal("") is None
    assert clean_ip_literal(None) is None


def test_overlong_headers_are_clipped_and_still_insertable(client, db):
    """超长 UA 与超长 X-Forwarded-For：经 HTTP 入口清洗后仍能插入，落库值不超过列宽。"""
    echo = client.get(
        "/api/iam/auth/whoami",
        headers={"user-agent": "U" * 4000, "x-forwarded-for": "9" * 300},
    )
    assert echo.status_code == 200, echo.text
    payload = echo.json()
    assert payload["user_agent"] == "U" * USER_AGENT_MAX
    assert payload["ip"] is None, "超长串不是合法 IP 字面量，整段丢弃"

    # 同一清洗器也挡在会话签发入口：超长值以列宽落库，不触发数据库层报错
    issued = login(client, ip="9" * 300)
    db.expire_all()
    row = db.get(AuthSession, issued.session_id)
    assert row is not None
    assert row.ip is None, "非法 IP 不得入库"
    assert row.user_agent is not None and len(row.user_agent) <= USER_AGENT_MAX


def test_forwarded_ip_first_segment_is_used_when_valid(client):
    """合法 X-Forwarded-For 取第一段（代理链最左侧的真实客户端）。"""
    echo = client.get(
        "/api/iam/auth/whoami",
        headers={"x-forwarded-for": "203.0.113.9, 10.0.0.1, 10.0.0.2"},
    )
    assert echo.status_code == 200, echo.text
    assert echo.json()["ip"] == "203.0.113.9"


def test_invalid_forwarded_ip_is_dropped_not_stored(client, db):
    """非 IP 字面量的 X-Forwarded-For 不得入库（不能让任意文本进 45 字符列）。"""
    echo = client.get(
        "/api/iam/auth/whoami",
        headers={"x-forwarded-for": "<script>x</script>"},
    )
    assert echo.status_code == 200, echo.text
    assert echo.json()["ip"] != "<script>x</script>"
    assert echo.json()["ip"] is None
