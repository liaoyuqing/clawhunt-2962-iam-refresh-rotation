"""题面列：auth_sessions.ip 与 user_agent 原样保存（不掩码、不摘要，题面无指纹列）。"""
from __future__ import annotations

from app.models import AuthSession
from tests.support import login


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
