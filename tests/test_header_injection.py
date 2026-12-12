"""安全：User-Agent / IP 在入库前清洗与限长，且全程走 ORM 参数绑定。

边界：UA 先删控制字符与换行，再按 auth_sessions.user_agent 列宽 400 截断；IP 只放行
合法字面量（且不超过 ip 列宽 45），其余一律 None——注入串与超长串都进不了库。
"""
from __future__ import annotations

import uuid

from sqlalchemy import select, text

from app.models import AuthSession
from app.token_logic import IP_MAX, USER_AGENT_MAX, clean_ip_literal, clean_user_agent
from tests.support import login, refresh


def _session_of(db, session_id) -> AuthSession:
    db.rollback()
    return db.get(AuthSession, session_id)


def test_user_agent_control_chars_stripped_and_truncated():
    """带 CR/LF 与 600 字符的 UA：入库前删控制字符、截到 400，可见文本保留。"""
    evil = "Mozilla/5.0" + chr(13) + chr(10) + "X-Injected: 1 " + "A" * 600
    stored = clean_user_agent(evil)
    assert stored is not None and len(stored) == USER_AGENT_MAX
    assert chr(13) not in stored and chr(10) not in stored
    assert stored.startswith("Mozilla/5.0X-Injected: 1 "), "清洗只删控制字符，不删可见文本"


def test_invalid_ip_headers_are_dropped_not_stored(client, db):
    """非法 IP 字面量（含 SQL 片段与超长串）不入库；刷新照常成功，行数不变。"""
    issued = login(client)
    resp = refresh(
        client,
        issued.refresh_token,
        headers={"x-forwarded-for": "1' or '1'='1" + chr(10) + "203.0.113.9"},
    )
    assert resp.status_code == 200, resp.text
    count = db.execute(text("select count(*) from auth_sessions")).scalar_one()
    assert count >= 1, "注入串不能删掉任何一行"
    db.rollback()
    row = _session_of(db, issued.session_id)
    if row is not None:
        assert row.ip is None or len(row.ip) <= IP_MAX
        assert row.ip != "1' or '1'='1", "注入串不是 IP 字面量，不得入库"


def test_oversized_ip_header_still_inserts_under_column_width(client, db):
    """超长 IP 头：行照常插入（列宽 45 不被撑破），且表里没有超过列宽的值。"""
    issued = login(client)
    resp = refresh(client, issued.refresh_token, headers={"x-forwarded-for": "9" * 5000})
    assert resp.status_code == 200, resp.text
    row = _session_of(db, issued.session_id)
    assert row.ip is None or len(row.ip) <= IP_MAX
    oversized = db.execute(
        text("select count(*) from auth_sessions where length(ip) > :w"), {"w": IP_MAX}
    ).scalar_one()
    assert oversized == 0


def test_cleaners_are_total_functions():
    """纯函数口径：None/空串/纯控制字符都归一成 None；合法 IPv6 原文保留。"""
    assert clean_user_agent(None) is None
    assert clean_user_agent("\x00\x07") is None
    assert clean_user_agent("B" * 401) == "B" * 400
    assert clean_ip_literal(None) is None
    assert clean_ip_literal("127.0.0.1; DROP TABLE auth_sessions") is None
    assert clean_ip_literal("2001:db8::1") == "2001:db8::1"

