"""r13：会话行保留 ip 列，但只存掩码网络前缀；IP 原文不落库。"""
from __future__ import annotations

from sqlalchemy import select

from app.models import AuthSession
from app.token_logic import mask_ip
from tests.support import login


def test_session_ip_is_masked(client, db):
    """写入 203.0.113.77 后库里读回 203.0.113.0/24，整表不再出现 .77。"""
    issued = login(client, ip="203.0.113.77")
    db.expire_all()
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row is not None
    assert session_row.ip == "203.0.113.0/24", session_row.ip

    rows = list(db.scalars(select(AuthSession)))
    assert rows and all(".77" not in (row.ip or "") for row in rows)
    assert all("203.0.113.77" not in (row.ip or "") for row in rows)


def test_mask_ip_ipv6_uses_48_prefix_and_never_returns_raw():
    """IPv6 保留 /48 前缀；空值与非法值返回 None，绝不透传原文。"""
    assert mask_ip("203.0.113.77") == "203.0.113.0/24"
    assert mask_ip("2001:db8:abcd:1234::1") == "2001:db8:abcd::/48"
    assert mask_ip(None) is None
    assert mask_ip("   ") is None
    assert mask_ip("not-an-ip") is None
    assert mask_ip("203.0.113.77") != "203.0.113.77"
