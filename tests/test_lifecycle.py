"""令牌生命周期：刷新令牌 14 天滑动、会话 30 天硬顶、两类过期错误码。

r15 的边界：
* auth_sessions.expires_at 在登录时一次确定 = created_at + 30 天，刷新不再延长；
* 每次轮换 refresh_tokens.expires_at = min(now + 14 天, auth_sessions.expires_at)；
* 刷新令牌自身过期 -> 401 TOKEN_EXPIRED，只吊销该令牌；
* 会话到达硬顶 -> 401 SESSION_EXPIRED，吊销会话并强制重新登录。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import AuthSession, RefreshToken
from app.token_logic import hash_token
from tests.support import cookie_value, login, refresh


def _token_row(db, raw: str) -> RefreshToken:
    db.rollback()
    db.expire_all()
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw)))
    assert row is not None
    return row


def test_refresh_slides_expiry_to_14_days(client, db):
    """每次成功轮换，新刷新令牌的 expires_at 都推到 now + 14 天。"""
    issued = login(client)
    before = _token_row(db, issued.refresh_token)
    before_expiry = before.expires_at
    session = db.get(AuthSession, issued.session_id)
    session_cap = session.expires_at
    before_seen = session.last_seen_at

    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200, rotated.text
    now = datetime.now(timezone.utc)
    new_row = _token_row(db, cookie_value(rotated))
    assert timedelta(days=13, hours=23) <= new_row.expires_at - now <= timedelta(
        days=14, minutes=1
    ), "新刷新令牌必须从本次轮换时刻起滑动 14 天"
    assert new_row.expires_at > before_expiry, "轮换后过期时间应比上一枚更晚"

    session = db.get(AuthSession, issued.session_id)
    assert session.last_seen_at > before_seen
    assert session.expires_at == session_cap, "刷新不得延长会话硬顶"
    assert session.expires_at == session.created_at + timedelta(days=30)

    body = rotated.json()
    assert set(body) == {"access_token", "token_type", "expires_in"}
    assert body["token_type"] == "Bearer" and body["expires_in"] == 900


def test_refresh_expiry_capped_by_session_30_days(client, db):
    """会话剩余寿命不足 14 天时，新刷新令牌取 min(now+14d, session.expires_at)。"""
    issued = login(client)
    db.rollback()
    session = db.get(AuthSession, issued.session_id)
    now = datetime.now(timezone.utc)
    cap = now + timedelta(hours=1)
    session.expires_at = cap
    db.commit()

    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200, rotated.text
    new_row = _token_row(db, cookie_value(rotated))
    assert abs((new_row.expires_at - cap).total_seconds()) <= 1, (
        "刷新令牌不得晚于会话硬顶"
    )
    db.expire_all()
    session = db.get(AuthSession, issued.session_id)
    assert abs((session.expires_at - cap).total_seconds()) <= 1


def test_expired_refresh_token_is_401_and_revoked(client, db):
    """刷新令牌自身过期：401 TOKEN_EXPIRED，只吊销这枚令牌。"""
    issued = login(client)
    row = _token_row(db, issued.refresh_token)
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401, rejected.text
    body = rejected.json()
    assert body["error"] == "TOKEN_EXPIRED"
    assert body["token_revoked"] is True

    old = _token_row(db, issued.refresh_token)
    assert old.revoked_at is not None
    session = db.get(AuthSession, issued.session_id)
    assert session.revoked_at is None, "单枚刷新令牌过期不应连带吊销会话"


def test_session_older_than_30_days_requires_relogin(client, db):
    """会话从 created_at 起满 30 天：401 SESSION_EXPIRED，会话吊销，必须重新登录。"""
    issued = login(client)
    db.rollback()
    session = db.get(AuthSession, issued.session_id)
    session.created_at = datetime.now(timezone.utc) - timedelta(days=30, seconds=1)
    db.commit()

    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401, rejected.text
    body = rejected.json()
    assert body["error"] == "SESSION_EXPIRED"
    assert body["session_revoked"] is True

    db.expire_all()
    session = db.get(AuthSession, issued.session_id)
    assert session.revoked_at is not None
    assert session.revoke_reason == "session_expired"


def test_lifecycle_unknown_and_missing_tokens_rejected(client):
    """认不出的令牌与没带令牌都是 401，且不泄露内部状态。"""
    unknown = refresh(client, "a" * 43)
    assert unknown.status_code == 401
    assert unknown.json()["error"] == "refresh_token_unknown"

    missing = client.post("/api/iam/auth/refresh")
    assert missing.status_code == 401
    assert missing.json()["error"] == "refresh_token_missing"


def test_lifecycle_logout_revokes_session_and_family(client, db):
    """登出后会话与整条 family 都失效，再用旧刷新令牌是 401。"""
    issued = login(client)
    out = client.post("/api/iam/auth/logout", cookies={"rt": issued.refresh_token})
    assert out.status_code == 200 and out.json()["revoked"] is True

    db.rollback()
    session = db.get(AuthSession, issued.session_id)
    assert session.revoked_at is not None and session.revoke_reason == "logout"

    reused = refresh(client, issued.refresh_token)
    assert reused.status_code == 401
