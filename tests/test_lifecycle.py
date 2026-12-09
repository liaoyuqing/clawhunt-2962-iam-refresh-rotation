"""令牌生命周期：14 天滑动续期、会话 30 天硬顶、过期与未知令牌。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import AuthEvent, AuthSession, RefreshToken
from app.token_logic import hash_token
from tests.support import login, refresh


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def test_lifecycle_refresh_slides_fourteen_days(client):
    """每次轮换都把刷新令牌的过期时间往后推 14 天（滑动续期）。"""
    issued = login(client)
    first_expiry = _parse(issued.refresh_expires_at)
    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200
    second_expiry = _parse(rotated.json()["refresh_expires_at"])
    now = datetime.now(timezone.utc)
    assert second_expiry >= first_expiry, "滑动续期不允许把过期时间往前推"
    assert timedelta(days=13, hours=23) <= second_expiry - now <= timedelta(days=14, minutes=1), (
        "刷新令牌到期时间应始终是「此刻 + 14 天」（受 30 天硬顶约束）"
    )


def test_lifecycle_session_hard_cap_at_thirty_days(client, db):
    """会话建立满 30 天后，即使空闲时间没到，刷新也必须被拒并吊销会话。"""
    issued = login(client)
    db.rollback()
    session_row = db.get(AuthSession, issued.session_id)
    session_row.created_at = datetime.now(timezone.utc) - timedelta(days=31)
    session_row.expires_at = datetime.now(timezone.utc) + timedelta(days=1)
    db.commit()

    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401
    assert rejected.json()["error"] == "session_expired"

    db.rollback()
    db.expire_all()
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None, "过期后会话必须被吊销"
    assert session_row.revoke_reason == "session_expired"

    db.rollback()
    events = list(
        db.scalars(
            select(AuthEvent).where(
                AuthEvent.event_type == "session_expired",
                AuthEvent.session_id == issued.session_id,
            )
        )
    )
    assert len(events) == 1 and events[0].detail["reason"] == "absolute_30d_cap"


def test_lifecycle_expired_refresh_token_rejected(client, db):
    """刷新令牌自身过期（超过 14 天没续期）返回 401。"""
    issued = login(client)
    db.rollback()
    row = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_token(issued.refresh_token)
        )
    )
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401
    assert rejected.json()["error"] == "refresh_token_expired"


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
    out = client.post("/api/iam/auth/logout", cookies={"iam_refresh": issued.refresh_token})
    assert out.status_code == 200 and out.json()["revoked"] is True

    db.rollback()
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None and session_row.revoke_reason == "logout"

    reused = refresh(client, issued.refresh_token)
    assert reused.status_code == 401
