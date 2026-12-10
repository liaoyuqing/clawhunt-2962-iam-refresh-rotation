"""令牌生命周期：14 天滑动续期、会话 30 天硬顶、过期与未知令牌。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import AuthEvent, AuthSession, RefreshToken
from app.token_logic import hash_token
from tests.support import cookie_value, login, refresh


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def test_sliding_expiry_extends_last_seen(client, db):
    """每次轮换都把 last_seen_at 推到现在，expires_at = min(now + 14d, created_at + 30d)。"""
    issued = login(client)
    db.rollback()
    db.expire_all()
    before = db.get(AuthSession, issued.session_id)
    before_seen = before.last_seen_at
    created_at = before.created_at
    assert before.expires_at == min(
        before_seen + timedelta(days=14), created_at + timedelta(days=30)
    )

    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200
    now = datetime.now(timezone.utc)

    db.rollback()
    db.expire_all()
    new_row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(cookie_value(rotated)))
    )
    second_expiry = new_row.expires_at
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.last_seen_at > before_seen, "成功刷新必须把 last_seen_at 推到当前时刻"
    assert session_row.expires_at == min(
        session_row.last_seen_at + timedelta(days=14),
        session_row.created_at + timedelta(days=30),
    ), "会话到期时间必须取「滑动 14 天」与「硬顶 30 天」的较早者"
    assert timedelta(days=13, hours=23) <= second_expiry - now <= timedelta(days=14, minutes=1)


def test_absolute_30d_cap_rejects_refresh(client, db):
    """会话建立满 30 天后，即使空闲时间没到，刷新也必须被拒并吊销会话。"""
    issued = login(client)
    db.rollback()
    session_row = db.get(AuthSession, issued.session_id)
    session_row.created_at = datetime.now(timezone.utc) - timedelta(days=31)
    session_row.expires_at = datetime.now(timezone.utc) + timedelta(days=1)
    db.commit()

    # 刷新令牌本身远未过期，唯一拒绝理由就是 30 天硬顶。
    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401
    assert rejected.json()["error"] == "session_expired", "硬顶到期必须返回 401 session_expired"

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
    assert rejected.json()["error"] == "session_expired"
    assert rejected.json()["family_revoked"] is True


def test_lifecycle_unknown_and_missing_tokens_rejected(client):
    """认不出的令牌与没带令牌都是 401，且不泄露内部状态。"""
    unknown = refresh(client, "a" * 43)
    assert unknown.status_code == 401
    assert unknown.json()["error"] == "refresh_token_unknown"

    missing = client.post(
        "/api/iam/auth/refresh", headers={"X-Request-Id": "req-missing-01"}
    )
    assert missing.status_code == 401
    assert missing.json()["error"] == "refresh_token_missing"


def test_lifecycle_request_id_header_is_required(client):
    """X-Request-Id 必填且长度 8–64；缺失或越界一律 400，不进入令牌校验。"""
    issued = login(client)
    for request_id in ("", "short", "x" * 65):
        response = client.post(
            "/api/iam/auth/refresh",
            cookies={"rt": issued.refresh_token},
            headers={"X-Request-Id": request_id},
        )
        assert response.status_code == 400, (request_id, response.text)
        assert response.json()["error"] == "INVALID_REQUEST_ID"


def test_lifecycle_logout_revokes_session_and_family(client, db):
    """登出后会话与整条 family 都失效，再用旧刷新令牌是 401。"""
    issued = login(client)
    out = client.post("/api/iam/auth/logout", cookies={"rt": issued.refresh_token})
    assert out.status_code == 200 and out.json()["revoked"] is True

    db.rollback()
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None and session_row.revoke_reason == "logout"

    reused = refresh(client, issued.refresh_token)
    assert reused.status_code == 401
