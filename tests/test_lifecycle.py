"""令牌生命周期：刷新令牌 14 天滑动、会话 30 天硬顶、两类过期错误码。

r15 的边界：
* auth_sessions.expires_at 在登录时一次确定 = created_at + 30 天，刷新不再延长；
* 每次轮换 refresh_tokens.expires_at = max(now + 14 天, 上一枚 + 1 秒) 再与
  auth_sessions.expires_at 取早：正常就是 now + 14 天，只在同一时钟刻度内连续轮换时
  抬 1 秒，且绝不越过会话硬顶（硬顶余量不足 1 秒则停在硬顶、允许不严格单调）；
* 刷新令牌自身过期 -> 401 TOKEN_EXPIRED，只吊销该令牌；
* 会话到达硬顶 -> 401 SESSION_EXPIRED，吊销会话并强制重新登录。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import AuthSession, RefreshToken
from app.service import rotate_refresh
from app.token_logic import hash_token
from tests.support import cookie_value, login, refresh


def _token_row(db, raw: str) -> RefreshToken:
    db.rollback()
    db.expire_all()
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw)))
    assert row is not None
    return row


def test_refresh_slides_expiry_to_14_days(client, db):
    """每次成功轮换，新刷新令牌的 expires_at 都推到 now + 14 天（对固定 now 断言）。"""
    issued = login(client)
    session = db.get(AuthSession, issued.session_id)
    db.expire_all()
    before = _token_row(db, issued.refresh_token)
    # 固定轮换时刻 = 签发时刻：断言只依赖这个 now，不读真实时钟，也不受系统时钟刻度粗细影响。
    now, before_expiry = before.issued_at, before.expires_at
    session_cap, before_seen = session.expires_at, session.last_seen_at
    rotated = rotate_refresh(db, issued.refresh_token, now=now)
    assert rotated.status_code == 200, rotated.body
    new_row = _token_row(db, rotated.refresh_token)
    # 上一枚在签发时刻 now 过期于 now + 14 天；同一 now 再轮换恰好落回同一点。
    assert before_expiry == now + timedelta(days=14)
    assert new_row.expires_at > before_expiry, "轮换后过期时间应比上一枚更晚"

    db.expire_all()
    session = db.get(AuthSession, issued.session_id)
    assert session.last_seen_at >= before_seen, "轮换只前移或保持 last_seen_at"
    assert session.expires_at == session_cap, "刷新不得延长会话硬顶"
    assert session.expires_at == session.created_at + timedelta(days=30)

    body = rotated.body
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


def test_rotation_inside_one_clock_tick_stays_strictly_increasing(db):
    """同一个时钟刻度内的两次轮换：新令牌的 expires_at 必须严格晚于被轮换的那一枚。

    登录与紧随其后的轮换常常落在同一个 15.625ms 刻度里，两个 now 逐微秒相等；
    若只做 min(now + 14 天, 硬顶)，继任令牌会原地不动，链尾也不会比链头活得更久。
    """
    issued = login(client=None)
    now = _token_row(db, issued.refresh_token).issued_at
    first = rotate_refresh(db, issued.refresh_token, now=now)
    assert first.status_code == 200, first.body
    second = rotate_refresh(db, first.refresh_token, now=now)
    assert second.status_code == 200, second.body

    before = _token_row(db, issued.refresh_token)
    middle = _token_row(db, first.refresh_token)
    after = _token_row(db, second.refresh_token)
    assert before.expires_at == now + timedelta(days=14)
    assert middle.expires_at > before.expires_at, "同一刻度内轮换也必须严格递增"
    assert after.expires_at > middle.expires_at
    assert after.expires_at - before.expires_at == timedelta(seconds=2)

    db.expire_all()
    session = db.get(AuthSession, issued.session_id)
    assert session.expires_at == min(
        now + timedelta(days=30), session.created_at + timedelta(days=30)
    ), "会话硬顶仍由 created_at 固定，轮换不延长"
    for row in (before, middle, after):
        assert row.expires_at <= session.expires_at, "任何一枚都不得越过会话硬顶"



def test_rotation_lift_is_clipped_by_session_cap(db):
    """硬顶只剩 0.5 秒：抬升被截断在硬顶，宁可不单调也不越过 30 天上限。"""
    issued = login(client=None)
    row = _token_row(db, issued.refresh_token)
    now = row.issued_at
    before_expiry = row.expires_at
    db.expire_all()
    session = db.get(AuthSession, issued.session_id)
    cap = now + timedelta(seconds=0.5)
    session.expires_at = cap
    db.commit()

    rotated = rotate_refresh(db, issued.refresh_token, now=now)
    assert rotated.status_code == 200, rotated.body
    new_row = _token_row(db, rotated.refresh_token)
    # now + 14 天与「上一枚 + 1 秒」都远在硬顶之后，min() 把它们削到硬顶本身。
    assert new_row.expires_at == cap, "抬升必须被 30 天硬顶截断"
    db.expire_all()
    session = db.get(AuthSession, issued.session_id)
    assert new_row.expires_at <= session.expires_at, "任何一枚都不得越过会话硬顶"
    assert before_expiry > new_row.expires_at, "余量不足 1 秒时停在硬顶，允许不严格单调"


def test_refresh_slides_expiry_near_14_days_end_to_end(client, db):
    """真实时钟的端到端用例：新刷新令牌的过期时间落在 now + 14 天附近（区间断言）。"""
    issued = login(client)
    rotated = refresh(client, issued.refresh_token)
    assert rotated.status_code == 200, rotated.text
    new_row = _token_row(db, cookie_value(rotated))
    delta = new_row.expires_at - datetime.now(timezone.utc)
    # 不用严格单调，也不钉死微秒：粗时钟（Windows 一个刻度 15.625ms）与 1 秒抬升都在区间内。
    assert timedelta(days=13, hours=23) <= delta <= timedelta(days=14, minutes=1), (
        "新刷新令牌必须从本次轮换时刻起滑动约 14 天"
    )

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
