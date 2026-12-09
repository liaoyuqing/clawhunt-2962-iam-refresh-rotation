"""AC1：已用过的刷新令牌再次提交返回 401，同 family 其他令牌全部失效。"""
from __future__ import annotations

import time

from sqlalchemy import select

from app.config import reset_settings_cache
from app.models import AuthEvent, AuthSession, RefreshToken
from app.token_logic import hash_token
from tests.support import cookie_value, login, refresh


def _family_rows(db, family_id):
    db.rollback()
    return list(
        db.scalars(
            select(RefreshToken)
            .where(RefreshToken.family_id == family_id)
            .order_by(RefreshToken.issued_at)
        )
    )


def test_ac1_replayed_refresh_token_returns_401_and_revokes_family(client, db, monkeypatch):
    """把宽限窗口压到 1 秒（等价于 10 秒窗口已过期），重放旧令牌必须 401 并吊销全家。"""
    monkeypatch.setenv("IAM_REFRESH_GRACE_SECONDS", "1")
    reset_settings_cache()
    try:
        issued = login(client)
        first = refresh(client, issued.refresh_token)
        assert first.status_code == 200, first.text
        rotated_token = cookie_value(first)
        assert rotated_token != issued.refresh_token

        time.sleep(1.3)  # 超过宽限窗口

        replay = refresh(client, issued.refresh_token)
        assert replay.status_code == 401, replay.text
        body = replay.json()
        assert body["error"] == "refresh_reuse_detected"
        assert body["family_revoked"] is True

        family_id = _family_of(db, issued.refresh_token)
        rows = _family_rows(db, family_id)
        assert len(rows) == 2
        assert all(row.revoked_at is not None for row in rows), [str(r.revoked_at) for r in rows]

        db.rollback()
        session_row = db.get(AuthSession, issued.session_id)
        assert session_row.revoked_at is not None, "replay 必须同时吊销会话"
        assert session_row.revoke_reason == "refresh_reuse_detected"

        sibling = refresh(client, rotated_token)
        assert sibling.status_code == 401, sibling.text

        db.rollback()
        events = list(
            db.scalars(
                select(AuthEvent).where(
                    AuthEvent.event_type == "refresh_reuse_detected",
                    AuthEvent.session_id == issued.session_id,
                )
            )
        )
        assert len(events) == 1
        assert events[0].detail["family_id"] == str(family_id)
        assert issued.refresh_token not in str(events[0].detail), "事件明细里不得出现令牌原文"
    finally:
        monkeypatch.undo()
        reset_settings_cache()


def _family_of(db, raw_token):
    db.rollback()
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_token))
    )
    assert row is not None
    return row.family_id


def test_ac1_duplicate_within_grace_window_returns_same_tokens(client, db):
    """同一条刷新令牌在 10 秒内重复提交：返回同一组新令牌，不判重放、不吊销。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    second = refresh(client, issued.refresh_token)
    assert first.status_code == second.status_code == 200
    assert first.json()["access_token"] == second.json()["access_token"]
    assert cookie_value(first) == cookie_value(second)

    family_id = _family_of(db, issued.refresh_token)
    rows = _family_rows(db, family_id)
    assert len(rows) == 2, "宽限期内重复请求只能产生一枚新令牌"
    assert rows[0].used_at is not None
    assert rows[0].revoked_at is None and rows[1].revoked_at is None

    db.rollback()
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is None
