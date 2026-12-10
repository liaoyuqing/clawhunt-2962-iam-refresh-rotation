"""AC2 宽限：只看服务端时间窗与继任状态，不依赖自定义请求头，也不看客户端指纹。"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.config import reset_settings_cache
from app.models import AuthSession, RefreshToken
from app.service import _claim
from app.token_logic import hash_token
from tests.support import access_token, cookie_value, login, refresh


def test_grace_does_not_require_custom_header(client, db):
    """不带任何自定义头：同一令牌重试仍返回同一组令牌。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    duplicate = refresh(client, issued.refresh_token)
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    assert access_token(duplicate) == access_token(first)
    assert cookie_value(duplicate) == cookie_value(first)


def test_grace_ignores_user_agent_change(client, db):
    """同一令牌、UA 变化但仍在 10 秒内：仍返回同一组令牌（判定只看时间窗与继任状态）。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token, headers={"user-agent": "browser/1.0"})
    assert first.status_code == 200, first.text

    duplicate = refresh(client, issued.refresh_token, headers={"user-agent": "browser/2.0"})
    assert duplicate.status_code == 200, duplicate.text
    assert access_token(duplicate) == access_token(first)
    assert cookie_value(duplicate) == cookie_value(first)

    db.rollback()
    old = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == old.family_id)))
    assert len(family) == 2, "不同来源的 10 秒内重试也只能新增一枚刷新令牌"
    assert all(row.revoked_at is None for row in family), "来源不同不得触发重放吊销"


def test_grace_repeat_returns_same_tokens(client, db):
    """同一 UA 下重复提交：命中宽限，body 与 Cookie 都必须是第一次那组。"""
    issued = login(client)
    headers = {"user-agent": "browser/9.9"}
    first = refresh(client, issued.refresh_token, headers=headers)
    duplicate = refresh(client, issued.refresh_token, headers=headers)
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    assert access_token(duplicate) == access_token(first)
    assert cookie_value(duplicate) == cookie_value(first)

    db.rollback()
    old = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token)))
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == old.family_id)))
    assert len(family) == 2, "宽限期内重复刷新只能新增一枚刷新令牌，不重复签发"


def test_grace_window_uses_used_at_not_rotated_at(client, db):
    """窗口按 now-used_at 计算：即使 rotated_at 被写成很久以前，仍应命中宽限。"""
    issued = login(client)
    headers = {"user-agent": "clock/1.0"}
    first = refresh(client, issued.refresh_token, headers=headers)
    assert first.status_code == 200, first.text

    db.expire_all()
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    row.rotated_at = datetime.now(timezone.utc) - timedelta(hours=1)
    db.commit()

    duplicate = refresh(client, issued.refresh_token, headers=headers)
    assert duplicate.status_code == 200, duplicate.text
    assert access_token(duplicate) == access_token(first)
    assert cookie_value(duplicate) == cookie_value(first)


def test_grace_marks_used_at_and_rotated_at(client, db):
    """抢占成功的旧行必须留下 used_at 与 rotated_at；题面没有的指纹列不得再出现。"""
    issued = login(client)
    assert refresh(client, issued.refresh_token).status_code == 200

    db.expire_all()
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    assert row.used_at is not None and row.rotated_at is not None
    assert not hasattr(row, "claim_fp"), "题面没有 claim_fp 列"


def test_grace_after_window_is_replay(client, db, monkeypatch):
    """同一令牌但距 used_at 超过宽限秒数：按重放 401。"""
    monkeypatch.setenv("IAM_REFRESH_GRACE_SECONDS", "0.2")
    reset_settings_cache()
    try:
        issued = login(client)
        first = refresh(client, issued.refresh_token)
        assert first.status_code == 200, first.text
        rotated = cookie_value(first)
        time.sleep(0.4)
        replay = refresh(client, issued.refresh_token)
        assert replay.status_code == 401, replay.text
        assert replay.json()["family_revoked"] is True
        assert refresh(client, rotated).status_code == 401
    finally:
        monkeypatch.undo()
        reset_settings_cache()


def test_claim_rejects_expired_row(client, db):
    """过期行 claim 的条件 UPDATE 必须 rowcount=0，接口 401 TOKEN_EXPIRED。"""
    issued = login(client)
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    assert _claim(db, row, datetime.now(timezone.utc)) is False
    db.rollback()

    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401, rejected.text
    body = rejected.json()
    assert body["error"] == "TOKEN_EXPIRED" and body["token_revoked"] is True

    db.expire_all()
    old = db.get(RefreshToken, row.id)
    assert old.revoked_at is not None
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is None


def test_claim_expired_row_is_not_marked_used(client, db):
    """claim 被 expires_at 条件拒绝时不得留下半写状态（used_at/rotated_at 仍为空）。"""
    issued = login(client)
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    assert _claim(db, row, datetime.now(timezone.utc)) is False
    db.expire_all()
    fresh = db.get(RefreshToken, row.id)
    assert fresh.used_at is None and fresh.rotated_at is None
