"""AC2 宽限：同一 X-Request-Id、窗口过期、继任派生与过期行不能被 claim。"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.config import reset_settings_cache
from app.models import AuthSession, RefreshToken
from app.service import _claim
from app.token_logic import client_fingerprint, hash_token, request_fingerprint
from tests.support import ACCESS_COOKIE_NAME, cookie_value, login, refresh


def test_grace_requires_same_request_id(client, db):
    """换一个 X-Request-Id 重放旧令牌：即使仍在窗口内也 401，family 与会话全吊销。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token, request_id="req-aaaaaaaa")
    assert first.status_code == 200, first.text

    replay = refresh(client, issued.refresh_token, request_id="req-bbbbbbbb")
    assert replay.status_code == 401, replay.text
    assert replay.json()["error"] == "refresh_reuse_detected"
    assert replay.json()["family_revoked"] is True

    db.expire_all()
    old = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == old.family_id)))
    assert family and all(row.revoked_at is not None for row in family)
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None
    assert session_row.revoke_reason == "refresh_reuse_detected"


def test_grace_same_request_id_returns_same_tokens(client, db):
    """同一令牌 + 同一 X-Request-Id 在窗口内重复提交：200，拿到同一组令牌。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token, request_id="req-same-0001")
    duplicate = refresh(client, issued.refresh_token, request_id="req-same-0001")
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    assert cookie_value(duplicate, ACCESS_COOKIE_NAME) == cookie_value(first, ACCESS_COOKIE_NAME)
    assert cookie_value(duplicate) == cookie_value(first)


def test_different_request_id_within_window_is_replay(client, db):
    """同一令牌 + 不同请求号，即使距首次轮换不足 10 秒也必须重放 401 并吊销全家。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token, request_id="req-first-001")
    assert first.status_code == 200, first.text
    assert cookie_value(first) != issued.refresh_token

    replay = refresh(client, issued.refresh_token, request_id="req-second-02")
    assert replay.status_code == 401, replay.text
    body = replay.json()
    assert body["error"] == "refresh_reuse_detected"
    assert body["family_revoked"] is True

    db.expire_all()
    family_id = db.scalar(
        select(RefreshToken.family_id).where(
            RefreshToken.token_hash == hash_token(issued.refresh_token)
        )
    )
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == family_id)))
    assert family and all(row.revoked_at is not None for row in family)


def test_grace_after_rotated_at_window_is_replay(client, db, monkeypatch):
    """同一请求号但距 rotated_at 超过宽限秒数：仍按重放 401。"""
    monkeypatch.setenv("IAM_REFRESH_GRACE_SECONDS", "0.2")
    reset_settings_cache()
    try:
        issued = login(client)
        first = refresh(client, issued.refresh_token, request_id="req-window-01")
        assert first.status_code == 200, first.text
        rotated = cookie_value(first)
        time.sleep(0.4)
        replay = refresh(client, issued.refresh_token, request_id="req-window-01")
        assert replay.status_code == 401, replay.text
        assert replay.json()["family_revoked"] is True
        assert refresh(client, rotated).status_code == 401
    finally:
        monkeypatch.undo()
        reset_settings_cache()


def test_claim_rejects_expired_row(client, db):
    """过期行过期后 claim 的条件 UPDATE 必须 rowcount=0，接口 401 且全家吊销。"""
    issued = login(client)
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    family_id = row.family_id
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    assert _claim(db, row, datetime.now(timezone.utc), "0" * 32) is False
    db.rollback()

    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401, rejected.text
    body = rejected.json()
    assert body["error"] == "session_expired"
    assert body["family_revoked"] is True

    db.expire_all()
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == family_id)))
    assert family and all(item.revoked_at is not None for item in family)
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None


def test_claim_expired_row_is_not_marked_used(client, db):
    """claim 被 expires_at 条件拒绝时不得留下半写状态（used_at/rotated_at 仍为空）。"""
    issued = login(client)
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    assert _claim(db, row, datetime.now(timezone.utc), "0" * 32) is False
    db.expire_all()
    fresh = db.get(RefreshToken, row.id)
    assert fresh.used_at is None
    assert fresh.rotated_at is None
    assert fresh.claim_fp is None


def test_client_fp_does_not_contain_raw_ip():
    """指纹只保存二次哈希前缀，不含 IP 原文或其前 8 位。"""
    ip = "203.0.113.77"
    fp = client_fingerprint(ip, "pytest/1.0")
    assert len(fp) == 32 and all(ch in "0123456789abcdef" for ch in fp)
    assert ip not in fp and ip[:8] not in fp
    assert client_fingerprint("203.0.113.78", "pytest/1.0") != fp
    assert fp == client_fingerprint(ip, "pytest/1.0")


def test_request_fp_does_not_contain_raw_request_id():
    """请求号落库前同样只存 32 位摘要，原文不出现在 claim_fp 里。"""
    request_id = "req-secret-0123456789"
    fp = request_fingerprint(request_id)
    assert len(fp) == 32 and all(ch in "0123456789abcdef" for ch in fp)
    assert request_id not in fp and request_id[:8] not in fp
    assert fp == request_fingerprint(request_id)
    assert fp != request_fingerprint("req-secret-0123456780")
