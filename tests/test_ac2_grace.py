"""AC2 宽限：指纹绑定、窗口过期、过期行不能被 claim。"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.config import reset_settings_cache
from app.models import AuthSession, RefreshToken
from app.service import _claim
from app.token_logic import client_fingerprint, hash_token
from tests.support import ACCESS_COOKIE_NAME, cookie_value, login, refresh


def test_grace_requires_same_client_fingerprint(client, db):
    """换 UA 后重放旧令牌：指纹不同 -> 401，family 与会话全吊销。"""
    issued = login(client)
    first = client.post(
        "/api/iam/auth/refresh",
        cookies={"iam_refresh": issued.refresh_token},
        headers={"user-agent": "pytest-client-A"},
    )
    assert first.status_code == 200, first.text

    replay = client.post(
        "/api/iam/auth/refresh",
        cookies={"iam_refresh": issued.refresh_token},
        headers={"user-agent": "pytest-client-B"},
    )
    assert replay.status_code == 401, replay.text
    assert replay.json()["error"] == "refresh_reuse_detected"
    assert replay.json()["family_revoked"] is True

    db.expire_all()
    old = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == old.family_id)))
    assert family and all(row.revoked_at is not None for row in family)


def test_grace_same_fingerprint_returns_same_tokens(client, db):
    """同一 UA/IP 在窗口内重复提交：200，且拿到同一组令牌。"""
    issued = login(client)
    headers = {"user-agent": "pytest-client-A"}
    first = client.post(
        "/api/iam/auth/refresh",
        cookies={"iam_refresh": issued.refresh_token},
        headers=headers,
    )
    duplicate = client.post(
        "/api/iam/auth/refresh",
        cookies={"iam_refresh": issued.refresh_token},
        headers=headers,
    )
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    assert cookie_value(duplicate, ACCESS_COOKIE_NAME) == cookie_value(first, ACCESS_COOKIE_NAME)
    assert cookie_value(duplicate) == cookie_value(first)


def test_grace_after_rotated_at_window_is_replay(client, db, monkeypatch):
    """同一指纹但距 rotated_at 超过宽限秒数：仍按重放 401。"""
    monkeypatch.setenv("IAM_REFRESH_GRACE_SECONDS", "0.2")
    reset_settings_cache()
    try:
        issued = login(client)
        headers = {"user-agent": "pytest-client-A"}
        first = client.post(
            "/api/iam/auth/refresh",
            cookies={"iam_refresh": issued.refresh_token},
            headers=headers,
        )
        assert first.status_code == 200, first.text
        rotated = cookie_value(first)
        time.sleep(0.4)
        replay = client.post(
            "/api/iam/auth/refresh",
            cookies={"iam_refresh": issued.refresh_token},
            headers=headers,
        )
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

    assert _claim(db, row, datetime.now(timezone.utc), uuid.uuid4(), "0" * 32) is False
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
    """claim 被 expires_at 条件拒绝时不得留下半写状态（used_at/rotated_to 仍为空）。"""
    issued = login(client)
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    assert _claim(db, row, datetime.now(timezone.utc), uuid.uuid4(), "0" * 32) is False
    db.expire_all()
    fresh = db.get(RefreshToken, row.id)
    assert fresh.used_at is None
    assert fresh.rotated_to is None


def test_client_fp_does_not_contain_raw_ip():
    """指纹只保存二次哈希前缀，不含 IP 原文或其前 8 位。"""
    ip = "203.0.113.77"
    fp = client_fingerprint(ip, "pytest/1.0")
    assert len(fp) == 32 and all(ch in "0123456789abcdef" for ch in fp)
    assert ip not in fp and ip[:8] not in fp
    assert client_fingerprint("203.0.113.78", "pytest/1.0") != fp
    assert fp == client_fingerprint(ip, "pytest/1.0")