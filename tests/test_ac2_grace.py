"""AC2 宽限：全部条件由服务端派生，不依赖任何自定义请求头。"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.config import reset_settings_cache
from app.models import AuthSession, RefreshToken
from app.service import _claim
from app.token_logic import client_fingerprint, hash_token
from tests.support import ACCESS_COOKIE_NAME, cookie_value, login, refresh


def test_grace_does_not_require_custom_header(client, db):
    """不带任何自定义头：同一令牌同客户端重试仍返回同一组令牌。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    duplicate = refresh(client, issued.refresh_token)
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    assert cookie_value(duplicate, ACCESS_COOKIE_NAME) == cookie_value(first, ACCESS_COOKIE_NAME)
    assert cookie_value(duplicate) == cookie_value(first)


def test_grace_rejects_different_client_fingerprint(client, db):
    """同一令牌但 UA 变化（指纹不同）：即使仍在 10 秒内也 401 并吊销全家。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200, first.text

    replay = refresh(client, issued.refresh_token, headers={"user-agent": "attacker/1.0"})
    assert replay.status_code == 401, replay.text
    body = replay.json()
    assert body["error"] == "refresh_reuse_detected"
    assert body["family_revoked"] is True

    db.expire_all()
    old = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == old.family_id)))
    assert family and all(row.revoked_at is not None for row in family)
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None
    assert session_row.revoke_reason == "refresh_reuse_detected"


def test_grace_same_fingerprint_returns_same_tokens(client, db):
    """两端都带同一个 UA：指纹一致，重试命中宽限并返回同一组新令牌。"""
    issued = login(client)
    headers = {"user-agent": "browser/9.9"}
    first = refresh(client, issued.refresh_token, headers=headers)
    duplicate = refresh(client, issued.refresh_token, headers=headers)
    assert first.status_code == duplicate.status_code == 200, duplicate.text
    assert cookie_value(duplicate, ACCESS_COOKIE_NAME) == cookie_value(first, ACCESS_COOKIE_NAME)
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
    assert cookie_value(duplicate, ACCESS_COOKIE_NAME) == cookie_value(first, ACCESS_COOKIE_NAME)
    assert cookie_value(duplicate) == cookie_value(first)


def test_claim_fp_is_client_fingerprint(client, db):
    """claim_fp 必须是服务端从连接 IP 与 UA 派生的 32 位摘要，不是请求头原文。"""
    issued = login(client)
    headers = {"user-agent": "fp-test/1.0"}
    assert refresh(client, issued.refresh_token, headers=headers).status_code == 200

    db.expire_all()
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    expected = client_fingerprint("testclient", "fp-test/1.0")
    assert row.claim_fp == expected
    assert len(row.claim_fp) == 32 and all(ch in "0123456789abcdef" for ch in row.claim_fp)


def test_grace_after_window_is_replay(client, db, monkeypatch):
    """同一客户端但距 used_at 超过宽限秒数：按重放 401。"""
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

    assert _claim(db, row, datetime.now(timezone.utc), "0" * 32) is False
    db.rollback()

    rejected = refresh(client, issued.refresh_token)
    assert rejected.status_code == 401, rejected.text
    body = rejected.json()
    assert body["error"] == "TOKEN_EXPIRED"
    assert body["token_revoked"] is True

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