"""AC2：10 秒内同一刷新令牌的两个并发请求拿到相同的新令牌。"""
from __future__ import annotations

import os
import threading
import time

import pytest

from sqlalchemy import select

from app.config import reset_settings_cache
from app.grace import get_grace_store, reset_grace_store
from app.models import RefreshToken
from app.token_logic import hash_token
from tests.support import cookie_value, login, refresh


@pytest.mark.skipif(
    not os.environ.get("IAM_TEST_DATABASE_URL"),
    reason="requires PostgreSQL: cross-connection row locking",
)
def test_ac2_two_concurrent_refresh_requests_get_identical_tokens(client, db):
    """两个线程用同一条刷新令牌同时打接口：都 200，且新访问令牌/新刷新令牌字面相同。"""
    issued = login(client)

    results: dict[str, object] = {}
    barrier = threading.Barrier(2)

    def worker(name: str) -> None:
        from fastapi.testclient import TestClient

        from app.main import app

        with TestClient(app) as thread_client:
            barrier.wait(timeout=15)  # 两个线程都就位后再同时发请求
            results[name] = thread_client.post(
                "/api/iam/auth/refresh",
                cookies={"iam_refresh": issued.refresh_token},
            )

    threads = [threading.Thread(target=worker, args=(f"t{i}",)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert len(results) == 2, "两个并发请求都必须返回"

    responses = list(results.values())
    assert [r.status_code for r in responses] == [200, 200], [r.text for r in responses]
    access_tokens = {r.json()["access_token"] for r in responses}
    refresh_tokens = {cookie_value(r) for r in responses}
    assert len(access_tokens) == 1, f"并发请求拿到了不同的访问令牌: {len(access_tokens)} 种"
    assert len(refresh_tokens) == 1, f"并发请求拿到了不同的新刷新令牌: {len(refresh_tokens)} 种"
    assert refresh_tokens.pop() != issued.refresh_token

    db.rollback()
    old = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(issued.refresh_token))
    )
    children = list(
        db.scalars(select(RefreshToken).where(RefreshToken.parent_id == old.id))
    )
    assert len(children) == 1, "并发重复请求只能落一枚新刷新令牌"
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == old.family_id)))
    assert all(row.revoked_at is None for row in family), "并发重复不得触发重放吊销"


def test_ac2_concurrent_double_submit_does_not_revoke_session(client, db):
    """并发宽限完成后，会话仍然可用（下一个正常刷新请求能成功）。"""
    issued = login(client)
    first = client.post(
        "/api/iam/auth/refresh", cookies={"iam_refresh": issued.refresh_token}
    )
    second = client.post(
        "/api/iam/auth/refresh", cookies={"iam_refresh": issued.refresh_token}
    )
    assert first.status_code == second.status_code == 200
    carried = cookie_value(first)
    third = client.post(
        "/api/iam/auth/refresh", cookies={"iam_refresh": carried}
    )
    assert third.status_code == 200, third.text


def test_ac2_grace_covers_only_unfinished_rotations(client, db):
    """三态：继任者未用→重复提交得同组令牌；继任者一用→旧令牌立即算重放。"""
    issued = login(client)
    raw = issued.refresh_token

    first = refresh(client, raw)
    assert first.status_code == 200, first.text
    successor = cookie_value(first)

    duplicate = refresh(client, raw)  # 继任者尚未使用：并发重复
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["access_token"] == first.json()["access_token"]
    assert cookie_value(duplicate) == successor

    used = refresh(client, successor)  # 继任者被使用：这一瞬间之后旧令牌不能再宽限
    assert used.status_code == 200, used.text
    latest = cookie_value(used)

    replay = refresh(client, raw)
    assert replay.status_code == 401, replay.text
    assert replay.json()["error"] == "refresh_reuse_detected"
    assert replay.json()["family_revoked"] is True
    assert not [
        h for h in replay.headers.get_list("set-cookie") if h.startswith("iam_refresh=")
    ], "重放响应不得再发新 Cookie"

    assert refresh(client, latest).status_code == 401


def test_ac2_grace_window_expiry_turns_duplicate_into_replay(client, db, monkeypatch):
    """宽限不是无限幂等：窗口过期后同一令牌再提交 → 401 + family 全吊销。"""
    monkeypatch.setenv("IAM_REFRESH_GRACE_SECONDS", "0.2")
    reset_settings_cache()
    try:
        issued = login(client)
        first = refresh(client, issued.refresh_token)
        assert first.status_code == 200, first.text
        rotated = cookie_value(first)

        time.sleep(0.4)  # 超过 0.2 秒宽限窗口

        replay = refresh(client, issued.refresh_token)
        assert replay.status_code == 401, replay.text
        body = replay.json()
        assert body["error"] == "refresh_reuse_detected"
        assert body["family_revoked"] is True

        sibling = refresh(client, rotated)
        assert sibling.status_code == 401, sibling.text
    finally:
        monkeypatch.undo()
        reset_settings_cache()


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
    assert duplicate.json()["access_token"] == first.json()["access_token"]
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


@pytest.mark.skipif(
    not os.environ.get("IAM_TEST_DATABASE_URL"),
    reason="requires PostgreSQL: cross-connection row locking",
)
def test_ac2_memory_backend_single_instance_returns_identical_tokens(
    client, db, monkeypatch
):
    """显式 IAM_GRACE_BACKEND=memory（单实例）时，双线程并发仍拿到同一组令牌。"""
    monkeypatch.setenv("IAM_GRACE_BACKEND", "memory")
    reset_settings_cache()
    reset_grace_store()
    try:
        assert get_grace_store().backend == "memory"
        issued = login(client)

        barrier = threading.Barrier(2)
        results: list = []

        def worker() -> None:
            from fastapi.testclient import TestClient

            from app.main import app

            with TestClient(app) as thread_client:
                barrier.wait(timeout=15)
                results.append(
                    thread_client.post(
                        "/api/iam/auth/refresh",
                        cookies={"iam_refresh": issued.refresh_token},
                    )
                )

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        assert len(results) == 2
        assert [r.status_code for r in results] == [200, 200], [r.text for r in results]
        assert len({r.json()["access_token"] for r in results}) == 1
        assert len({cookie_value(r) for r in results}) == 1
    finally:
        monkeypatch.undo()
        reset_settings_cache()
        reset_grace_store()

def test_grace_concurrent_only_before_successor_used(client, db):
    """继任令牌尚未使用：窗口内重复提交返回同一组令牌，且经 rotated_to 派生仍是未使用。"""
    issued = login(client)
    raw = issued.refresh_token
    first = refresh(client, raw)
    assert first.status_code == 200, first.text
    successor = cookie_value(first)

    duplicate = refresh(client, raw)
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["access_token"] == first.json()["access_token"]
    assert cookie_value(duplicate) == successor

    db.expire_all()
    old = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw))
    )
    assert old.used_at is not None
    assert db.scalar(
        select(RefreshToken.used_at).where(RefreshToken.id == old.rotated_to)
    ) is None, "继任令牌未使用，才允许并发宽限"


def test_grace_after_successor_used_is_replay_401(client, db):
    """继任令牌已被使用：即使距轮换不足 10 秒，旧令牌也必须 401 并吊销全家。"""
    issued = login(client)
    raw = issued.refresh_token
    first = refresh(client, raw)
    assert first.status_code == 200, first.text
    successor = cookie_value(first)

    used = refresh(client, successor)
    assert used.status_code == 200, used.text

    replay = refresh(client, raw)
    assert replay.status_code == 401, replay.text
    body = replay.json()
    assert body["error"] == "refresh_reuse_detected"
    assert body["family_revoked"] is True

    db.expire_all()
    old = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw))
    )
    assert db.scalar(
        select(RefreshToken.used_at).where(RefreshToken.id == old.rotated_to)
    ) is not None, "继任令牌已使用 -> 旧令牌按重放处理"
    assert old.revoked_at is not None


def test_grace_expired_is_replay_401(client, db, monkeypatch):
    """宽限窗口过期（0.2s）后同一令牌再提交：401 + family 吊销，不返回缓存令牌。"""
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
        body = replay.json()
        assert body["error"] == "refresh_reuse_detected"
        assert body["family_revoked"] is True
        assert refresh(client, rotated).status_code == 401
    finally:
        monkeypatch.undo()
        reset_settings_cache()
