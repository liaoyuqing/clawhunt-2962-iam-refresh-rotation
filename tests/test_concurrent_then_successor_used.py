"""先并发宽限、后继任被使用：同一个旧令牌的命运必须按「继任是否已用」切换。

顺序是关键的不变量：同一条旧令牌先走 AC2 的并发宽限（拿到赢家那组令牌，不吊销），
随后它的继任令牌被合法用掉，再次提交旧令牌就必须立刻按 AC1 判重放——宽限只覆盖
「继任仍未用」的那段时间，不能把之后的任何提交都当成并发。两个用例分别验证
「同一进程内串联」与「线程里真并发，宽限命中之后再前进」。
"""
from __future__ import annotations

import threading

from sqlalchemy import select

from app.db import get_sessionmaker
from app.models import AuthSession, RefreshToken
from app.service import rotate_refresh
from app.token_logic import hash_token
from tests.support import access_token, cookie_value, login, refresh


def _rotate(raw_token):
    """每次判定用自己的会话，模拟两个互相独立的请求。"""
    session = get_sessionmaker()()
    try:
        return rotate_refresh(session, raw_token)
    finally:
        session.close()


def _row(db, raw_token):
    db.rollback()
    return db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_token))
    )


def test_concurrent_grace_then_successor_used_becomes_replay(client, db):
    """宽限命中 → 继任前进 → 旧令牌再提交：200 / 200 / 200 / 401 的四步台阶。"""
    issued = login(client)
    winner = refresh(client, issued.refresh_token)
    assert winner.status_code == 200, winner.text
    dup = refresh(client, issued.refresh_token)
    assert dup.status_code == 200, dup.text
    assert access_token(dup) == access_token(winner), "第一步必须是宽限，不能是重放"
    successor = cookie_value(winner)

    forward = refresh(client, successor)  # 继任被合法使用，链前进一步
    assert forward.status_code == 200, forward.text
    assert _row(db, successor).used_at is not None

    late = refresh(client, issued.refresh_token)  # 仍距首次刷新不到 10 秒
    assert late.status_code == 401, late.text
    assert late.json()["error"] == "refresh_reuse_detected"

    db.rollback()
    old = _row(db, issued.refresh_token)
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.family_id == old.family_id)))
    assert len(family) == 3
    assert all(row.revoked_at is not None for row in family)
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None
    assert refresh(client, cookie_value(forward)).status_code == 401


def test_threaded_duplicates_grace_then_replay_after_advance(client, db):
    """线程内真并发两次提交只签发一组令牌；等继任被用后，旧令牌第三次提交必须 401。"""
    issued = login(client)
    results: list = []
    barrier = threading.Barrier(2)

    def worker() -> None:
        session = get_sessionmaker()()
        try:
            barrier.wait(timeout=30)
            results.append(rotate_refresh(session, issued.refresh_token))
        finally:
            session.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert len(results) == 2
    assert [r.status_code for r in results] == [200, 200], [r.body for r in results]
    assert len({r.refresh_token for r in results}) == 1, "并发两枚必须拿到同一枚继任"
    false_alarms = [r for r in results if r.body.get("error")]
    assert not false_alarms, "继任未用时不得有误判"

    successor = results[0].refresh_token
    forward = rotate_refresh(get_sessionmaker()(), successor)
    assert forward.status_code == 200, forward.body

    late = rotate_refresh(get_sessionmaker()(), issued.refresh_token)
    assert late.status_code == 401, late.body
    assert late.body["error"] == "refresh_reuse_detected"
    db.rollback()
    old = _row(db, issued.refresh_token)
    assert old.revoked_at is not None

