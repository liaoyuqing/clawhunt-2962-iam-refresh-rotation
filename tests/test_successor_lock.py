"""继任令牌判定的锁语义：判定与吊销同一事务，PG 下行锁把继任者挡到提交之后。"""
from __future__ import annotations

import os
import threading
import time

import pytest

from sqlalchemy import select, text

from app.db import get_engine, get_sessionmaker
from app.models import RefreshToken
from app.service import rotate_refresh
from tests.support import cookie_value, login, refresh


def _family(db, session_id):
    return db.scalars(
        select(RefreshToken)
        .where(RefreshToken.session_id == session_id)
        .order_by(RefreshToken.issued_at)
    ).all()


@pytest.mark.skipif(
    not os.environ.get("IAM_TEST_DATABASE_URL"),
    reason="requires PostgreSQL: SELECT ... FOR UPDATE blocks the other connection",
)
def test_successor_for_update_blocks_replay_decision_until_commit(client, db):
    """另一个连接持有继任行锁时，重放判定必须等它提交：先阻塞，再给出 401。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200
    second = refresh(client, cookie_value(first))
    assert second.status_code == 200

    rows = _family(db, issued.session_id)
    assert len(rows) == 3
    successor = rows[1]  # T0 的继任，且它自己也已被用过
    assert successor.used_at is not None

    holder = get_engine().connect()
    holder.execute(
        text("SELECT id FROM refresh_tokens WHERE id = :i FOR UPDATE"),
        {"i": successor.id},
    )

    results: list = []
    started = time.monotonic()

    def worker() -> None:
        session = get_sessionmaker()()
        try:
            results.append(rotate_refresh(session, issued.refresh_token))
        finally:
            session.close()

    thread = threading.Thread(target=worker)
    thread.start()
    time.sleep(0.4)  # 继任行锁还握着：判定线程应当卡在这里
    assert results == [], "replay decision did not wait for the successor row lock"
    holder.commit()
    holder.close()
    thread.join(timeout=30)
    assert len(results) == 1
    assert results[0].status_code == 401
    assert results[0].body["error"] == "refresh_reuse_detected"
    assert time.monotonic() - started >= 0.4


def test_successor_used_replay_without_row_lock_is_still_401(db, client):
    """SQLite 方言忽略 FOR UPDATE，判定语义必须与 PG 一致：照样 401 并吊销整族。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200
    second = refresh(client, cookie_value(first))
    assert second.status_code == 200

    result = rotate_refresh(db, issued.refresh_token, user_agent="test/successor")
    assert result.status_code == 401
    assert result.body["error"] == "refresh_reuse_detected"
    assert result.reuse_detected is True
    rows = _family(db, issued.session_id)
    assert rows and all(row.revoked_at is not None for row in rows)
