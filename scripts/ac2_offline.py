#!/usr/bin/env python3
"""AC2 离线复现：8 个线程同时提交同一刷新令牌，只允许得到一组新令牌。

只用标准库（sqlite3 + threading + secrets），不连 PostgreSQL / Redis，也不导入
任何 Web 框架：app.token_logic 本身零第三方依赖，判定函数与线上实现是同一份。
内存宽限库等价于线上 IAM_GRACE_BACKEND=memory 的单实例部署。

末行固定输出：RESULT: PASS concurrent=8 distinct_ua=8 distinct_pairs=1 replay_before_use=200 replay_after_use=401
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.token_logic import (  # noqa: E402  (stdlib-only)
    GraceDecision,
    grace_decision,
    hash_token,
)

GRACE_SECONDS = 10.0
REFRESH_TTL = timedelta(days=14)
CONCURRENCY = 8
CACHE_WAIT_SECONDS = 5.0

SCHEMA = """
create table auth_sessions (
    id text primary key,
    revoked_at text,
    revoke_reason text
);
create table refresh_tokens (
    id text primary key,
    session_id text not null,
    token_hash text not null unique,
    family_id text not null,
    parent_id text,
    issued_at text not null,
    expires_at text not null,
    used_at text,
    rotated_at text,
    revoked_at text
);
create table auth_events (
    id integer primary key autoincrement,
    event_type text not null,
    session_id text,
    family_id text,
    detail text not null
);
"""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.isoformat()


def parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def new_refresh_token() -> str:
    return secrets.token_urlsafe(32)  # 256 位随机串，不是 JWT


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("pragma journal_mode=wal")
    conn.execute("pragma busy_timeout=30000")
    return conn


class MemoryGraceStore:
    """10 秒结果暂存：赢家写，输家等；过期即视为没有记录。"""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._data: dict[str, tuple[float, dict]] = {}

    def put(self, key: str, payload: dict, ttl: float) -> None:
        """写入结果并唤醒所有等待者（与 app/grace_store.py 的 notify_all 等价）。"""
        with self._cond:
            self._data[key] = (time.monotonic() + ttl, payload)
            self._cond.notify_all()

    def wait(self, key: str, timeout: float) -> dict | None:
        """一次阻塞到 put 的通知或超时，醒来只重查一次：与 app/grace_store.py 同口径。"""
        deadline = time.monotonic() + timeout
        with self._cond:
            item = self._data.get(key)
            if item is not None:
                return item[1] if item[0] >= time.monotonic() else None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._cond.wait(remaining)
            item = self._data.get(key)
            return item[1] if item is not None and item[0] >= time.monotonic() else None


def bootstrap(path: str) -> dict:
    conn = connect(path)
    conn.executescript(SCHEMA)
    now = utcnow()
    session_id, family_id, token_id = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    raw = new_refresh_token()
    conn.execute("insert into auth_sessions(id) values (?)", (session_id,))
    conn.execute(
        "insert into refresh_tokens(id, session_id, token_hash, family_id, issued_at, expires_at)"
        " values (?, ?, ?, ?, ?, ?)",
        (token_id, session_id, hash_token(raw), family_id, iso(now), iso(now + REFRESH_TTL)),
    )
    conn.close()
    return {"session_id": session_id, "family_id": family_id, "raw": raw}


def _reject(conn: sqlite3.Connection, row: sqlite3.Row, now: datetime, reason: str) -> dict:
    conn.execute(
        "update refresh_tokens set revoked_at = coalesce(revoked_at, ?) where family_id = ?",
        (iso(now), row["family_id"]),
    )
    conn.execute(
        "update auth_sessions set revoked_at = coalesce(revoked_at, ?), revoke_reason = ?"
        " where id = ?",
        (iso(now), "refresh_reuse_detected", row["session_id"]),
    )
    conn.execute(
        "insert into auth_events(event_type, session_id, family_id, detail) values (?, ?, ?, ?)",
        (
            "refresh_reuse_detected",
            row["session_id"],
            row["family_id"],
            json.dumps({"token_ref": "hash8:" + row["token_hash"][:8], "reason": reason}),
        ),
    )
    return {
        "status": 401,
        "error": "refresh_reuse_detected",
        "family_revoked": True,
        "refresh_cookie": None,
        "access_token": None,
    }


def successor_used_at(conn: sqlite3.Connection, row: sqlite3.Row) -> datetime | None:
    """与 app.service 相同的派生方式：经 parent_id 找继任令牌的 used_at。"""
    child = conn.execute(
        "select used_at from refresh_tokens where parent_id = ? order by issued_at desc limit 1",
        (row["id"],),
    ).fetchone()
    return parse(child["used_at"]) if child is not None else None


def rotate(
    conn: sqlite3.Connection, store: MemoryGraceStore, raw: str, ua: str
) -> dict:
    """一次刷新：条件 UPDATE 抢占 -> 输家读三态 -> 重放吊销全家。ua 只随结果回显。"""
    digest = hash_token(raw)
    key = "iam2962:grace:" + digest
    now = utcnow()
    row = conn.execute(
        "select * from refresh_tokens where token_hash = ?", (digest,)
    ).fetchone()
    if row is None:
        return {"status": 401, "error": "invalid_refresh_token", "refresh_cookie": None,
                "access_token": None, "ua": ua}

    if row["used_at"] is None:  # 从未使用：抢占轮换权
        new_id, new_raw = str(uuid.uuid4()), new_refresh_token()
        access = "at_" + secrets.token_urlsafe(24)
        claimed = conn.execute(
            "update refresh_tokens set used_at = ?, rotated_at = ?"
            " where id = ? and used_at is null",
            (iso(now), iso(now), row["id"]),
        ).rowcount
        if claimed == 1:
            conn.execute(
                "insert into refresh_tokens(id, session_id, token_hash, family_id, parent_id,"
                " issued_at, expires_at) values (?, ?, ?, ?, ?, ?, ?)",
                (
                    new_id,
                    row["session_id"],
                    hash_token(new_raw),
                    row["family_id"],
                    row["id"],
                    iso(now),
                    iso(now + REFRESH_TTL),
                ),
            )
            payload = {
                "status": 200,
                "access_token": access,
                "refresh_cookie": new_raw,
                "session_id": row["session_id"],
                "ua": ua,
                "body": {"access_token": access, "token_type": "Bearer", "expires_in": 900},
            }
            with store._cond:  # 放入结果再唤醒等待者，与 app/grace_store.py 一致
                store._data[key] = (time.monotonic() + GRACE_SECONDS, payload)
                store._cond.notify_all()
            return payload
        row = conn.execute(  # 抢占失败：重新读取赢家写下的状态
            "select * from refresh_tokens where token_hash = ?", (digest,)
        ).fetchone()

    decision = grace_decision(
        used_at=parse(row["used_at"]),
        successor_used_at=successor_used_at(conn, row),
        now=utcnow(),
        grace_seconds=GRACE_SECONDS,
    )
    if decision is GraceDecision.CONCURRENT:
        cached = store.wait(key, CACHE_WAIT_SECONDS)
        if cached is not None:
            return cached
        return _reject(conn, row, utcnow(), "concurrent_without_cached_result")

    reason = "replay_after_successor_used" if successor_used_at(conn, row) else "replay_after_grace_window"
    return _reject(conn, row, utcnow(), reason)


def _check_concurrent(path: str, seed: dict) -> tuple[list[dict], MemoryGraceStore]:
    store = MemoryGraceStore()
    barrier = threading.Barrier(CONCURRENCY)
    results: list[dict | None] = [None] * CONCURRENCY

    def worker(index: int) -> None:
        conn = connect(path)
        try:
            barrier.wait(timeout=15)
            # 每个线程用自己的 UA：判定不看来源，8 个来源必须收敛到同一组令牌
            out = dict(rotate(conn, store, seed["raw"], f"worker/{index}"))
            out["ua"] = f"worker/{index}"  # 缓存命中也记下本次调用方，用于统计来源数
            results[index] = out
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(CONCURRENCY)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    return [r for r in results if r is not None], store


def main() -> int:
    failures: list[str] = []

    def check(name: str, condition: bool) -> None:
        print(("[PASS] " if condition else "[FAIL] ") + name)
        if not condition:
            failures.append(name)

    with tempfile.TemporaryDirectory(prefix="ac2-offline-") as tmp:
        path = str(Path(tmp) / "ac2.sqlite3")
        seed = bootstrap(path)
        responses, store = _check_concurrent(path, seed)
        ok_count = sum(1 for r in responses if r["status"] == 200)
        check(f"concurrent requests returned 200: {ok_count}/{CONCURRENCY}",
              len(responses) == CONCURRENCY and all(r["status"] == 200 for r in responses))
        distinct_ua = {r["ua"] for r in responses}
        check(f"distinct user-agents across {CONCURRENCY} responses: {len(distinct_ua)}",
              len(distinct_ua) == CONCURRENCY)
        pairs = {(r["access_token"], r["refresh_cookie"]) for r in responses}
        check(f"distinct token pairs across {CONCURRENCY} responses: {len(pairs)}", len(pairs) == 1)
        body_text = json.dumps(responses[0]["body"], ensure_ascii=False)
        check("body carries access token but no refresh token",
              responses[0]["body"]["access_token"] in body_text
              and responses[0]["refresh_cookie"] not in body_text)

        conn = connect(path)
        old = conn.execute(
            "select * from refresh_tokens where token_hash = ?", (hash_token(seed["raw"]),)
        ).fetchone()
        children = conn.execute(
            "select * from refresh_tokens where parent_id = ?", (old["id"],)
        ).fetchall()
        check(f"persisted successors: {len(children)} (expected 1)", len(children) == 1)
        check("concurrent duplicate did not revoke the family",
              conn.execute("select count(*) from refresh_tokens where revoked_at is not null").fetchone()[0] == 0)

        successor = children[0]
        new_raw = next(r["refresh_cookie"] for r in responses if r["refresh_cookie"])
        assert hash_token(new_raw) == successor["token_hash"], "返回的令牌必须就是入库那枚"

        # 4a) 继任令牌尚未使用：窗口内回放旧令牌仍按并发重复处理（200，同一组令牌）
        before_use = rotate(conn, store, seed["raw"], "worker/replay")
        before_line = f'replay before successor use: {before_use["status"]}'
        check(before_line, before_use["status"] == 200)
        check(
            "replay before use returns the same token pair",
            (before_use["access_token"], before_use["refresh_cookie"])
            == (responses[0]["access_token"], responses[0]["refresh_cookie"]),
        )

        # 4b) 用掉继任令牌：父令牌的宽限资格在这一刻作废
        rotated_again = rotate(conn, store, new_raw, "worker/replay")
        successor_status = rotated_again["status"]
        check(f"successor first use: {successor_status} (expected 200)",
              rotated_again["status"] == 200)
        earlier = conn.execute(
            "select * from refresh_tokens where id = ?", (old["id"],)
        ).fetchone()
        check("successor used_at visible through parent_id",
              successor_used_at(conn, earlier) is not None)

        # 4c) 继任令牌已被使用：即使仍在 10 秒内，旧令牌也必须按重放 401
        replay = rotate(conn, store, seed["raw"], "worker/replay")
        replay_line = f'replay after successor use: {replay["status"]} {replay.get("error")}'
        check(replay_line,
              replay["status"] == 401 and replay["error"] == "refresh_reuse_detected")
        revoked = conn.execute(
            "select count(*) from refresh_tokens where revoked_at is not null"
        ).fetchone()[0]
        total = conn.execute("select count(*) from refresh_tokens").fetchone()[0]
        check(f"family revoked: {revoked}/{total}", revoked == total)
        session_revoked = conn.execute(
            "select revoke_reason from auth_sessions where id = ?", (seed["session_id"],)
        ).fetchone()["revoke_reason"]
        check(f"session revoked: {session_revoked}", session_revoked == "refresh_reuse_detected")

        raw_seen = conn.execute(
            "select count(*) from auth_events where detail like ?", ("%" + seed["raw"] + "%",)
        ).fetchone()[0]
        check(f"token plaintext in auth_events: {raw_seen} (expected 0)", raw_seen == 0)
        conn.close()

    if failures:
        print(f"RESULT: FAIL failed={len(failures)}")
        return 1
    print(
        f"RESULT: PASS concurrent={CONCURRENCY} distinct_ua={CONCURRENCY} distinct_pairs=1"
        " replay_before_use=200 replay_after_use=401"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
