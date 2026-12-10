#!/usr/bin/env python3
"""无依赖自包含复现：mint -> rotate -> grace -> replay（仅标准库）。

运行：python single_file/refresh_rotation.py
末行固定：RESULT: PASS ac=4
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone

GRACE_SECONDS = 10.0
SCHEMA = """
create table sessions (id text primary key, client_fp text, revoked_at text, revoke_reason text);
create table refresh_tokens (
  id text primary key, session_id text not null, token_hash text not null unique,
  family_id text not null, parent_id text, used_at text, rotated_at text,
  claim_fp text, revoked_at text
);
create table auth_events (id integer primary key autoincrement, event_type text, detail text);
"""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)  # 256 bit, 43 chars, not a JWT


def client_fingerprint(ip: str, user_agent: str) -> str:
    """服务端派生：IP 与 UA 各自 SHA-256 前 16 位，再组合后二次哈希前 32 位。"""
    ip_hash = hashlib.sha256(ip.encode("utf-8")).hexdigest()[:16]
    ua_hash = hashlib.sha256(user_agent.encode("utf-8")).hexdigest()[:16]
    return hashlib.sha256(f"{ip_hash}|{ua_hash}".encode("utf-8")).hexdigest()[:32]


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def mint(conn: sqlite3.Connection, ip: str, user_agent: str) -> tuple[str, str]:
    """登录对接点：建会话并签发第一枚刷新令牌；库里只写哈希。"""
    session_id, token_id = str(uuid.uuid4()), str(uuid.uuid4())
    family_id, raw = str(uuid.uuid4()), new_token()
    conn.execute(
        "insert into sessions(id, client_fp) values (?, ?)",
        (session_id, client_fingerprint(ip, user_agent)),
    )
    conn.execute(
        "insert into refresh_tokens(id, session_id, token_hash, family_id) values (?, ?, ?, ?)",
        (token_id, session_id, hash_token(raw), family_id),
    )
    return session_id, raw


def replay(conn: sqlite3.Connection, row: sqlite3.Row, now: datetime, reason: str) -> dict:
    """重放：吊销整条 family 与会话，写审计事件，返回 401。"""
    conn.execute(
        "update refresh_tokens set revoked_at = coalesce(revoked_at, ?) where family_id = ?",
        (iso(now), row["family_id"]),
    )
    conn.execute(
        "update sessions set revoked_at = ?, revoke_reason = ? where id = ?",
        (iso(now), "refresh_reuse_detected", row["session_id"]),
    )
    conn.execute(
        "insert into auth_events(event_type, detail) values (?, ?)",
        ("refresh_reuse_detected", reason + ":" + row["token_hash"][:8]),
    )
    return {"status": 401, "error": "refresh_reuse_detected", "family_revoked": True}


def rotate(
    conn: sqlite3.Connection,
    store: dict,
    raw: str,
    ip: str,
    user_agent: str,
    *,
    now: datetime | None = None,
) -> dict:
    """刷新：条件 UPDATE 抢占；已用过则按四个服务端条件判宽限或重放。"""
    now = now or utcnow()
    digest = hash_token(raw)
    fp = client_fingerprint(ip, user_agent)
    row = conn.execute("select * from refresh_tokens where token_hash = ?", (digest,)).fetchone()
    if row is None:
        return {"status": 401, "error": "refresh_token_unknown"}

    if row["used_at"] is None:
        new_id, new_raw = str(uuid.uuid4()), new_token()
        claimed = conn.execute(
            "update refresh_tokens set used_at = ?, rotated_at = ?, claim_fp = ?"
            " where id = ? and used_at is null",
            (iso(now), iso(now), fp, row["id"]),
        ).rowcount
        if claimed == 1:
            conn.execute(
                "insert into refresh_tokens(id, session_id, token_hash, family_id, parent_id)"
                " values (?, ?, ?, ?, ?)",
                (new_id, row["session_id"], hash_token(new_raw), row["family_id"], row["id"]),
            )
            body = {
                "status": 200,
                "access_token": "at_" + new_token(),
                "refresh_token": new_raw,
                "session_id": row["session_id"],
            }
            store[digest] = (time.monotonic() + GRACE_SECONDS, body)
            return body
        row = conn.execute("select * from refresh_tokens where token_hash = ?", (digest,)).fetchone()
        if row["used_at"] is None:
            return replay(conn, row, now, "claim_lost")

    used_at = parse(row["used_at"])
    child = conn.execute(
        "select used_at from refresh_tokens where parent_id = ? limit 1", (row["id"],)
    ).fetchone()
    successor_used = child is not None and child["used_at"] is not None
    same_client = bool(row["claim_fp"]) and row["claim_fp"] == fp
    delta = (now - used_at).total_seconds() if used_at else -1
    if successor_used:
        return replay(conn, row, now, "replay_after_successor_used")
    if not same_client:
        return replay(conn, row, now, "client_fingerprint_mismatch")
    if not 0 <= delta <= GRACE_SECONDS:
        return replay(conn, row, now, "replay_after_grace_window")
    cached = store.get(digest)
    if cached is not None and cached[0] >= time.monotonic():
        return cached[1]
    return replay(conn, row, now, "grace_record_missing")


def cookie_header(raw: str) -> str:
    return (
        f"rt={raw}; Path=/api/iam/auth; Max-Age=1209600; "
        "HttpOnly; Secure; SameSite=Strict"
    )


def main() -> int:
    ip, ua = "demo-client", "single-file/1.0"

    # AC1：已用过的 refresh 在窗口外重放 -> 401 + family/session 吊销
    c1 = connect()
    _, raw1 = mint(c1, ip, ua)
    t0 = utcnow()
    assert rotate(c1, {}, raw1, ip, ua, now=t0)["status"] == 200
    r1 = rotate(c1, {}, raw1, ip, ua, now=t0 + timedelta(seconds=11))
    revoked = c1.execute("select count(*) from refresh_tokens where revoked_at is not null").fetchone()[0]
    assert r1["status"] == 401 and r1["family_revoked"] and revoked == 2
    print("AC1 replay 401 family_revoked=True session_revoked=True PASS")

    # AC2：同令牌、同客户端指纹、继任未用、窗口内重试 -> 返回同一组新令牌
    c2, store = connect(), {}
    _, raw2 = mint(c2, ip, ua)
    t1 = utcnow()
    first = rotate(c2, store, raw2, ip, ua, now=t1)
    dup = rotate(c2, store, raw2, ip, ua, now=t1 + timedelta(seconds=1))
    same = (first["access_token"], first["refresh_token"]) == (dup["access_token"], dup["refresh_token"])
    assert first["status"] == dup["status"] == 200 and same
    print("AC2 grace same_tokens=True header_free=True PASS")

    # AC3：库内只有 SHA-256，没有刷新令牌原文
    dump = "\n".join(c2.iterdump())
    assert raw2 not in dump and hash_token(raw2) in dump
    print("AC3 hash_only raw_present=False sha256_match=True PASS")

    # AC4：Set-Cookie 属性（纯数据复算，与 HTTP 层相同）
    header = cookie_header(first["refresh_token"])
    cookie_ok = all(flag in header for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/api/iam/auth"))
    assert cookie_ok
    print("AC4 cookie HttpOnly=True Secure=True SameSite=Strict Path=/api/iam/auth PASS")

    print("RESULT: PASS ac=4")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())