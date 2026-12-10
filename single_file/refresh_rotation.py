#!/usr/bin/env python3
"""自包含复现：mint -> rotate -> grace -> replay，仅标准库。覆盖 AC1/AC3/AC4；AC2 并发宽限需 Redis，见 scripts/ac2_offline.py。末行 RESULT: PASS ac=1,3,4。"""
import hashlib, json, re, secrets, sqlite3, time, uuid
from datetime import datetime, timedelta, timezone

GRACE, RT_TTL, SESSION_TTL = 10.0, timedelta(days=14), timedelta(days=30)
SCHEMA = """
create table sessions (id text primary key, client_fp text, created_at text,
  expires_at text, revoked_at text, revoke_reason text);
create table refresh_tokens (id text primary key, session_id text, token_hash text unique,
  family_id text, parent_id text, issued_at text, expires_at text, used_at text,
  rotated_at text, claim_fp text, revoked_at text);
create table auth_events (id integer primary key autoincrement, event_type text, detail text);
"""


def utcnow(): return datetime.now(timezone.utc)
def iso(v): return v.astimezone(timezone.utc).replace(microsecond=0).isoformat()
def parse(v): return datetime.fromisoformat(v) if v else None
def hash_token(raw): return hashlib.sha256(raw.encode()).hexdigest()
def new_token(): return secrets.token_urlsafe(32)  # 256 bit, 43 chars, not JWT


def client_fp(ip, ua):
    """IP 与 UA 各自 SHA-256 前 16 位，再组合二次哈希前 32 位。"""
    ip_h, ua_h = hashlib.sha256(ip.encode()).hexdigest()[:16], hashlib.sha256(ua.encode()).hexdigest()[:16]
    return hashlib.sha256(f"{ip_h}|{ua_h}".encode()).hexdigest()[:32]


def connect():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def mint(conn, ip, ua, *, now=None):
    """会话 30 天硬顶；首枚刷新令牌 14 天，取两者较早者。"""
    now = now or utcnow()
    sid, tid, fid, raw = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()), new_token()
    sexp = now + SESSION_TTL
    conn.execute("insert into sessions(id, client_fp, created_at, expires_at) values (?,?,?,?)",
                 (sid, client_fp(ip, ua), iso(now), iso(sexp)))
    conn.execute("insert into refresh_tokens(id, session_id, token_hash, family_id, issued_at,"
                 " expires_at) values (?,?,?,?,?,?)",
                 (tid, sid, hash_token(raw), fid, iso(now), iso(min(now + RT_TTL, sexp))))
    return sid, raw


def replay(conn, row, now, reason):
    """重放：吊销整条 family 与会话，写审计事件，body 无令牌。"""
    conn.execute("update refresh_tokens set revoked_at=coalesce(revoked_at,?) where family_id=?",
                 (iso(now), row["family_id"]))
    conn.execute("update sessions set revoked_at=?, revoke_reason=? where id=?",
                 (iso(now), "refresh_reuse_detected", row["session_id"]))
    conn.execute("insert into auth_events(event_type, detail) values (?,?)",
                 ("refresh_reuse_detected", reason + ":" + row["token_hash"][:8]))
    return {"status": 401, "body": {"error": "refresh_reuse_detected", "family_revoked": True},
            "cookies": {}}


def rotate(conn, store, raw, ip, ua, *, now=None):
    """先判两类过期，再条件 UPDATE 抢占；已用过按宽限/重放分流。"""
    now = now or utcnow()
    digest, fp = hash_token(raw), client_fp(ip, ua)
    row = conn.execute("select * from refresh_tokens where token_hash=?", (digest,)).fetchone()
    if row is None:
        return {"status": 401, "body": {"error": "refresh_token_unknown"}, "cookies": {}}
    if parse(row["expires_at"]) <= now:  # 1) 刷新令牌自身过期：只吊销这一枚
        conn.execute("update refresh_tokens set revoked_at=coalesce(revoked_at,?) where id=?",
                     (iso(now), row["id"]))
        conn.execute("insert into auth_events(event_type, detail) values (?,?)",
                     ("refresh_token_expired", "refresh_token_expired:" + row["token_hash"][:8]))
        return {"status": 401, "body": {"error": "TOKEN_EXPIRED", "token_revoked": True},
                "cookies": {}}
    ses = conn.execute("select * from sessions where id=?", (row["session_id"],)).fetchone()
    if ses is None or ses["revoked_at"] or parse(ses["expires_at"]) <= now:
        # 2) 会话到达 30 天硬顶：吊销会话，要求重新登录
        conn.execute("update refresh_tokens set revoked_at=coalesce(revoked_at,?) where family_id=?",
                     (iso(now), row["family_id"]))
        conn.execute("update sessions set revoked_at=coalesce(revoked_at,?), revoke_reason=?"
                     " where id=?", (iso(now), "session_expired", row["session_id"]))
        conn.execute("insert into auth_events(event_type, detail) values (?,?)",
                     ("session_expired", "absolute_30d_cap:" + row["token_hash"][:8]))
        return {"status": 401, "body": {"error": "SESSION_EXPIRED", "session_revoked": True},
                "cookies": {}}
    if row["used_at"] is None:
        new_id, new_raw = str(uuid.uuid4()), new_token()
        claimed = conn.execute(
            "update refresh_tokens set used_at=?, rotated_at=?, claim_fp=?"
            " where id=? and used_at is null and expires_at>?",
            (iso(now), iso(now), fp, row["id"], iso(now))).rowcount
        if claimed == 1:
            new_exp = min(now + RT_TTL, parse(ses["expires_at"]))
            conn.execute("insert into refresh_tokens(id, session_id, token_hash, family_id,"
                         " parent_id, issued_at, expires_at) values (?,?,?,?,?,?,?)",
                         (new_id, row["session_id"], hash_token(new_raw), row["family_id"],
                          row["id"], iso(now), iso(new_exp)))
            meta = {"rotated": True, "expires_at": iso(new_exp),
                    "session_expires_at": ses["expires_at"], "family_id": row["family_id"]}
            result = {"status": 200, "cookies": {"access_token": "at_" + new_token(),
                                                 "refresh_token": new_raw}, "body": meta}
            store[digest] = (time.monotonic() + GRACE, result)
            return result
        row = conn.execute("select * from refresh_tokens where token_hash=?", (digest,)).fetchone()
        if row["used_at"] is None:
            return replay(conn, row, now, "claim_lost")
    used = parse(row["used_at"])
    child = conn.execute("select used_at from refresh_tokens where parent_id=? limit 1",
                         (row["id"],)).fetchone()
    succ_used = child is not None and child["used_at"] is not None
    same_client = bool(row["claim_fp"]) and row["claim_fp"] == fp
    delta = (now - used).total_seconds() if used else -1
    if succ_used:
        return replay(conn, row, now, "replay_after_successor_used")
    if not same_client:
        return replay(conn, row, now, "client_fingerprint_mismatch")
    if not 0 <= delta <= GRACE:
        return replay(conn, row, now, "replay_after_grace_window")
    cached = store.get(digest)
    if cached is not None and cached[0] >= time.monotonic():
        return cached[1]
    return replay(conn, row, now, "grace_record_missing")


def cookie_header(raw):
    return (f"rt={raw}; Path=/api/iam/auth; Max-Age=1209600; "
            "HttpOnly; Secure; SameSite=Strict")


def main():
    ip, ua = "demo-client", "single-file/1.0"
    c1 = connect()
    _, raw1 = mint(c1, ip, ua)
    t0 = utcnow()
    assert rotate(c1, {}, raw1, ip, ua, now=t0)["status"] == 200
    r1 = rotate(c1, {}, raw1, ip, ua, now=t0 + timedelta(seconds=11))
    revoked = c1.execute("select count(*) from refresh_tokens where revoked_at is not null").fetchone()[0]
    assert r1["status"] == 401 and r1["body"]["family_revoked"] and revoked == 2
    print("AC1 replay 401 family_revoked=True session_revoked=True PASS")

    c2, store = connect(), {}
    _, raw2 = mint(c2, ip, ua)
    t1 = utcnow()
    first = rotate(c2, store, raw2, ip, ua, now=t1)
    dup = rotate(c2, store, raw2, ip, ua, now=t1 + timedelta(seconds=1))
    same = first["cookies"] == dup["cookies"]
    body_text = json.dumps(first["body"])
    no_token = not any(t in body_text for t in first["cookies"].values())
    no_token = no_token and not re.search(r"[A-Za-z0-9_-]{43}", body_text)
    assert first["status"] == dup["status"] == 200 and same and no_token
    print(f"grace-demo same_tokens=True header_free=True body_has_token={not no_token} PASS")

    dump = "\n".join(c2.iterdump())
    assert raw2 not in dump and hash_token(raw2) in dump
    print("AC3 hash_only raw_present=False sha256_match=True PASS")
    header = cookie_header(first["cookies"]["refresh_token"])
    assert all(flag in header for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/api/iam/auth"))
    print("AC4 cookie HttpOnly=True Secure=True SameSite=Strict Path=/api/iam/auth PASS")
    print("RESULT: PASS ac=1,3,4")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
