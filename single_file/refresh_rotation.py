#!/usr/bin/env python3
"""自包含复现：mint -> rotate -> 并发宽限 -> 重放 -> 哈希/Cookie，仅标准库，不连数据库与缓存。

覆盖 AC1（已用令牌重放 401 + family 全吊销）、AC2（同一令牌 10 秒内重复提交拿到同一组新令牌）、
AC3（库里只有 SHA-256 摘要）、AC4（Set-Cookie 四属性），末行 RESULT: PASS ac=1,2,3,4。
宽限存储是进程内 dict + TTL，等价于线上 IAM_GRACE_BACKEND=memory 的单实例部署。
"""
import hashlib, json, secrets, sqlite3, time, uuid
from datetime import datetime, timedelta, timezone

GRACE, RT_TTL, SESSION_TTL = 10.0, timedelta(days=14), timedelta(days=30)
SCHEMA = """
create table sessions (id text primary key, ip text, user_agent text, created_at text,
  expires_at text, revoked_at text, revoke_reason text);
create table refresh_tokens (id text primary key, session_id text, token_hash text unique,
  family_id text, parent_id text, issued_at text, expires_at text, used_at text,
  rotated_at text, revoked_at text);
create table auth_events (id integer primary key autoincrement, event_type text, detail text);
"""


def utcnow(): return datetime.now(timezone.utc)
def iso(v): return v.astimezone(timezone.utc).replace(microsecond=0).isoformat()
def parse(v): return datetime.fromisoformat(v) if v else None
def hash_token(raw): return hashlib.sha256(raw.encode()).hexdigest()
def new_token(): return secrets.token_urlsafe(32)  # 256 bit, 43 chars, not JWT


class GraceStore:
    """10 秒并发宽限存储：一个旧令牌只暂存一组结果，TTL 与窗口同宽。"""

    def __init__(self, ttl=GRACE):
        self.ttl, self.items = ttl, {}

    def put(self, key, result, now=None):
        self.items[key] = ((now or utcnow()).timestamp() + self.ttl, result)

    def get(self, key, now=None):
        item = self.items.get(key)
        if item is None or item[0] < (now or utcnow()).timestamp():
            return None
        return item[1]


def connect():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def mint(conn, ip, ua, *, now=None):
    """会话按题面原样存 ip / user_agent；会话 30 天硬顶，首枚刷新令牌 14 天取较早者。"""
    now = now or utcnow()
    sid, tid, fid, raw = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()), new_token()
    sexp = now + SESSION_TTL
    conn.execute("insert into sessions(id, ip, user_agent, created_at, expires_at)"
                 " values (?,?,?,?,?)", (sid, ip, ua, iso(now), iso(sexp)))
    conn.execute("insert into refresh_tokens(id, session_id, token_hash, family_id, issued_at,"
                 " expires_at) values (?,?,?,?,?,?)",
                 (tid, sid, hash_token(raw), fid, iso(now), iso(min(now + RT_TTL, sexp))))
    return sid, raw


def replay(conn, row, now, reason):
    """重放：吊销整条 family 与会话，写审计事件；响应体只有错误码，无任何令牌。"""
    conn.execute("update refresh_tokens set revoked_at=coalesce(revoked_at,?) where family_id=?",
                 (iso(now), row["family_id"]))
    conn.execute("update sessions set revoked_at=?, revoke_reason=? where id=?",
                 (iso(now), "refresh_reuse_detected", row["session_id"]))
    conn.execute("insert into auth_events(event_type, detail) values (?,?)",
                 ("refresh_reuse_detected", reason + ":" + row["token_hash"][:8]))
    return {"status": 401, "body": {"error": "refresh_reuse_detected", "family_revoked": True},
            "cookies": {}}


def rotate(conn, grace, raw, ua, *, now=None):
    """先判两类过期，再条件 UPDATE 抢占；已用过按宽限/重放分流。ua 不参与判定。"""
    now = now or utcnow()
    digest = hash_token(raw)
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
    if row["used_at"] is None:  # 4) 从未使用：正常轮换
        new_id, new_raw = str(uuid.uuid4()), new_token()
        claimed = conn.execute(
            "update refresh_tokens set used_at=?, rotated_at=?"
            " where id=? and used_at is null and expires_at>?",
            (iso(now), iso(now), row["id"], iso(now))).rowcount
        if claimed == 1:
            new_exp = min(now + RT_TTL, parse(ses["expires_at"]))
            conn.execute("insert into refresh_tokens(id, session_id, token_hash, family_id,"
                         " parent_id, issued_at, expires_at) values (?,?,?,?,?,?,?)",
                         (new_id, row["session_id"], hash_token(new_raw), row["family_id"],
                          row["id"], iso(now), iso(new_exp)))
            access = "at_" + new_token()
            result = {"status": 200, "cookies": {"refresh_token": new_raw},
                      "body": {"access_token": access, "token_type": "Bearer", "expires_in": 900}}
            grace.put(digest, result, now)
            return result
        row = conn.execute("select * from refresh_tokens where token_hash=?", (digest,)).fetchone()
        if row["used_at"] is None:
            return replay(conn, row, now, "claim_lost")
    used = parse(row["used_at"])
    child = conn.execute("select used_at from refresh_tokens where parent_id=? limit 1",
                         (row["id"],)).fetchone()
    succ_used = child is not None and child["used_at"] is not None
    delta = (now - used).total_seconds() if used else -1
    if succ_used:  # 2) 继任已被使用：窗口内也立即算重放
        return replay(conn, row, now, "replay_after_successor_used")
    if not 0 <= delta <= GRACE:  # 3) 超出 10 秒窗口：重放
        return replay(conn, row, now, "replay_after_grace_window")
    cached = grace.get(digest, now)  # 1) 继任未用且窗口内：并发，复用同一组结果
    if cached is not None:
        return cached
    return replay(conn, row, now, "grace_record_missing")


def cookie_header(raw):
    return (f"rt={raw}; Path=/api/iam/auth; Max-Age=1209600; "
            "HttpOnly; Secure; SameSite=Strict")

def family(conn, token_id):
    """按 family_id 取整族令牌，用于断言「全族吊销」。"""
    fid = conn.execute("select family_id from refresh_tokens where id=?", (token_id,)).fetchone()[0]
    return conn.execute("select * from refresh_tokens where family_id=?", (fid,)).fetchall()


def main():
    ip, ua = "198.51.100.10", "single-file/1.0"

    # AC1-a：窗口外重放（>10 秒）-> 401 + 整族与会话吊销
    c1, g1 = connect(), GraceStore()
    _, raw1 = mint(c1, ip, ua)
    t0 = utcnow()
    assert rotate(c1, g1, raw1, ua, now=t0)["status"] == 200
    r1 = rotate(c1, g1, raw1, ua, now=t0 + timedelta(seconds=11))
    revoked = c1.execute("select count(*) from refresh_tokens where revoked_at is not null").fetchone()[0]
    blocked_session = c1.execute("select revoked_at, revoke_reason from sessions").fetchone()
    assert r1["status"] == 401 and r1["body"]["family_revoked"] and revoked == 2
    assert blocked_session["revoke_reason"] == "refresh_reuse_detected"
    print("AC1 replay-window 401 family_revoked=True session_revoked=True PASS")

    # AC1-b：顺序重放（先正常刷新让继任前进，再拿旧令牌立即复用）-> 仍在 10 秒内也 401
    c2, g2 = connect(), GraceStore()
    _, raw2 = mint(c2, ip, ua)
    t1 = utcnow()
    first = rotate(c2, g2, raw2, ua, now=t1)
    successor = first["cookies"]["refresh_token"]
    assert rotate(c2, g2, successor, ua, now=t1 + timedelta(seconds=1))["status"] == 200
    stolen = rotate(c2, g2, raw2, ua, now=t1 + timedelta(seconds=2))
    family_rows = c2.execute("select * from refresh_tokens").fetchall()
    events = c2.execute("select event_type from auth_events where event_type=?", (
        "refresh_reuse_detected",)).fetchall()
    assert stolen["status"] == 401 and stolen["body"]["error"] == "refresh_reuse_detected"
    assert len(family_rows) == 3 and all(r["revoked_at"] for r in family_rows)
    assert len(events) == 1, "顺序重放必须落一条 refresh_reuse_detected"
    print("AC1 sequential-replay 401 within_grace=True family_revoked=3 PASS")

    # AC2：同一令牌 10 秒内两次提交 -> 同一组新令牌（UA 变了也算同一提交者）
    c3, g3 = connect(), GraceStore()
    _, raw3 = mint(c3, ip, ua)
    t2 = utcnow()
    first3 = rotate(c3, g3, raw3, ua, now=t2)
    dup3 = rotate(c3, g3, raw3, "single-file/2.0", now=t2 + timedelta(seconds=1))
    same = first3["cookies"] == dup3["cookies"] and first3["body"] == dup3["body"]
    body_text = json.dumps(first3["body"])
    access_only = (first3["body"]["access_token"] in body_text
                   and first3["cookies"]["refresh_token"] not in body_text
                   and set(first3["cookies"]) == {"refresh_token"})
    rows3 = c3.execute("select count(*) from refresh_tokens").fetchone()[0]
    assert first3["status"] == dup3["status"] == 200 and same and access_only and rows3 == 2
    print("AC2 same_tokens=True tokens_issued=1 body_access_only=True PASS")

    # AC3：库里只有 SHA-256 摘要
    dump = "\n".join(c3.iterdump())
    assert raw3 not in dump and hash_token(raw3) in dump
    print("AC3 hash_only raw_present=False sha256_match=True PASS")

    # AC4：Set-Cookie 四属性，且访问令牌不进 Cookie
    header = cookie_header(first3["cookies"]["refresh_token"])
    assert all(flag in header for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/api/iam/auth"))
    assert "iam_access" not in header
    print("AC4 cookie HttpOnly=True Secure=True SameSite=Strict Path=/api/iam/auth PASS")
    print("RESULT: PASS ac=1,2,3,4")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
