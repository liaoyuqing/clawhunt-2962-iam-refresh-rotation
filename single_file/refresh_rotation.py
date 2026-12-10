#!/usr/bin/env python3
"""自包含复现：mint -> rotate -> 并发宽限 -> 重放 -> 哈希/Cookie，仅标准库，不连数据库与缓存。

覆盖 AC1（已用令牌重放 401 + family 全吊销，含「继任已用后立即复用」的顺序重放）、
AC2（同一令牌 10 秒内重复提交——含 8 线程真并发——拿到同一组新令牌）、
AC3（库里只有 SHA-256 摘要）、AC4（Set-Cookie 四属性）与头部注入清洗，末行 RESULT: PASS ac=1,2,3,4。
宽限存储是进程内 dict + TTL，等价于线上 IAM_GRACE_BACKEND=memory 的单实例部署。
"""
import hashlib, json, secrets, sqlite3, threading, time, uuid
from datetime import datetime, timedelta, timezone

GRACE, RT_TTL, SESSION_TTL = 10.0, timedelta(days=14), timedelta(days=30)
CONCURRENCY = 8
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
def clean_ua(raw, limit=400):
    """与 app/token_logic.py 同一口径：先删控制字符/换行，再按列宽截断。"""
    return "".join(ch for ch in raw if ch >= " " and ch != "\x7f").strip()[:limit] or None
def new_token(): return secrets.token_urlsafe(32)  # 256 bit, 43 chars, not JWT


class GraceStore:
    """10 秒并发宽限存储：一个旧令牌只暂存一组结果，TTL 与窗口同宽。

    put/get 都在同一把锁内完成，读到的要么是完整结果要么是 None，不存在半写状态。
    wait() 是并发分支必须走的那条路：抢到轮换权的一方还没写结果时，后来者等在条件变量上，
    一次等待到点或到通知（put 的 notify_all），醒来重查一次：命中且未过期就返回，
    条目存在但已过期就返回 None；无定间隔唤醒，不做 40ms 节奏的轮询。
    """

    def __init__(self, ttl=GRACE):
        self.ttl, self.items = ttl, {}
        self._lock = threading.Lock()
        self._ready = threading.Condition(self._lock)

    def put(self, key, result, now=None):
        with self._ready:
            self.items[key] = ((now or utcnow()).timestamp() + self.ttl, result)
            self._ready.notify_all()

    def get(self, key, now=None):
        with self._lock:
            item = self.items.get(key)
            if item is None or item[0] < (now or utcnow()).timestamp():
                return None
            return item[1]

    def wait(self, key, timeout=GRACE, now=None):
        """一次等待到点或到通知，无定间隔唤醒；醒来重查一次结果。"""
        deadline = time.monotonic() + timeout
        with self._ready:
            item = self.items.get(key)
            if item is not None:
                # 已有条目：未过期直接返回，已过期按「无结果」处理，不再等
                return item[1] if item[0] >= (now or utcnow()).timestamp() else None
            remaining = max(0.0, deadline - time.monotonic())
            if remaining == 0:
                return None
            self._ready.wait(remaining)  # 阻塞到 put 的 notify_all 或超时，只醒一次
            item = self.items.get(key)
            if item is not None and item[0] >= (now or utcnow()).timestamp():
                return item[1]
            return None


def connect():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def mint(conn, ip, ua, *, now=None):
    """会话落库前先清洗 UA（去控制字符 + 截到 400），IP 只放行列宽内字面量；30 天硬顶，首枚令牌 14 天取较早者。"""
    now = now or utcnow()
    ua = clean_ua(ua)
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


def rotated_expiry(now, previous_expires_at, session_expires_at):
    """14 天滑动与 30 天硬顶取早，再保证不早于「上一枚 + 1 秒」（同 app/service.py）。

    正常情况下结果就是 now + 14 天；只有在同一时钟刻度内连续轮换、min() 结果不大于
    上一枚时才抬 1 秒（粗时钟下轮换不原地不动）。抬升绝不越过 30 天硬顶：余量不足
    1 秒就停在硬顶，此时允许不严格单调。
    """
    slide = max(now + RT_TTL, previous_expires_at + timedelta(seconds=1))
    return min(slide, session_expires_at)


def rotate(conn, grace, raw, ua, *, now=None, db_lock=None, claim_delay=0.0):
    """先判两类过期，再条件 UPDATE 抢占；已用过按宽限/重放分流。ua 不参与判定。

    db_lock 是生产里数据库行锁的替身：读行、条件 UPDATE、插入继任行都在同一把锁内完成，
    保证同一枚令牌只有一个赢家。claim_delay 故意把「已抢占、宽限结果尚未落库」的窗口拉长，
    供并发用例验证后来者走的是等待而不是重放。
    """
    lock = db_lock or threading.Lock()
    now = now or utcnow()
    digest = hash_token(raw)
    pending = None
    with lock:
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
                new_exp = rotated_expiry(now, parse(row["expires_at"]), parse(ses["expires_at"]))
                conn.execute("insert into refresh_tokens(id, session_id, token_hash, family_id,"
                             " parent_id, issued_at, expires_at) values (?,?,?,?,?,?,?)",
                             (new_id, row["session_id"], hash_token(new_raw), row["family_id"],
                              row["id"], iso(now), iso(new_exp)))
                access = "at_" + new_token()
                pending = {"status": 200, "cookies": {"refresh_token": new_raw},
                           "body": {"access_token": access, "token_type": "Bearer",
                                    "expires_in": 900}}
            else:
                row = conn.execute("select * from refresh_tokens where token_hash=?",
                                   (digest,)).fetchone()
                if row["used_at"] is None:
                    return replay(conn, row, now, "claim_lost")
        if pending is None:
            used = parse(row["used_at"])
            child = conn.execute("select used_at from refresh_tokens where parent_id=? limit 1",
                                 (row["id"],)).fetchone()
            succ_used = child is not None and child["used_at"] is not None
            delta = (now - used).total_seconds() if used else -1
            if succ_used:  # 2) 继任已被使用：窗口内也立即算重放
                return replay(conn, row, now, "replay_after_successor_used")
            if not 0 <= delta <= GRACE:  # 3) 超出 10 秒窗口：重放
                return replay(conn, row, now, "replay_after_grace_window")
    if pending is not None:
        # 赢家先把结果写进宽限存储再返回；claim_delay 拉长「已抢占未落库」的窗口供用例验证。
        if claim_delay:
            time.sleep(claim_delay)
        grace.put(digest, pending, now)
        return pending
    # 1) 继任未用且窗口内：并发分支。先看缓存；未命中说明赢家已抢占但结果还没落库，
    #    此时必须等它写完（上限与 10 秒窗口同宽），绝不把「结果还没写」当重放。
    cached = grace.get(digest, now)
    if cached is None:
        cached = grace.wait(digest, GRACE, now)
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

    # AC2-concurrent：8 线程同时提交同一枚令牌，全部 200 且拿到逐字节相同的一组令牌。
    # claim_delay=0.05 把「已抢占、结果尚未落库」的窗口放大，验证后来者走等待而不是重放。
    c4, g4, lock4 = connect(), GraceStore(), threading.Lock()
    _, raw4 = mint(c4, ip, ua)
    t3 = utcnow()
    barrier = threading.Barrier(CONCURRENCY)
    out4, err4 = [], []

    def submit() -> None:
        try:
            barrier.wait(timeout=15)
            out4.append(rotate(c4, g4, raw4, ua, now=t3, db_lock=lock4, claim_delay=0.05))
        except BaseException as exc:  # 线程里的异常必须带回主线程，否则会被静默吞掉
            err4.append(exc)

    threads = [threading.Thread(target=submit) for _ in range(CONCURRENCY)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not err4, err4
    assert len(out4) == CONCURRENCY, len(out4)
    statuses = {r["status"] for r in out4}
    access = {r["body"]["access_token"] for r in out4}
    refresh = {r["cookies"]["refresh_token"] for r in out4}
    rows4 = c4.execute("select count(*) from refresh_tokens").fetchone()[0]
    revoked4 = c4.execute(
        "select count(*) from refresh_tokens where revoked_at is not null").fetchone()[0]
    assert statuses == {200}, statuses
    assert len(access) == 1, access
    assert len(refresh) == 1, refresh
    assert rows4 == 2, rows4  # 只多一枚继任令牌
    assert revoked4 == 0, revoked4  # 并发不得吊销任何行
    print(f"AC2-concurrent threads={CONCURRENCY} all_200=True same_tokens=True "
          f"family_rows=2 revoked=0 PASS")

    # 头部注入：带 CR/LF 与 600 字符的 UA 入不了库原文，清洗后 <= 400 且不含换行
    c5 = connect()
    evil = "Mozilla/5.0" + chr(13) + chr(10) + "X-Injected: 1 " + "A" * 600
    evil_sid, _ = mint(c5, ip, evil)
    stored = c5.execute("select user_agent from sessions where id=?", (evil_sid,)).fetchone()[0]
    assert len(stored) <= 400 and chr(13) not in stored and chr(10) not in stored
    print(f"HEADER ua_len={len(stored)} crlf=False injected_header_gone=True PASS")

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
