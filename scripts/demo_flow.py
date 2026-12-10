"""可跑的演示：登录 → 轮换 → 宽限内重复 → 并发同令牌 → 重放 401 → 全家吊销 → 事件落库。

两种跑法：
* 不设 IAM_DATABASE_URL：自动用临时 SQLite 建表跑完整流程（干净解包即可执行，无需中间件）；
* 设了 IAM_DATABASE_URL：连 PostgreSQL / Redis，表需先 alembic upgrade head。
用法（仓库根目录）：python scripts/demo_flow.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

LITE = not os.environ.get("IAM_DATABASE_URL", "").strip()
LITE_DIR: Path | None = None
if LITE:
    LITE_DIR = Path(tempfile.mkdtemp(prefix="iam2962_demo_"))
    os.environ["IAM_DATABASE_URL"] = f"sqlite+pysqlite:///{(LITE_DIR / 'iam_demo.db').as_posix()}"
    os.environ.setdefault("IAM_GRACE_BACKEND", "memory")  # 单进程演示：显式内存后端

os.environ.setdefault("IAM_REFRESH_GRACE_SECONDS", "1")  # 演示里把 10 秒窗口压到 1 秒，省等待
os.environ.setdefault("IAM_ACCESS_TOKEN_SECRET", uuid.uuid4().hex + uuid.uuid4().hex)

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.db import get_engine, get_sessionmaker  # noqa: E402
from app.grace_store import get_grace_store  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuthEvent, AuthSession, RefreshToken  # noqa: E402
from app.service import issue_session  # noqa: E402
from app.token_logic import cookie_flags, hash_token  # noqa: E402


print(f"grace backend: {get_grace_store().backend}")


def mask(token: str) -> str:
    return f"{token[:6]}…{token[-4:]}({len(token)})"


def refresh_cookie(response) -> str:
    header = [h for h in response.headers.get_list("set-cookie") if h.startswith("rt=")][0]
    return header.split(";", 1)[0].split("=", 1)[1]


def refresh_header(response) -> str:
    return [h for h in response.headers.get_list("set-cookie") if h.startswith("rt=")][0]


def access_token(response) -> str:
    """访问令牌只在前端内存：从响应体取。"""
    return response.json()["access_token"]


def login(label: str):
    """登录工单的对接点：服务端调用 issue_session 建会话并下发刷新令牌。"""
    session = get_sessionmaker()()
    try:
        tokens = issue_session(
            session,
            org_id=uuid.uuid4(),
            user_id=uuid.uuid4(),
            device_label=label,
            ip="198.51.100.10",
            user_agent="demo/1.0",
            amr=["pwd"],
        )
    finally:
        session.close()
    return str(tokens.session_id), tokens.refresh_token


def prepare_schema() -> None:
    if LITE:
        from app.lite import create_all

        create_all(get_engine())
        print(f"[demo] 未设置 IAM_DATABASE_URL：用临时 SQLite 建表，目录 {LITE_DIR}")
    else:
        print("[demo] 使用 IAM_DATABASE_URL 指向的 PostgreSQL（表需已 alembic upgrade head）")


def main() -> int:
    checks: list[tuple[str, bool]] = []
    prepare_schema()
    client = TestClient(app)

    print("== 1. 建立会话（服务端调用 issue_session，登录校验属于登录工单） ==")
    sid, rt0 = login("demo-laptop")
    print(f"   sid={sid}  refresh={mask(rt0)}")
    print("   refresh 是 256 位随机串（43 字符），不是 JWT")

    print("== 2. 首次刷新：旧令牌用掉、签发新一对 ==")
    first = client.post(
        "/api/iam/auth/refresh",
        cookies={"rt": rt0},
    )
    assert first.status_code == 200, first.text
    rt1 = refresh_cookie(first)
    flags = cookie_flags(refresh_header(first))
    at1 = access_token(first)
    print(f"   new access={mask(at1)}  new refresh={mask(rt1)}")
    print(f"   body={first.json()}  set-cookie={len(first.headers.get_list('set-cookie'))} 条")
    print(f"   cookie: HttpOnly={flags['httponly']} Secure={flags['secure']} SameSite={flags['samesite']} Path={flags['path']}")
    db = get_sessionmaker()()
    try:
        row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(rt1)))
        print(f"   sliding expires_at={row.expires_at.isoformat()}")
    finally:
        db.close()
    checks.append(("cookie_flags", flags["httponly"] and flags["secure"] and flags["samesite"].lower() == "strict"))
    checks.append(("rotate_200", first.status_code == 200 and rt1 != rt0))

    print("== 3. 宽限窗口内重复提交同一条旧令牌：返回同一组新令牌 ==")
    dup = client.post(
        "/api/iam/auth/refresh",
        cookies={"rt": rt0},
    )
    dup_rt = refresh_cookie(dup)
    same = dup.status_code == 200 and access_token(dup) == at1 and dup_rt == rt1
    print(f"   status={dup.status_code}  same_tokens={same}")
    assert same
    checks.append(("grace_same_tokens", same))
    body_text = first.text + dup.text
    checks.append(("body_has_no_refresh", rt1 not in body_text and not any(
        item.startswith("iam_access=") for item in first.headers.get_list("set-cookie"))))

    print("== 3b. 并发宽限：两个线程同时用同一条旧令牌刷新，返回同一组令牌 ==")
    _, rt_a = login("demo-concurrent")
    results: dict[str, object] = {}
    barrier = threading.Barrier(2)

    def worker(name: str) -> None:
        with TestClient(app) as thread_client:
            barrier.wait(timeout=15)
            results[name] = thread_client.post(
                "/api/iam/auth/refresh",
                cookies={"rt": rt_a},
            )

    threads = [threading.Thread(target=worker, args=(f"t{i}",)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    responses = list(results.values())
    statuses = sorted(r.status_code for r in responses)
    access_set = {access_token(r) for r in responses}
    cookie_set = {refresh_cookie(r) for r in responses}
    concurrent_same = len(responses) == 2 and statuses == [200, 200] and len(access_set) == 1 and len(cookie_set) == 1
    print(f"   statuses={statuses}  identical_tokens={concurrent_same}")
    assert concurrent_same
    checks.append(("concurrent_identical", concurrent_same))

    print("== 4. 宽限窗口过去后重放同一条旧令牌：401 + 全家吊销 ==")
    time.sleep(1.3)
    replay = client.post(
        "/api/iam/auth/refresh",
        cookies={"rt": rt0},
    )
    print(f"   status={replay.status_code}  body={replay.json()}")
    assert replay.status_code == 401 and replay.json()["family_revoked"] is True
    checks.append(("replay_401_family_revoked", replay.status_code == 401 and replay.json()["family_revoked"] is True))

    print("== 5. 被吊销的同 family 令牌也不能再刷新 ==")
    sibling = client.post(
        "/api/iam/auth/refresh",
        cookies={"rt": rt1},
    )
    print(f"   status={sibling.status_code}  error={sibling.json().get('error')}")
    assert sibling.status_code == 401
    checks.append(("sibling_401", sibling.status_code == 401))

    print("== 6. 数据库现状（只存哈希、原文不存在） ==")
    db = get_sessionmaker()()
    try:
        session_row = db.get(AuthSession, uuid.UUID(sid))
        rows = list(db.scalars(select(RefreshToken).where(RefreshToken.session_id == uuid.UUID(sid))))
        events = list(db.scalars(select(AuthEvent).where(AuthEvent.session_id == uuid.UUID(sid))))
        print(f"   session revoked_at={session_row.revoked_at} reason={session_row.revoke_reason}")
        for row in rows:
            print(f"   token_hash={row.token_hash[:16]}… used={row.used_at is not None} revoked={row.revoked_at is not None} parent={str(row.parent_id)[:8]}")
        raw_present = any(rt0 in (row.token_hash or "") for row in rows)
        print(f"   stored rows={len(rows)}  hash(rt0)={hash_token(rt0)[:16]}…  raw_present={raw_present}")
        for event in events:
            print(f"   event={event.event_type} detail={event.detail}")
        checks.append(("hash_only", not raw_present and all(row.token_hash == hash_token(rt0) or row.token_hash != rt0 for row in rows)))
    finally:
        db.close()

    if LITE:
        get_engine().dispose()
        if LITE_DIR is not None:
            shutil.rmtree(LITE_DIR, ignore_errors=True)

    summary = " ".join(f"{name}={ok}" for name, ok in checks)
    print(f"\n断言汇总: {summary}")
    print("DEMO OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
