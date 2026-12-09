"""可跑的演示：登录 → 轮换 → 宽限内重复 → 重放 401 → 全家吊销 → 事件落库。

需要 PostgreSQL 与 Redis（连接串从环境变量读，见 README）。
用法（仓库根目录，先 alembic upgrade head）：
    set IAM_DATABASE_URL=... & set IAM_REDIS_URL=... & set IAM_ENABLE_DEV_LOGIN=1
    python scripts/demo_flow.py
"""
from __future__ import annotations

import os
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

os.environ.setdefault("IAM_ENABLE_DEV_LOGIN", "1")
os.environ.setdefault("IAM_REFRESH_GRACE_SECONDS", "1")  # 演示里把 10 秒窗口压到 1 秒，省等待
os.environ.setdefault("IAM_ACCESS_TOKEN_SECRET", uuid.uuid4().hex + uuid.uuid4().hex)

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.db import get_sessionmaker  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuthEvent, AuthSession, RefreshToken  # noqa: E402
from app.token_logic import cookie_flags, hash_token  # noqa: E402


def mask(token: str) -> str:
    return f"{token[:6]}…{token[-4:]}({len(token)})"


def main() -> int:
    org_id, user_id = uuid.uuid4(), uuid.uuid4()
    client = TestClient(app)

    print("== 1. 登录（登录工单未接入，演示用开发桩） ==")
    login = client.post("/api/iam/auth/dev/login", json={
        "org_id": str(org_id), "user_id": str(user_id),
        "device_label": "demo-laptop", "amr": ["pwd"],
    })
    assert login.status_code == 200, login.text
    body = login.json()
    sid = body["session_id"]
    rt0 = [h for h in login.headers.get_list("set-cookie") if h.startswith("iam_refresh=")][0]
    rt0 = rt0.split(";", 1)[0].split("=", 1)[1]
    flags = cookie_flags([h for h in login.headers.get_list("set-cookie") if h.startswith("iam_refresh=")][0])
    print(f"   sid={sid}")
    print(f"   access={mask(body['access_token'])}  refresh={mask(rt0)}")
    print(f"   cookie: HttpOnly={flags['httponly']} Secure={flags['secure']} SameSite={flags['samesite']} Path={flags['path']}")

    print("== 2. 首次刷新：旧令牌用掉、签发新一对 ==")
    first = client.post("/api/iam/auth/refresh", cookies={"iam_refresh": rt0})
    assert first.status_code == 200, first.text
    rt1 = [h for h in first.headers.get_list("set-cookie") if h.startswith("iam_refresh=")][0]
    rt1 = rt1.split(";", 1)[0].split("=", 1)[1]
    print(f"   new access={mask(first.json()['access_token'])}  new refresh={mask(rt1)}")
    print(f"   sliding expires_at={first.json()['refresh_expires_at']}")

    print("== 3. 宽限窗口内重复提交同一条旧令牌：返回同一组新令牌 ==")
    dup = client.post("/api/iam/auth/refresh", cookies={"iam_refresh": rt0})
    dup_rt = [h for h in dup.headers.get_list("set-cookie") if h.startswith("iam_refresh=")][0]
    dup_rt = dup_rt.split(";", 1)[0].split("=", 1)[1]
    same = dup.status_code == 200 and dup.json()["access_token"] == first.json()["access_token"] and dup_rt == rt1
    print(f"   status={dup.status_code}  same_tokens={same}")
    assert same

    print("== 4. 宽限窗口过去后重放同一条旧令牌：401 + 全家吊销 ==")
    time.sleep(1.3)
    replay = client.post("/api/iam/auth/refresh", cookies={"iam_refresh": rt0})
    print(f"   status={replay.status_code}  body={replay.json()}")
    assert replay.status_code == 401 and replay.json()["family_revoked"] is True

    print("== 5. 被吊销的同 family 令牌也不能再刷新 ==")
    sibling = client.post("/api/iam/auth/refresh", cookies={"iam_refresh": rt1})
    print(f"   status={sibling.status_code}  error={sibling.json().get('error')}")
    assert sibling.status_code == 401

    print("== 6. 数据库现状（只存哈希、原文不存在） ==")
    db = get_sessionmaker()()
    try:
        session_row = db.get(AuthSession, uuid.UUID(sid))
        rows = list(db.scalars(select(RefreshToken).where(RefreshToken.session_id == uuid.UUID(sid))))
        events = list(db.scalars(select(AuthEvent).where(AuthEvent.session_id == uuid.UUID(sid))))
        print(f"   session revoked_at={session_row.revoked_at} reason={session_row.revoke_reason}")
        for row in rows:
            print(f"   token_hash={row.token_hash[:16]}… used={row.used_at is not None} revoked={row.revoked_at is not None} parent={str(row.parent_id)[:8]}")
        print(f"   stored rows={len(rows)}  hash(rt0)={hash_token(rt0)[:16]}…  raw_present={any(rt0 in (r.token_hash or '') for r in rows)}")
        for event in events:
            print(f"   event={event.event_type} detail={event.detail}")
    finally:
        db.close()

    print("\nDEMO OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
