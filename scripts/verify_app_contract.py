"""真应用契约自检：导入 app/ 下的纯逻辑模块，不连数据库/Redis，逐项复算 50 条契约。

用法（仓库根目录）：python scripts/verify_app_contract.py
逐项打印 PASS/FAIL，全过退出码 0；任何一项失败退出码 1。

和 scripts/verify_offline.py 的分工：verify_offline.py 是不 import app/ 的纯标准库判定器，
可单独复制出去跑；本文件才是对仓库里真模块的逐项核对（仍不需要网络与数据库）。
"""
from __future__ import annotations

import hashlib
import pathlib
import sys
import time
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import token_logic  # noqa: E402
from app.service import rotated_expiry  # noqa: E402
from app.token_logic import (  # noqa: E402
    OUTCOME_TOKEN_EXPIRED,
    OUTCOME_GRACE,
    OUTCOME_IN_PROGRESS,
    OUTCOME_REUSE,
    OUTCOME_REVOKED,
    OUTCOME_ROTATE,
    OUTCOME_SESSION_EXPIRED,
    OUTCOME_SESSION_REVOKED,
    OUTCOME_UNKNOWN,
    REFRESH_TOKEN_LENGTH,
    GraceDecision,
    RefreshState,
    absolute_session_expiry,
    capped_expiry,
    clear_refresh_cookie_spec,
    cookie_flags,
    decide_refresh,
    grace_decision,
    hash_token,
    new_refresh_token,
    refresh_cookie_spec,
    sign_access_token,
    token_entropy_bytes,
    token_ref,
    verify_access_token,
)

CHECKS: list[tuple[str, bool]] = []


def _raised_by(fn):
    """执行 fn，返回它抛出的异常（没有抛出则返回 None）。"""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - 这里就是要观察任意异常类型
        return exc
    return None


def check(name: str, ok: bool) -> None:
    CHECKS.append((name, bool(ok)))


def main() -> int:
    # 0) 纯标准库：核心逻辑导入后不得把 Web 框架拖进来（CookieSpec 只是数据）
    check("token logic imports no fastapi", "fastapi" not in sys.modules)

    # 1) 刷新令牌：256 位随机、43 字符、不是 JWT、互不相同
    token = new_refresh_token()
    check("refresh token length is 43 chars", len(token) == REFRESH_TOKEN_LENGTH)
    check("refresh token entropy is 32 bytes (256 bit)", token_entropy_bytes(token) == 32)
    check("refresh token is not a JWT (no dots)", token.count(".") == 0)
    samples = {new_refresh_token() for _ in range(2000)}
    check("2000 draws are all distinct", len(samples) == 2000)

    # 2) 摘要：SHA-256 十六进制，且能对上已知向量
    check("hash matches known sha256 vector", hash_token("abc") == hashlib.sha256(b"abc").hexdigest())
    check("hash length is 64 hex chars", len(hash_token(token)) == 64 and all(c in "0123456789abcdef" for c in hash_token(token)))
    check("hash is deterministic", hash_token(token) == hash_token(token))
    check("different tokens hash differently", hash_token(token) != hash_token(new_refresh_token()))

    # 2b) 访问令牌只保存在前端内存：纯逻辑层没有 access cookie 的构造器
    check("no access cookie spec in token logic", not hasattr(token_logic, "access_cookie_spec"))
    check(
        "refresh cookie is the only token cookie",
        refresh_cookie_spec("v", 60).name == "rt"
        and refresh_cookie_spec("v", 60).path == "/api/iam/auth",
    )

    # 3) 重放判定表（9 种状态各一条）
    check("unknown token -> unknown", decide_refresh(RefreshState(found=False)) == OUTCOME_UNKNOWN)
    check(
        "revoked token -> revoked",
        decide_refresh(RefreshState(found=True, revoked=True, used=True, grace_window_open=True))
        == OUTCOME_REVOKED,
    )
    check(
        "used token inside grace with cached result -> grace replay",
        decide_refresh(RefreshState(found=True, used=True, grace_record=True, grace_window_open=True))
        == OUTCOME_GRACE,
    )
    check(
        "used token inside grace without cached result -> in progress",
        decide_refresh(RefreshState(found=True, used=True, grace_window_open=True))
        == OUTCOME_IN_PROGRESS,
    )
    check(
        "used token after grace window -> reuse",
        decide_refresh(RefreshState(found=True, used=True, grace_window_open=False))
        == OUTCOME_REUSE,
    )
    check(
        "fresh token -> rotate",
        decide_refresh(RefreshState(found=True)) == OUTCOME_ROTATE,
    )
    check(
        "expired token -> TOKEN_EXPIRED",
        decide_refresh(RefreshState(found=True, expired=True)) == OUTCOME_TOKEN_EXPIRED,
    )
    check(
        "session revoked beats fresh token",
        decide_refresh(RefreshState(found=True, session_revoked=True)) == OUTCOME_SESSION_REVOKED,
    )
    check(
        "session absolute 30d cap -> session expired",
        decide_refresh(RefreshState(found=True, session_absolute_expired=True)) == OUTCOME_SESSION_EXPIRED,
    )

    # 4) 14 天滑动续期与 30 天硬顶
    now = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
    created = now - timedelta(days=20)
    young_session = now - timedelta(days=5)
    sliding = capped_expiry(now, 14 * 24 * 3600, young_session, 30 * 24 * 3600)
    check("sliding expiry is 14 days when cap is far", sliding == now + timedelta(days=14))
    late = now + timedelta(days=9)
    capped = capped_expiry(late, 14 * 24 * 3600, created, 30 * 24 * 3600)
    check("expiry is capped at session created_at + 30 days", capped == created + timedelta(days=30))
    check("absolute session expiry is created_at + 30 days", absolute_session_expiry(created, 30 * 24 * 3600) == created + timedelta(days=30))

    # 5) 访问令牌 HS256 签名 / 校验 / 篡改 / 过期
    secret = "offline-check-secret-not-a-credential"
    claims = {"sub": "u-1", "sid": "s-1", "typ": "access", "iat": 1, "exp": 2}
    signed = sign_access_token(claims, secret)
    check("access token has 3 segments", len(signed.split(".")) == 3)
    check("valid token verifies", verify_access_token(signed, secret, now=1) is not None)
    check("tampered token is rejected", verify_access_token(signed + "x", secret, now=1) is None)
    check("wrong secret is rejected", verify_access_token(signed, "other", now=1) is None)
    check("expired token is rejected", verify_access_token(signed, secret, now=3) is None)

    # 6) Cookie 属性与反向对照（CookieSpec 是纯数据，header 由脚本按规范拼出）
    spec = refresh_cookie_spec("token-value", 14 * 24 * 3600)
    check(
        "cookie spec carries HttpOnly+Secure+Strict+Path",
        spec.httponly and spec.secure and spec.samesite.lower() == "strict"
        and spec.path == "/api/iam/auth",
    )
    check("cleared cookie spec has max_age 0", clear_refresh_cookie_spec().max_age == 0)
    header = (
        f"{spec.name}={spec.value}; Path={spec.path}; Max-Age={spec.max_age}; "
        f"HttpOnly; Secure; SameSite={spec.samesite}"
    )
    flags = cookie_flags(header)
    check("cookie has HttpOnly", flags["httponly"] is True)
    check("cookie has Secure", flags["secure"] is True)
    check("cookie SameSite is Strict", flags["samesite"].lower() == "strict")
    check("cookie Path is /api/iam/auth", flags["path"] == "/api/iam/auth")
    check("cookie Max-Age is 14 days", flags["max_age"] == str(14 * 24 * 3600))
    insecure = cookie_flags("rt=v; Path=/")
    check("insecure cookie is detected as missing flags", not (insecure["httponly"] or insecure["secure"] or insecure["samesite"]))

    # 7) 审计引用只暴露摘要前 8 位；三态宽限判定（并发重复 vs 重放）
    digest = hash_token(token)
    ref = token_ref(digest)
    check("token_ref is hash8 prefix", ref == "hash8:" + digest[:8])
    check("token_ref never carries the full digest", digest not in ref and len(ref) == 14)
    check(
        "grace decision only applies to used tokens",
        isinstance(
            _raised_by(
                lambda: grace_decision(
                    used_at=None, successor_used_at=None,
                    now=now, grace_seconds=10,
                )
            ),
            ValueError,
        ),
    )
    check(
        "used token, successor unused, 3s ago -> concurrent",
        grace_decision(used_at=now - timedelta(seconds=3),
                       successor_used_at=None, now=now, grace_seconds=10)
        is GraceDecision.CONCURRENT,
    )
    check(
        "used token, successor unused, exactly 10s -> concurrent",
        grace_decision(used_at=now - timedelta(seconds=10),
                       successor_used_at=None, now=now, grace_seconds=10)
        is GraceDecision.CONCURRENT,
    )
    check(
        "used token, successor unused, 10.5s ago -> replay",
        grace_decision(used_at=now - timedelta(seconds=10.5),
                       successor_used_at=None, now=now, grace_seconds=10)
        is GraceDecision.REPLAY,
    )
    check(
        "successor already used, 1s ago -> replay (grace does not apply)",
        grace_decision(used_at=now - timedelta(seconds=1),
                       successor_used_at=now - timedelta(seconds=0.5),
                       now=now, grace_seconds=10) is GraceDecision.REPLAY,
    )
    check(
        "successor already used long ago -> replay",
        grace_decision(used_at=now - timedelta(days=2),
                       successor_used_at=now - timedelta(days=2),
                       now=now, grace_seconds=10) is GraceDecision.REPLAY,
    )
    # 顺序重放 vs 并发宽限的分界：继任一旦被使用，窗口内也必须是 REPLAY（AC1 优先于 AC2）
    check(
        "successor used 0.1s ago inside window -> replay, not concurrent",
        grace_decision(used_at=now - timedelta(seconds=0.2),
                       successor_used_at=now - timedelta(seconds=0.1),
                       now=now, grace_seconds=10) is GraceDecision.REPLAY,
    )
    check(
        "used_at in the future is never concurrent",
        grace_decision(used_at=now + timedelta(seconds=5),
                       successor_used_at=None, now=now, grace_seconds=10)
        is GraceDecision.REPLAY,
    )

    # 8) 轮换后的过期时间：14 天滑动与 30 天硬顶取早，且严格晚于被轮换的那一枚
    tick = datetime(2026, 12, 10, 11, 39, 59, 365806, tzinfo=timezone.utc)
    cap = absolute_session_expiry(tick, 30 * 24 * 3600)
    check(
        "same tick rotation moves expiry forward by 1s",
        rotated_expiry(tick, tick + timedelta(days=14), cap, 14 * 24 * 3600)
        == tick + timedelta(days=14, seconds=1),
    )
    check(
        "no lift needed: expiry is exactly now + 14d",
        rotated_expiry(tick, tick + timedelta(days=1), cap, 14 * 24 * 3600)
        == tick + timedelta(days=14),
    )
    tight = tick + timedelta(seconds=2)
    check(
        "lift stops at the 30d session cap",
        rotated_expiry(
            tick, tick + timedelta(days=30), tight, 14 * 24 * 3600
        ) == tight,
    )
    check(
        "lift is at most one second",
        rotated_expiry(tick, tick + timedelta(days=14), cap, 14 * 24 * 3600)
        - (tick + timedelta(days=14)) <= timedelta(seconds=1),
    )

    failures = [name for name, ok in CHECKS if not ok]
    for index, (name, ok) in enumerate(CHECKS, start=1):
        print(f"[{'PASS' if ok else 'FAIL'}] {index:02d}. {name}")
    print(f"\nRESULT: {'PASS' if not failures else 'FAIL'} ({len(CHECKS) - len(failures)}/{len(CHECKS)} checks)")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
