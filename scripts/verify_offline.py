"""离线自检（纯标准库）：本文件不 import app/ 下任何模块，可单独复制出去运行。

零第三方依赖、零网络、零数据库：只用 hashlib/hmac/base64/datetime/secrets/re/sys。
按验收条件把刷新令牌轮换的纯逻辑重算一遍，跑 6 个场景，全过打印 RESULT: PASS cases=6。

用法（仓库根目录或任意目录）：python verify_offline.py

注意：这里是按题面写成的独立判定器（oracle），不读应用代码；
真应用模块由仓库里的 pytest 与 scripts/verify_app_contract.py 覆盖。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone

TOKEN_BYTES = 32
TOKEN_LENGTH = 43
GRACE_SECONDS = 10.0


def mint_refresh_token() -> str:
    """256 位随机、URL 安全、43 字符、不是 JWT。"""
    return base64.urlsafe_b64encode(secrets.token_bytes(TOKEN_BYTES)).rstrip(b"=").decode("ascii")


def hash_token(raw: str) -> str:
    """库里只存 SHA-256 十六进制摘要。"""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def token_ref(digest: str) -> str:
    """审计事件只写摘要前 8 位。"""
    return "hash8:" + digest[:8]


def grace_decision(used_at, successor_used_at, now, grace_seconds):
    """四输入三态：①继任已用→REPLAY ②窗口内→CONCURRENT ③超窗/未来→REPLAY。"""
    if successor_used_at is not None:
        return "REPLAY"
    if used_at is None:
        raise ValueError("grace_decision needs used_at")
    delta = (now - used_at).total_seconds()
    if 0 <= delta <= grace_seconds:
        return "CONCURRENT"
    return "REPLAY"


def decide_refresh(state: dict) -> str:
    """9 种状态组合的固定优先级，与生产实现同序。"""
    if not state.get("found"):
        return "UNKNOWN"
    if state.get("revoked"):
        return "REVOKED"
    if state.get("session_revoked"):
        return "SESSION_REVOKED"
    if state.get("expired"):
        return "TOKEN_EXPIRED"
    if state.get("session_expired"):
        return "SESSION_EXPIRED"
    if state.get("session_absolute_expired"):
        return "SESSION_EXPIRED"
    if state.get("used"):
        if state.get("grace_record"):
            return "GRACE"
        if state.get("grace_window_open"):
            return "IN_PROGRESS"
        return "REUSE"
    return "ROTATE"


def sliding_expiry(now, ttl_seconds: int):
    return now + timedelta(seconds=ttl_seconds)


def absolute_session_expiry(created_at, absolute_seconds: int):
    return created_at + timedelta(seconds=absolute_seconds)


def capped_expiry(now, ttl_seconds: int, session_created_at, absolute_seconds: int):
    return min(sliding_expiry(now, ttl_seconds), absolute_session_expiry(session_created_at, absolute_seconds))


def rotated_expiry(now, previous_expires_at, session_expires_at, ttl_seconds: int):
    """同一刻度下也严格晚于上一枚：仅在相等/回退时抬 1 秒，且不越 30 天硬顶。"""
    slide = max(sliding_expiry(now, ttl_seconds), previous_expires_at + timedelta(seconds=1))
    return min(slide, session_expires_at)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sign_access_token(claims: dict, secret: str) -> str:
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{header}.{body}".encode("ascii")
    signature = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{header}.{body}.{b64url(signature)}"


def verify_access_token(token: str, secret: str, now: int) -> dict | None:
    try:
        header, body, signature = token.split(".")
    except ValueError:
        return None
    signing_input = f"{header}.{body}".encode("ascii")
    expected = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    try:
        given = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    except Exception:
        return None
    if not hmac.compare_digest(expected, given):
        return None
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if int(claims.get("exp", 0)) <= now:
        return None
    return claims


COOKIE_PATH = "/api/iam/auth"


def cookie_header(value: str, max_age: int) -> str:
    return (
        f"rt={value}; Path={COOKIE_PATH}; Max-Age={max_age}; "
        "HttpOnly; Secure; SameSite=Strict"
    )


def cookie_flags(header: str) -> dict:
    """从 Set-Cookie 文本解析四个验收属性（不依赖任何框架的 Cookie 解析器）。"""
    parts = [p.strip() for p in header.split(";")]
    flags = {"httponly": False, "secure": False, "samesite": "", "path": "", "max_age": ""}
    for part in parts[1:]:
        name, _, value = part.partition("=")
        key = name.strip().lower()
        if key == "httponly":
            flags["httponly"] = True
        elif key == "secure":
            flags["secure"] = True
        elif key == "samesite":
            flags["samesite"] = value.strip()
        elif key == "path":
            flags["path"] = value.strip()
        elif key == "max-age":
            flags["max_age"] = value.strip()
    return flags


CASES: list[tuple[str, list[tuple[str, bool]]]] = []


def case(name: str, checks: list[tuple[str, bool]]) -> None:
    CASES.append((name, checks))


def main() -> int:
    token = mint_refresh_token()
    digest = hash_token(token)
    case(
        "case 1 refresh token: 43 chars, 256 bit, plain SHA-256, hash8 audit ref",
        [
            ("length is 43", len(token) == TOKEN_LENGTH),
            ("256 bit of entropy", len(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))) == TOKEN_BYTES),
            ("not a JWT (no dots)", "." not in token),
            ("2000 draws are distinct", len({mint_refresh_token() for _ in range(2000)}) == 2000),
            ("sha256 known vector", hash_token("abc") == hashlib.sha256(b"abc").hexdigest()),
            ("digest is 64 hex chars", len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest) is not None),
            ("audit ref is hash8 prefix", token_ref(digest) == "hash8:" + digest[:8]),
            ("audit ref never carries the digest", digest not in token_ref(digest)),
        ],
    )

    base = {"found": True}
    case(
        "case 2 refresh state machine: 9 combinations, fixed priority",
        [
            ("unknown token -> UNKNOWN", decide_refresh({"found": False}) == "UNKNOWN"),
            ("revoked -> REVOKED", decide_refresh({**base, "revoked": True, "used": True}) == "REVOKED"),
            ("cached result inside window -> GRACE", decide_refresh({**base, "used": True, "grace_record": True, "grace_window_open": True}) == "GRACE"),
            ("used, window open, no result -> IN_PROGRESS", decide_refresh({**base, "used": True, "grace_window_open": True}) == "IN_PROGRESS"),
            ("used, window closed -> REUSE", decide_refresh({**base, "used": True}) == "REUSE"),
            ("fresh token -> ROTATE", decide_refresh(dict(base)) == "ROTATE"),
            ("expired token -> TOKEN_EXPIRED", decide_refresh({**base, "expired": True}) == "TOKEN_EXPIRED"),
            ("session revoked beats fresh", decide_refresh({**base, "session_revoked": True}) == "SESSION_REVOKED"),
            ("30d absolute cap -> SESSION_EXPIRED", decide_refresh({**base, "session_absolute_expired": True}) == "SESSION_EXPIRED"),
        ],
    )

    now = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    def gd(seconds, successor=None, used=None):
        return grace_decision(used if used is not None else now - timedelta(seconds=seconds), successor, now, GRACE_SECONDS)
    raised = False
    try:
        grace_decision(None, None, now, GRACE_SECONDS)
    except ValueError:
        raised = True
    case(
        "case 3 concurrency grace vs replay: successor used always wins",
        [
            ("used 3s ago, successor unused -> CONCURRENT", gd(3) == "CONCURRENT"),
            ("exactly 10s -> CONCURRENT", gd(10) == "CONCURRENT"),
            ("10.5s -> REPLAY", gd(10.5) == "REPLAY"),
            ("successor used 0.1s ago inside window -> REPLAY", gd(0.2, successor=now - timedelta(seconds=0.1)) == "REPLAY"),
            ("successor used long ago -> REPLAY", gd(2 * 86400, successor=now - timedelta(days=2)) == "REPLAY"),
            ("used_at in the future -> REPLAY", gd(0, successor=None, used=now + timedelta(seconds=5)) == "REPLAY"),
            ("used_at is required", raised),
        ],
    )

    tick = datetime(2026, 12, 10, 11, 39, 59, 365806, tzinfo=timezone.utc)
    cap = absolute_session_expiry(tick, 30 * 86400)
    tight = tick + timedelta(seconds=2)
    case(
        "case 4 sliding 14 days, 30 day cap, strictly increasing inside one clock tick",
        [
            ("14 days when the cap is far", capped_expiry(now, 14 * 86400, now - timedelta(days=5), 30 * 86400) == now + timedelta(days=14)),
            ("capped at created_at + 30 days", capped_expiry(now + timedelta(days=9), 14 * 86400, now - timedelta(days=20), 30 * 86400) == now + timedelta(days=10)),
            ("absolute expiry is created_at + 30 days", absolute_session_expiry(now, 30 * 86400) == now + timedelta(days=30)),
            ("same tick rotation moves forward 1s", rotated_expiry(tick, tick + timedelta(days=14), cap, 14 * 86400) == tick + timedelta(days=14, seconds=1)),
            ("no lift when already newer", rotated_expiry(tick, tick + timedelta(days=1), cap, 14 * 86400) == tick + timedelta(days=14)),
            ("lift stops at the 30d cap", rotated_expiry(tick, tick + timedelta(days=30), tight, 14 * 86400) == tight),
            ("lift is at most one second", rotated_expiry(tick, tick + timedelta(days=14), cap, 14 * 86400) - (tick + timedelta(days=14)) <= timedelta(seconds=1)),
        ],
    )

    secret = "offline-check-secret-not-a-credential"
    claims = {"sub": "u-1", "sid": "s-1", "typ": "access", "iat": 1, "exp": 2}
    signed = sign_access_token(claims, secret)
    case(
        "case 5 access token: HS256 sign/verify, tamper and expiry rejected",
        [
            ("3 segments", len(signed.split(".")) == 3),
            ("valid token verifies", verify_access_token(signed, secret, now=1) is not None),
            ("tampered token is rejected", verify_access_token(signed + "x", secret, now=1) is None),
            ("wrong secret is rejected", verify_access_token(signed, "other", now=1) is None),
            ("expired token is rejected", verify_access_token(signed, secret, now=3) is None),
        ],
    )

    header = cookie_header("v", 14 * 86400)
    flags = cookie_flags(header)
    insecure = cookie_flags("rt=v; Path=/")
    case(
        "case 6 refresh cookie: HttpOnly + Secure + SameSite=Strict + scoped Path",
        [
            ("HttpOnly present", flags["httponly"] is True),
            ("Secure present", flags["secure"] is True),
            ("SameSite is Strict", flags["samesite"].lower() == "strict"),
            ("Path is scoped to the auth routes", flags["path"] == COOKIE_PATH),
            ("Max-Age is 14 days", flags["max_age"] == str(14 * 86400)),
            ("insecure cookie is detected", not (insecure["httponly"] or insecure["secure"] or insecure["samesite"])),
        ],
    )

    failures = [(name, check_name) for name, checks in CASES for check_name, ok in checks if not ok]
    for index, (name, checks) in enumerate(CASES, start=1):
        ok = all(value for _, value in checks)
        print(f"[{'PASS' if ok else 'FAIL'}] {name} ({len(checks)} checks)")
        for check_name, value in checks:
            if not value:
                print(f"       failed: {check_name}")
    print(f"\nRESULT: {'PASS' if not failures else 'FAIL'} cases={len(CASES)}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
