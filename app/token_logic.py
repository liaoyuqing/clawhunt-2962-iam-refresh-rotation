"""刷新令牌/访问令牌的纯逻辑（只用标准库，可离线导入）。

设计要点：
* 刷新令牌是 32 字节（256 位）随机串，base64url 无填充编码成 43 个字符，不是 JWT；
* 数据库只存 SHA-256 十六进制摘要，摘要 64 字符定长（迁移里有 CHECK 约束）；
* 访问令牌是本模块自实现的 HS256 紧凑令牌，不引第三方 JWT 库（依赖更少、行为可离线验证）；
* 重放判定、宽限窗口判定、滑动续期与 30 天硬顶都是纯函数，便于 `scripts/verify_offline.py` 在无数据库环境复算。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum

REFRESH_TOKEN_BYTES = 32
REFRESH_TOKEN_LENGTH = 43  # base64url(32 bytes) 去掉填充后的长度
COOKIE_NAME = "rt"
COOKIE_PATH = "/api/iam/auth"

# 会话表两列的列宽：超长值在入库前就截断，绝不交给数据库报错。
USER_AGENT_MAX = 400  # auth_sessions.user_agent
IP_MAX = 45  # auth_sessions.ip（IPv6 文本最长 45 字符）
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

# 重放/轮换判定结果
OUTCOME_ROTATE = "rotate"
OUTCOME_GRACE = "grace_replay"
OUTCOME_REUSE = "refresh_reuse_detected"
OUTCOME_IN_PROGRESS = "refresh_in_progress"
OUTCOME_UNKNOWN = "refresh_token_unknown"
OUTCOME_REVOKED = "refresh_token_revoked"
OUTCOME_TOKEN_EXPIRED = "token_expired"
OUTCOME_SESSION_REVOKED = "session_revoked"
OUTCOME_SESSION_EXPIRED = "session_expired"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_refresh_token() -> str:
    """256 位熵的 URL 安全随机串（43 字符），不是 JWT。"""
    return secrets.token_urlsafe(REFRESH_TOKEN_BYTES)


def hash_token(token: str) -> str:
    """入库前的 SHA-256 十六进制摘要；原文不落在任何列里。"""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_entropy_bytes(token: str) -> int:
    """解码回原始随机字节数（用于断言确实是 256 位）。"""
    padding = "=" * (-len(token) % 4)
    return len(base64.urlsafe_b64decode(token + padding))


def token_ref(token_hash: str) -> str:
    """审计事件里引用令牌的唯一方式：只暴露摘要前 8 位，永不出现原文。"""
    return "hash8:" + token_hash[:8]


def clean_user_agent(value: str | None, max_len: int = USER_AGENT_MAX) -> str | None:
    """先剥离控制字符与换行，再按列宽截断；空串归一成 None。

    HTTP 头里 CR/LF 之外的 C0 控制字符是合法字节，原样入库既可能污染日志，
    也可能撞上列宽上限；这里统一清洗后裁剪到 user_agent 列宽，参数再恶意也进不去。
    """
    if value is None:
        return None
    cleaned = _CONTROL_CHARS.sub("", value).strip()
    return cleaned[:max_len] or None


def clean_ip_literal(value: str | None, max_len: int = IP_MAX) -> str | None:
    """只放行合法 IP 字面量且不超过列宽；其余（含超长串、域名、注入串）返回 None。"""
    candidate = (value or "").strip()
    if not candidate or len(candidate) > max_len:
        return None
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return candidate


class GraceDecision(str, Enum):
    """已用刷新令牌的两种结局：并发重复（可复用同一组令牌）或重放（吊销全家）。"""

    CONCURRENT = "concurrent"
    REPLAY = "replay"


def grace_decision(
    *,
    used_at: datetime | None,
    successor_used_at: datetime | None,
    now: datetime,
    grace_seconds: float,
) -> GraceDecision:
    """宽限判定：四个输入全部由服务端可得，顺序即安全优先级。

    本函数只处理「已用过」的令牌，四种情形与两条 AC 的边界一一对应：

    ① 继任令牌尚未使用，且 0 <= now - used_at <= grace_seconds
       -> CONCURRENT。这是 AC2 的并发宽限：同一枚旧令牌在窗口内被重复提交
       （多标签页同时刷新），只返回赢家已签发的同一组新令牌，不算重放、不吊销。
    ② 继任令牌已被使用（successor_used_at 非空）
       -> REPLAY。即使仍在 10 秒窗口内也立即算重放：旧令牌被用过、而继任者又
       已经前进了一步，说明提交者已经落后于链，按 AC1 吊销整个 family 与会话。
    ③ 继任令牌未使用但 now - used_at 已超窗（或 used_at 在 now 之后）
       -> REPLAY。窗口只覆盖「同一瞬间的并发」，超窗的重复提交一律按重放处理。
    ④ 从未使用过的令牌不走本函数，由 decide_refresh 返回 OUTCOME_ROTATE 正常轮换
       （写 used_at、签新令牌、把继任行 parent_id 指向旧行）。

    顺序不可交换：② 必须排在 ① 之前，否则「令牌被窃后立即复用」会被 10 秒窗口
    当成并发放过，AC1 就形同虚设。successor_used_at 不是表里的列，由调用方按
    parent_id 查继任行实时派生；判定只看服务端时间与继任状态，不看请求来源，
    客户端 IP/UA 只写库做审计，从不参与判定。

    不变量（机械可验，见 tests/test_grace_boundary_matrix.py 与
    tests/test_concurrent_then_successor_used.py）：继任已用 ⇒ 必定重放，与是否并发无关；
    并发只在「继任仍未用」时有意义。也就是说 AC2 的宽限是 AC1 的严格子集，
    任何「继任已用」的组合都不会返回 CONCURRENT。
    """
    if successor_used_at is not None:
        return GraceDecision.REPLAY
    if used_at is None:
        raise ValueError("grace_decision applies only to used refresh tokens")
    delta = (now - used_at).total_seconds()
    if 0 <= delta <= grace_seconds:
        return GraceDecision.CONCURRENT
    return GraceDecision.REPLAY


def sliding_expiry(now: datetime, ttl_seconds: int) -> datetime:
    """14 天滑动续期：每次成功轮换都把刷新令牌的过期时间往后推。"""
    return now + timedelta(seconds=ttl_seconds)


def absolute_session_expiry(created_at: datetime, absolute_ttl_seconds: int) -> datetime:
    """会话硬顶：从建立那一刻起最多 30 天，与滑动续期无关。"""
    return created_at + timedelta(seconds=absolute_ttl_seconds)


def capped_expiry(now: datetime, ttl_seconds: int, session_created_at: datetime, absolute_ttl_seconds: int) -> datetime:
    """滑动续期与 30 天硬顶取较早者：expires_at = min(now + 14d, created_at + 30d)。

    会话只要在活动，14 天窗口就跟着 last_seen_at 往前滚；但硬顶由 created_at 固定，
    到了第 30 天无论多活跃都不再延展（刷新入口据此返回 401 session_expired）。
    """
    return min(
        sliding_expiry(now, ttl_seconds),
        absolute_session_expiry(session_created_at, absolute_ttl_seconds),
    )


@dataclass(frozen=True)
class RefreshState:
    """从库里/缓存里读到的、判定重放所需的最小状态。"""

    found: bool
    revoked: bool = False
    expired: bool = False
    used: bool = False
    session_revoked: bool = False
    session_expired: bool = False
    grace_record: bool = False
    grace_window_open: bool = False
    session_absolute_expired: bool = False


def decide_refresh(state: RefreshState) -> str:
    """纯函数：给一个刷新令牌的当前状态，返回该走哪个分支。

    顺序即安全优先级：认不出的、被吊销的、过期的都不签发；已用过的令牌只有
    在「宽限窗口内且能取到当时那组结果」时才算并发重复，否则一律按重放处理。
    """
    if not state.found:
        return OUTCOME_UNKNOWN
    if state.revoked:
        return OUTCOME_REVOKED
    if state.session_revoked:
        return OUTCOME_SESSION_REVOKED
    if state.expired:
        return OUTCOME_TOKEN_EXPIRED
    if state.session_absolute_expired or state.session_expired:
        return OUTCOME_SESSION_EXPIRED
    if state.used:
        if state.grace_record:
            return OUTCOME_GRACE
        if state.grace_window_open:
            return OUTCOME_IN_PROGRESS
        return OUTCOME_REUSE
    return OUTCOME_ROTATE


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


ACCESS_HEADER = _b64u(json.dumps({"alg": "HS256", "typ": "IAM-AT"}, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def sign_access_token(claims: dict, secret: str) -> str:
    """HS256 紧凑令牌：header.payload.signature，payload 由调用方给 exp/iat。"""
    body = _b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{ACCESS_HEADER}.{body}".encode("utf-8")
    signature = _b64u(hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest())
    return f"{ACCESS_HEADER}.{body}.{signature}"


def verify_access_token(token: str, secret: str, *, now: float | None = None) -> dict | None:
    """校验签名与 exp；任何异常都返回 None（调用方按 401 处理）。"""
    try:
        header, body, signature = token.split(".")
    except (AttributeError, ValueError):
        return None
    expected = _b64u(
        hmac.new(secret.encode("utf-8"), f"{header}.{body}".encode("utf-8"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(expected, signature):
        return None
    try:
        claims = json.loads(_b64u_decode(body))
    except (ValueError, json.JSONDecodeError):
        return None
    exp = claims.get("exp")
    if not isinstance(exp, int):
        return None
    if exp <= int(now if now is not None else time.time()):
        return None
    return claims


@dataclass(frozen=True)
class CookieSpec:
    """Set-Cookie 的纯数据描述：本模块零第三方依赖，路由层再转成 Response.set_cookie。"""

    name: str
    value: str
    max_age: int
    path: str
    secure: bool = True
    httponly: bool = True
    samesite: str = "Strict"


def refresh_cookie_spec(value: str, max_age_seconds: int) -> CookieSpec:
    """刷新令牌 Cookie：HttpOnly + Secure + SameSite=Strict + Path=/api/iam/auth。"""
    return CookieSpec(COOKIE_NAME, value, int(max_age_seconds), COOKIE_PATH)


def clear_refresh_cookie_spec() -> CookieSpec:
    return refresh_cookie_spec("", 0)


def cookie_flags(set_cookie_header: str) -> dict:
    """把一条 Set-Cookie 解析成标志位，供断言与反向对照使用。"""
    parts = [p.strip() for p in set_cookie_header.split(";")]
    lowered = [p.lower() for p in parts]
    path = next((p.split("=", 1)[1] for p in parts if p.lower().startswith("path=")), "")
    samesite = next((p.split("=", 1)[1] for p in parts if p.lower().startswith("samesite=")), "")
    max_age = next((p.split("=", 1)[1] for p in parts if p.lower().startswith("max-age=")), "")
    return {
        "httponly": "httponly" in lowered,
        "secure": "secure" in lowered,
        "samesite": samesite,
        "path": path,
        "max_age": max_age,
    }


def iso(ts: datetime) -> str:
    """统一用 UTC ISO-8601（秒粒度）输出时间，便于跨进程比对。"""
    return ts.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
