"""会话签发、刷新轮换、重放检测与 10 秒并发宽限。"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session

from .config import get_settings
from .grace_store import get_grace_store, grace_key, lock_key
from .models import AuthEvent, AuthSession, RefreshToken
from .token_logic import (
    OUTCOME_GRACE,
    OUTCOME_IN_PROGRESS,
    OUTCOME_REUSE,
    OUTCOME_REVOKED,
    OUTCOME_ROTATE,
    OUTCOME_SESSION_EXPIRED,
    OUTCOME_SESSION_REVOKED,
    OUTCOME_TOKEN_EXPIRED,
    CookieSpec,
    GraceDecision,
    RefreshState,
    absolute_session_expiry,
    clean_ip_literal,
    clean_user_agent,
    clear_refresh_cookie_spec,
    decide_refresh,
    grace_decision,
    hash_token,
    iso,
    new_refresh_token,
    refresh_cookie_spec,
    sign_access_token,
    sliding_expiry,
    token_ref,
    utcnow,
)

LOCK_TTL_MS = 5000
# 输家等待赢家把结果落缓存的上限。与 10 秒宽限窗口同宽：请求只要在窗口内到达，
# 就一定能等到缓存或确认赢家未提交，不会因为等待太短而误判为缓存缺失。
GRACE_WAIT_SECONDS = 10.0


@dataclass
class IssuedTokens:
    """一次签发的结果：访问令牌 + 刷新令牌原文（原文只在这一次响应里出现）。"""

    access_token: str
    refresh_token: str
    expires_in: int
    refresh_expires_at: datetime
    session_id: uuid.UUID
    family_id: uuid.UUID

    def body(self) -> dict:
        # 只用于测试夹具/内部调用；HTTP 响应不返回任何令牌字段。
        return {"ok": True, "rotated": False}


@dataclass
class RefreshResult:
    status_code: int
    body: dict
    refresh_token: str | None = None
    access_token: str | None = None
    expires_in: int = 0
    reuse_detected: bool = False
    grace_replay: bool = False
    events: list[str] = field(default_factory=list)


def _event(
    db: Session,
    *,
    org_id: uuid.UUID | None,
    user_id: uuid.UUID | None,
    session_id: uuid.UUID | None,
    family_id: uuid.UUID | None,
    event_type: str,
    detail: dict,
    ip: str | None,
    user_agent: str | None,
    now: datetime,
) -> None:
    """写一条认证事件；detail 只放 id 与摘要前缀，IP/UA 不落库。"""
    db.add(
        AuthEvent(
            org_id=org_id,
            user_id=user_id,
            session_id=session_id,
            family_id=family_id,
            event_type=event_type,
            detail=detail,
            created_at=now,
            updated_at=now,
        )
    )


def _access_token(session_row: AuthSession, now: datetime) -> tuple[str, int]:
    settings = get_settings()
    ttl = settings.access_token_ttl_seconds
    claims = {
        "sub": str(session_row.user_id),
        "sid": str(session_row.id),
        "org": str(session_row.org_id),
        "amr": list(session_row.amr or []),
        "typ": "access",
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + ttl,
        "jti": uuid.uuid4().hex,
    }
    return sign_access_token(claims, settings.access_token_secret), ttl


def issue_session(
    db: Session,
    *,
    org_id: uuid.UUID,
    user_id: uuid.UUID,
    device_label: str | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    amr: list[str] | None = None,
    now: datetime | None = None,
) -> IssuedTokens:
    """建立会话并签发第一枚刷新令牌（登录工单对接点：登录校验通过后调用本函数）。"""
    settings = get_settings()
    now = now or utcnow()
    session_id = uuid.uuid4()
    family_id = uuid.uuid4()
    raw = new_refresh_token()
    # 会话来源列先清洗再入库：剥控制字符、按列宽截断、ip 只收合法字面量。
    # 调用方传多长的头都不会撞上 String(45)/String(400) 的列宽上限。
    ip = clean_ip_literal(ip)
    user_agent = clean_user_agent(user_agent)
    session_expires_at = absolute_session_expiry(now, settings.session_absolute_ttl_seconds)
    expires_at = min(
        sliding_expiry(now, settings.refresh_token_ttl_seconds), session_expires_at
    )
    session_row = AuthSession(
        id=session_id,
        org_id=org_id,
        user_id=user_id,
        device_label=device_label,
        ip=ip,
        user_agent=user_agent,
        amr=amr or [],
        created_at=now,
        last_seen_at=now,
        expires_at=session_expires_at,
        created_by=user_id,
        updated_at=now,
    )
    token_row = RefreshToken(
        id=uuid.uuid4(),
        org_id=org_id,
        session_id=session_id,
        token_hash=hash_token(raw),
        family_id=family_id,
        parent_id=None,
        issued_at=now,
        expires_at=expires_at,
        created_at=now,
        updated_at=now,
    )
    db.add_all([session_row, token_row])
    _event(
        db,
        org_id=org_id,
        user_id=user_id,
        session_id=session_id,
        family_id=family_id,
        event_type="session_created",
        detail={"device_label": device_label, "token_id": str(token_row.id)},
        ip=ip,
        user_agent=user_agent,
        now=now,
    )
    db.commit()
    access, ttl = _access_token(session_row, now)
    return IssuedTokens(
        access_token=access,
        refresh_token=raw,
        expires_in=ttl,
        refresh_expires_at=expires_at,
        session_id=session_id,
        family_id=family_id,
    )


def _grace_response(
    db: Session,
    store,
    key: str,
    cached: dict,
    *,
    token_hash: str,
    ip: str | None,
    user_agent: str | None,
    now: datetime,
) -> RefreshResult:
    """宽限命中：先把缓存里那组令牌原样返回；会话已吊销则作废缓存并 401。

    这一步不能省——否则 family 被吊销后，10 秒内重放旧令牌仍能拿到缓存里的新令牌。
    """
    session_id = cached.get("session_id") or cached.get("body", {}).get("session_id")
    session_row = db.get(AuthSession, uuid.UUID(session_id)) if session_id else None
    if session_row is None or session_row.revoked_at is not None or session_row.deleted_at is not None:
        store.set(key, {}, ttl_seconds=1)
        _event(
            db,
            org_id=session_row.org_id if session_row else None,
            user_id=session_row.user_id if session_row else None,
            session_id=session_row.id if session_row else None,
            family_id=None,
            event_type="refresh_grace_rejected",
            detail={"reason": "session_revoked"},
            ip=ip,
            user_agent=user_agent,
            now=now,
        )
        db.commit()
        return RefreshResult(
            status_code=401,
            body={"error": "session_revoked", "message": "session is no longer valid"},
            events=["refresh_grace_rejected"],
        )
    _event(
        db,
        org_id=session_row.org_id,
        user_id=session_row.user_id,
        session_id=session_row.id,
        family_id=None,
        event_type="refresh_grace_replay",
        detail={"token_ref": token_ref(token_hash), "reason": "concurrent_duplicate"},
        ip=ip,
        user_agent=user_agent,
        now=now,
    )
    db.commit()
    return RefreshResult(
        status_code=200,
        body=cached["body"],
        refresh_token=cached["refresh_token"],
        access_token=cached.get("access_token"),
        expires_in=int(cached.get("expires_in", 0)),
        grace_replay=True,
        events=["refresh_grace_replay"],
    )


def _wait_for_grace(store, key: str, timeout_seconds: float) -> dict | None:
    """并发重复请求等第一枚请求把结果写进宽限缓存；等待上限与宽限窗口同宽。

    阻塞语义由存储后端提供（内存后端用 Event、Redis 后端用 `BLPOP`），这里不做定间隔轮询：
    轮询既有 40ms 的时间偏斜，也会在长窗口下白烧 CPU。
    """
    return store.wait(key, timeout_seconds)


def _reuse(
    db: Session, *, token_hash: str, org_id: uuid.UUID | None, session_id: uuid.UUID | None,
    family_id: uuid.UUID | None, user_id: uuid.UUID | None, ip: str | None,
    user_agent: str | None, now: datetime, reason: str, token_id: uuid.UUID | None = None,
) -> RefreshResult:
    """重放：吊销整个 family 与对应会话，写 auth_events，返回 401。"""
    if family_id is not None:
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now, updated_at=now)
        )
    if session_id is not None:
        session_row = db.get(AuthSession, session_id)
        if session_row is not None and session_row.revoked_at is None:
            session_row.revoked_at = now
            session_row.revoke_reason = "refresh_reuse_detected"
            session_row.updated_at = now
    db.execute(
        insert(AuthEvent).values(
            id=uuid.uuid4(), org_id=org_id, user_id=user_id,
            session_id=session_id, family_id=family_id,
            event_type="refresh_reuse_detected",
            detail={
                "token_ref": token_ref(token_hash),
                "token_id": str(token_id) if token_id else None,
                "family_id": str(family_id) if family_id else None,
                "reason": reason,
            },
            created_at=now, updated_at=now,
        )
    )
    db.commit()
    return RefreshResult(
        status_code=401,
        body={
            "error": "refresh_reuse_detected",
            "message": "refresh token replay detected; token family and session revoked",
            "family_revoked": True,
        },
        reuse_detected=True,
        events=["refresh_reuse_detected"],
    )


def _expire_token(
    db: Session, *, row: RefreshToken, digest: str,
    ip: str | None, user_agent: str | None, now: datetime,
) -> RefreshResult:
    """刷新令牌自身过期：只吊销这一枚令牌，不牵连同 family 的其他令牌。"""
    if row.revoked_at is None:
        row.revoked_at = now
        row.updated_at = now
    session_row = db.get(AuthSession, row.session_id)
    _event(
        db, org_id=row.org_id, user_id=session_row.user_id if session_row else None,
        session_id=row.session_id, family_id=row.family_id,
        event_type="refresh_token_expired",
        detail={"token_ref": token_ref(digest), "reason": "refresh_token_expired"},
        ip=ip, user_agent=user_agent, now=now,
    )
    db.commit()
    return RefreshResult(
        status_code=401,
        body={
            "error": "TOKEN_EXPIRED",
            "reason": "refresh_token_expired",
            "token_revoked": True,
        },
        events=["refresh_token_expired"],
    )


def _expire_session(
    db: Session, *, row: RefreshToken, session_row: AuthSession | None,
    digest: str, ip: str | None, user_agent: str | None, now: datetime,
    reason: str,
) -> RefreshResult:
    """会话到达 30 天硬顶：吊销整个 family 与会话，要求重新登录。"""
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == row.family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now, updated_at=now)
    )
    if session_row is not None and session_row.revoked_at is None:
        session_row.revoked_at = now
        session_row.revoke_reason = "session_expired"
        session_row.updated_at = now
    _event(
        db, org_id=row.org_id, user_id=session_row.user_id if session_row else None,
        session_id=row.session_id, family_id=row.family_id,
        event_type="session_expired",
        detail={"token_ref": token_ref(digest), "reason": reason},
        ip=ip, user_agent=user_agent, now=now,
    )
    db.commit()
    return RefreshResult(
        status_code=401,
        body={
            "error": "SESSION_EXPIRED",
            "reason": reason,
            "session_revoked": True,
            "message": "session reached its absolute lifetime; re-authentication required",
        },
        events=["session_expired"],
    )


def rotated_expiry(
    now: datetime,
    previous_expires_at: datetime,
    session_expires_at: datetime,
    ttl_seconds: int,
) -> datetime:
    """轮换后新令牌的过期时间 = max(now + 14 天, 上一枚 + 1 秒) 再与 30 天硬顶取早。

    正常情况下结果就是 now + 14 天；只有当 min(now + 14 天, 硬顶) 不大于上一枚的
    expires_at 时，才把下限抬到「上一枚 + 1 秒」。触发场景是同一时钟刻度内的连续轮换：
    Windows 上 datetime.now() 只有 15.625ms 的刻度，登录与紧随其后的轮换常落在同一刻度，
    now + 14 天与上一枚逐微秒相等，只做 min() 的话继任令牌原地不动、链尾不比链头活得更久。

    抬升最多 1 秒（硬顶余量不足 1 秒时更小），且绝不越过 30 天硬顶——min() 始终在最后。
    硬顶余量不足 1 秒时停在硬顶，此时允许新令牌的 expires_at 不严格晚于上一枚：
    宁可边界保守，也不越过硬顶。
    """
    slide = max(sliding_expiry(now, ttl_seconds), previous_expires_at + timedelta(seconds=1))
    return min(slide, session_expires_at)


def _claim(db: Session, row: RefreshToken, now: datetime) -> bool:
    """原子抢占轮换权：同一语句同时要求 used_at 为空且未过期。

    写入 used_at / rotated_at，RETURNING 有行即首次轮换；无返回行可能是已被用过
    （交给三态判定），也可能是刚好过期。
    """
    claim = db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.id == row.id,
            RefreshToken.used_at.is_(None),
            RefreshToken.expires_at > now,
        )
        .values(
            used_at=now, rotated_at=now, updated_at=now,
        )
        .returning(RefreshToken.id)
    )
    return claim.first() is not None


def _successor_used_at(
    db: Session, row: RefreshToken, *, lock: bool = False
) -> datetime | None:
    """按 parent_id 实时派生「继任令牌是否已被使用」：表里不存继任列。

    继任行由轮换事务写入 parent_id=当前行 id；查的是列而不是 ORM 实体，
    避免本会话 identity map 里的旧值影响判定。

    lock=True 时用 SELECT … FOR UPDATE 在同一事务里取快照：判重放与吊销写在同一事务，
    PG 下继任行的使用者要等本事务提交才能改它，判定不会与继任者的写入交错。
    SQLite 没有行锁，with_for_update() 被方言忽略；它本来就是单写者模型，
    写事务天然串行，语义等价。
    """
    stmt = (
        select(RefreshToken.used_at)
        .where(RefreshToken.parent_id == row.id)
        .order_by(RefreshToken.issued_at.desc())
        .limit(1)
    )
    if lock:
        stmt = stmt.with_for_update()
    return db.scalar(stmt)


def _rotation_lost(
    db: Session, store, *, row: RefreshToken, digest: str, key: str,
    ip: str | None, user_agent: str | None, now: datetime,
) -> RefreshResult:
    """抢锁失败：仅当继任者未使用且在窗口内，才复用赢家那组令牌。"""
    db.rollback()
    fresh = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == digest))
    if fresh is None or fresh.used_at is None:
        # 赢家可能刚执行完条件更新、尚未提交：先等它的宽限结果落缓存，再重读一次。
        _wait_for_grace(store, key, GRACE_WAIT_SECONDS)
        fresh = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == digest))
    fresh_session = db.get(AuthSession, fresh.session_id) if fresh else None
    source = fresh or row
    # 输家可能等过赢家提交；用请求进入后最新的时刻算窗口，避免 now < rotated_at 造成负 delta。
    now = max(now, utcnow())
    successor_used_at = _successor_used_at(db, source)
    tristate = (
        grace_decision(
            used_at=source.used_at,
            successor_used_at=successor_used_at,
            now=now,
            grace_seconds=get_settings().refresh_grace_seconds,
        )
        if source.used_at is not None
        else GraceDecision.REPLAY
    )
    if tristate is GraceDecision.CONCURRENT:
        cached = _wait_for_grace(store, key, GRACE_WAIT_SECONDS)
        if cached and cached.get("refresh_token"):
            return _grace_response(
                db, store, key, cached, token_hash=digest,
                ip=ip, user_agent=user_agent, now=now,
            )
    else:
        # 下一步要写吊销：重读继任状态并持行锁到本事务提交，避免判定与写入之间被插队。
        successor_used_at = _successor_used_at(db, source, lock=True)
    reason = (
        "replay_after_successor_used"
        if successor_used_at
        else ("grace_cache_miss" if tristate is GraceDecision.CONCURRENT else "replay_after_grace_window")
    )
    return _reuse(
        db, token_hash=digest, org_id=source.org_id, session_id=source.session_id,
        family_id=source.family_id,
        user_id=fresh_session.user_id if fresh_session else None,
        ip=ip, user_agent=user_agent, now=now, reason=reason, token_id=source.id,
    )


def rotate_refresh(
    db: Session,
    raw_token: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> RefreshResult:
    """刷新入口：窗口内并发重复复用结果；否则轮换；已用过的令牌按重放吊销全家。"""
    settings = get_settings()
    store = get_grace_store()
    now = now or utcnow()
    digest = hash_token(raw_token)
    key = grace_key(settings.redis_key_prefix, digest)

    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == digest))
    if row is None:
        _event(
            db,
            org_id=None,
            user_id=None,
            session_id=None,
            family_id=None,
            event_type="refresh_unknown_token",
            detail={"token_ref": token_ref(digest)},
            ip=ip,
            user_agent=user_agent,
            now=now,
        )
        db.commit()
        return RefreshResult(
            status_code=401,
            body={"error": "refresh_token_unknown", "message": "refresh token not recognized"},
            events=["refresh_unknown_token"],
        )

    session_row = db.get(AuthSession, row.session_id)
    used = row.used_at is not None
    # 判重放要在同一事务里拿继任行的加锁快照：判定与随后的吊销写在一个事务，中间不留缝隙。
    successor_used_at = _successor_used_at(db, row, lock=True) if used else None
    grace_window_open = used and (
        grace_decision(
            used_at=row.used_at,
            successor_used_at=successor_used_at,
            now=now,
            grace_seconds=settings.refresh_grace_seconds,
        )
        is GraceDecision.CONCURRENT
    )
    state = RefreshState(
        found=True,
        revoked=row.revoked_at is not None,
        expired=row.expires_at <= now,
        used=used,
        session_revoked=(
            session_row is None
            or session_row.revoked_at is not None
            or session_row.deleted_at is not None
        ),
        session_expired=bool(session_row is not None and session_row.expires_at <= now),
        session_absolute_expired=bool(
            session_row is not None
            and now
            >= absolute_session_expiry(
                session_row.created_at, settings.session_absolute_ttl_seconds
            )
        ),
        grace_record=False,
        grace_window_open=grace_window_open,
    )
    outcome = decide_refresh(state)

    if outcome == OUTCOME_IN_PROGRESS:
        # 判定只读且已完成：先结束这个只读事务、释放继任行的 FOR UPDATE，再阻塞等首请求写结果，
        # 否则会把继任令牌自己的轮换挡在锁外最长一个宽限窗口。
        db.rollback()
        cached = _wait_for_grace(store, key, GRACE_WAIT_SECONDS)
        if cached and cached.get("refresh_token"):
            return _grace_response(
                db, store, key, cached, token_hash=digest,
                ip=ip, user_agent=user_agent, now=now,
            )
        return _reuse(
            db,
            token_hash=digest,
            org_id=row.org_id,
            session_id=row.session_id,
            family_id=row.family_id,
            user_id=session_row.user_id if session_row else None,
            ip=ip,
            user_agent=user_agent,
            now=now,
            reason="replay_without_grace_record",
            token_id=row.id,
        )

    if outcome in (OUTCOME_REVOKED, OUTCOME_SESSION_REVOKED):
        _event(
            db,
            org_id=row.org_id,
            user_id=session_row.user_id if session_row else None,
            session_id=row.session_id,
            family_id=row.family_id,
            event_type="refresh_on_revoked_token",
            detail={"token_ref": token_ref(digest)},
            ip=ip,
            user_agent=user_agent,
            now=now,
        )
        db.commit()
        code = (
            "refresh_token_revoked" if outcome == OUTCOME_REVOKED else "session_revoked"
        )
        return RefreshResult(
            status_code=401,
            body={"error": code, "message": "token or session is already revoked"},
            events=["refresh_on_revoked_token"],
        )

    if outcome == OUTCOME_SESSION_EXPIRED:
        reason = "absolute_30d_cap" if state.session_absolute_expired else "session_max_lifetime"
        return _expire_session(
            db, row=row, session_row=session_row, digest=digest,
            ip=ip, user_agent=user_agent, now=now, reason=reason,
        )

    if outcome == OUTCOME_REUSE:
        return _reuse(
            db,
            token_hash=digest,
            org_id=row.org_id,
            session_id=row.session_id,
            family_id=row.family_id,
            user_id=session_row.user_id if session_row else None,
            ip=ip,
            user_agent=user_agent,
            now=now,
            reason=(
                "replay_after_successor_used"
                if successor_used_at is not None
                else "replay_after_grace_window"
            ),
            token_id=row.id,
        )

    if outcome == OUTCOME_TOKEN_EXPIRED:
        return _expire_token(
            db, row=row, digest=digest,
            ip=ip, user_agent=user_agent, now=now,
        )

    # outcome == OUTCOME_ROTATE：正常轮换（并发下由 Redis 锁 + 条件更新保证只轮换一次）
    lock = store.acquire_lock(lock_key(settings.redis_key_prefix, digest), LOCK_TTL_MS)
    new_id = uuid.uuid4()
    try:
        if not _claim(db, row, now):
            return _rotation_lost(
                db,
                store,
                row=row,
                digest=digest,
                key=key,
                ip=ip,
                user_agent=user_agent,
                now=now,
            )
        if session_row is None:  # 会话在判定后被删掉：按已吊销处理
            db.rollback()
            return RefreshResult(
                status_code=401,
                body={"error": "session_revoked", "message": "session is no longer valid"},
            )
        new_raw = new_refresh_token()
        new_expires_at = rotated_expiry(
            now, row.expires_at, session_row.expires_at, settings.refresh_token_ttl_seconds
        )
        new_row = RefreshToken(
            id=new_id,
            org_id=row.org_id,
            session_id=row.session_id,
            token_hash=hash_token(new_raw),
            family_id=row.family_id,
            parent_id=row.id,
            issued_at=now,
            expires_at=new_expires_at,
            created_at=now,
            updated_at=now,
        )
        db.add(new_row)
        session_row.last_seen_at = now
        session_row.updated_at = now
        _event(
            db,
            org_id=row.org_id,
            user_id=session_row.user_id,
            session_id=row.session_id,
            family_id=row.family_id,
            event_type="refresh_rotated",
            detail={
                "previous_token_id": str(row.id),
                "new_token_id": str(new_row.id),
                "slide_stale": new_expires_at > sliding_expiry(now, settings.refresh_token_ttl_seconds),
            },
            ip=ip,
            user_agent=user_agent,
            now=now,
        )
        db.commit()

        access, ttl = _access_token(session_row, now)
        body = {"access_token": access, "token_type": "Bearer", "expires_in": ttl}
        store.set(
            key,
            {
                "body": body,
                "session_id": str(session_row.id),
                "access_token": access,
                "expires_in": ttl,
                "refresh_token": new_raw,
                "refresh_expires_at": iso(new_expires_at),
                "rotated_at": iso(now),
            },
            ttl_seconds=settings.refresh_grace_seconds,
        )
        return RefreshResult(
            status_code=200, body=body, refresh_token=new_raw,
            access_token=access, expires_in=ttl, events=["refresh_rotated"],
        )
    finally:
        if lock:
            store.release_lock(lock_key(settings.redis_key_prefix, digest), lock)


def revoke_session(
    db: Session,
    session_id: uuid.UUID,
    *,
    reason: str,
    ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> bool:
    """登出：会话与其 family 一并吊销，返回是否真的吊销了。"""
    now = now or utcnow()
    session_row = db.get(AuthSession, session_id)
    if session_row is None:
        return False
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.session_id == session_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now, updated_at=now)
    )
    if session_row.revoked_at is None:
        session_row.revoked_at = now
        session_row.revoke_reason = reason
        session_row.updated_at = now
    _event(
        db,
        org_id=session_row.org_id,
        user_id=session_row.user_id,
        session_id=session_id,
        family_id=None,
        event_type="session_revoked",
        detail={"reason": reason},
        ip=ip,
        user_agent=user_agent,
        now=now,
    )
    db.commit()
    return True


def cookie_for(tokens: IssuedTokens) -> CookieSpec:
    return refresh_cookie_spec(tokens.refresh_token, get_settings().refresh_token_ttl_seconds)


def cleared_cookie() -> CookieSpec:
    return clear_refresh_cookie_spec()
