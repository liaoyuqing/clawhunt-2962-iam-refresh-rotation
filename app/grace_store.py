"""10 秒并发宽限的缓存层。

生产固定用 Redis（`SET NX PX` 取轮换锁 + `PX` 暂存那组新令牌）；
Redis 不可用时启动即失败，绝不静默降级到进程内存——那会悄悄破坏多实例的并发保证。
只有显式设置 `IAM_GRACE_BACKEND=memory` 才启用内存实现（单实例/演示用途）并打印 WARNING。
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from functools import lru_cache
from typing import Protocol

from .config import get_settings

_RELEASE_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('del', KEYS[1]) else return 0 end"
)


class GraceBackendError(RuntimeError):
    """宽限后端无法按配置初始化（缺 Redis 地址或连不上）。"""


def grace_key(prefix: str, token_hash: str, request_fp: str = "") -> str:
    """宽限缓存键带请求号摘要：不同 X-Request-Id 永远读不到别人的结果。"""
    suffix = f":{request_fp}" if request_fp else ""
    return f"{prefix}grace:{token_hash}{suffix}"


def lock_key(prefix: str, token_hash: str) -> str:
    return f"{prefix}lock:{token_hash}"


class GraceStore(Protocol):
    backend: str

    def get(self, key: str) -> dict | None: ...

    def set(self, key: str, payload: dict, ttl_seconds: float) -> None: ...

    def acquire_lock(self, key: str, ttl_ms: int) -> str | None: ...

    def release_lock(self, key: str, holder: str) -> None: ...


class RedisGraceStore:
    backend = "redis"

    def __init__(self, url: str) -> None:
        import redis  # 延迟导入：离线逻辑与 verify_offline 不需要 redis 包

        self._client = redis.Redis.from_url(
            url, decode_responses=True, socket_timeout=15, socket_connect_timeout=15
        )

    def ping(self, attempts: int = 3) -> bool:
        """启动自检：重试几次再判定失败，避免一次网络抖动就把进程打死。"""
        last: Exception | None = None
        for attempt in range(attempts):
            try:
                return bool(self._client.ping())
            except Exception as exc:  # noqa: BLE001 - 统一转成 GraceBackendError
                last = exc
                time.sleep(0.2 * (attempt + 1))
        raise last if last is not None else RuntimeError("redis ping failed")

    def get(self, key: str) -> dict | None:
        raw = self._client.get(key)
        if raw is None:
            return None
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def set(self, key: str, payload: dict, ttl_seconds: float) -> None:
        self._client.setex(
            key,
            max(1, int(round(float(ttl_seconds)))),
            json.dumps(payload, ensure_ascii=False),
        )

    def acquire_lock(self, key: str, ttl_ms: int) -> str | None:
        holder = uuid.uuid4().hex
        ok = self._client.set(key, holder, nx=True, px=max(100, int(ttl_ms)))
        return holder if ok else None

    def release_lock(self, key: str, holder: str) -> None:
        try:
            self._client.eval(_RELEASE_LUA, 1, key, holder)
        except Exception:
            pass  # 锁过期自然释放，释放失败不影响正确性


class MemoryGraceStore:
    backend = "memory"

    def __init__(self) -> None:
        self._values: dict[str, tuple[float, dict]] = {}
        self._locks: dict[str, tuple[float, str]] = {}
        self._mutex = threading.Lock()

    def get(self, key: str) -> dict | None:
        now = time.monotonic()
        with self._mutex:
            item = self._values.get(key)
            if item is None:
                return None
            expires_at, payload = item
            if expires_at <= now:
                self._values.pop(key, None)
                return None
            return payload

    def set(self, key: str, payload: dict, ttl_seconds: float) -> None:
        with self._mutex:
            self._values[key] = (
                time.monotonic() + max(0.05, float(ttl_seconds)),
                payload,
            )

    def acquire_lock(self, key: str, ttl_ms: int) -> str | None:
        now = time.monotonic()
        holder = uuid.uuid4().hex
        with self._mutex:
            item = self._locks.get(key)
            if item is not None and item[0] > now:
                return None
            self._locks[key] = (now + max(0.1, ttl_ms / 1000.0), holder)
            return holder

    def release_lock(self, key: str, holder: str) -> None:
        with self._mutex:
            item = self._locks.get(key)
            if item is not None and item[1] == holder:
                self._locks.pop(key, None)


@lru_cache(maxsize=1)
def get_grace_store() -> GraceStore:
    """宽限后端：默认 redis；连不上就启动失败，绝不静默降级。"""
    settings = get_settings()
    if settings.grace_backend == "memory":
        logging.getLogger(__name__).warning(
            "WARNING: in-memory grace backend, single-instance only"
        )
        return MemoryGraceStore()
    if not settings.redis_url:
        raise GraceBackendError(
            "grace backend 'redis' requires IAM_REDIS_URL; refusing to fall back silently. "
            "Set IAM_REDIS_URL, or set IAM_GRACE_BACKEND=memory only for single-instance/demo use."
        )
    store = RedisGraceStore(settings.redis_url)
    try:
        store.ping()
    except Exception as exc:
        raise GraceBackendError(
            f"grace backend 'redis' cannot reach Redis via IAM_REDIS_URL: {exc}. "
            "Set IAM_REDIS_URL, or set IAM_GRACE_BACKEND=memory only for single-instance/demo use."
        ) from exc
    return store


def reset_grace_store() -> None:
    get_grace_store.cache_clear()
