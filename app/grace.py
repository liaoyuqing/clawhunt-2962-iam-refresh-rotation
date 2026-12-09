"""10 秒并发宽限的缓存层。

生产用 Redis（`SET NX PX` 取轮换锁 + `SET EX 10` 暂存那组新令牌）；
没有配置 Redis 时退化为进程内内存实现，语义一致但只在单进程内生效（README 已注明边界）。
"""

from __future__ import annotations

import json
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


def grace_key(prefix: str, token_hash: str) -> str:
    return f"{prefix}refresh:grace:{token_hash}"


def lock_key(prefix: str, token_hash: str) -> str:
    return f"{prefix}refresh:lock:{token_hash}"


class GraceStore(Protocol):
    backend: str

    def get(self, key: str) -> dict | None: ...

    def set(self, key: str, payload: dict, ttl_seconds: int) -> None: ...

    def acquire_lock(self, key: str, ttl_ms: int) -> str | None: ...

    def release_lock(self, key: str, holder: str) -> None: ...


class RedisGraceStore:
    backend = "redis"

    def __init__(self, url: str) -> None:
        import redis  # 延迟导入：离线逻辑与 verify_offline 不需要 redis 包

        self._client = redis.Redis.from_url(
            url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2
        )

    def get(self, key: str) -> dict | None:
        raw = self._client.get(key)
        if raw is None:
            return None
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def set(self, key: str, payload: dict, ttl_seconds: int) -> None:
        self._client.set(key, json.dumps(payload, ensure_ascii=False), ex=max(1, int(ttl_seconds)))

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

    def set(self, key: str, payload: dict, ttl_seconds: int) -> None:
        with self._mutex:
            self._values[key] = (time.monotonic() + max(1, int(ttl_seconds)), payload)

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
    settings = get_settings()
    if settings.redis_url:
        return RedisGraceStore(settings.redis_url)
    return MemoryGraceStore()


def reset_grace_store() -> None:
    get_grace_store.cache_clear()
