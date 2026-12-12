"""宽限存储的就绪通知：put 唤醒 waiter，不靠定间隔轮询。"""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from app.grace_store import MemoryGraceStore, RedisGraceStore, ready_key


def test_memory_wait_blocks_until_put() -> None:
    """wait 在 put 之前不返回；put 之后 50ms 内拿到同一份结果。"""
    store = MemoryGraceStore()
    got: list[dict | None] = []
    returned_at = [0.0]

    def waiter() -> None:
        got.append(store.wait("key-a", 2.0))
        returned_at[0] = time.monotonic()

    thread = threading.Thread(target=waiter)
    thread.start()
    time.sleep(0.15)  # 轮询实现会在这里就返回 None，阻塞实现必须还挂着
    assert got == [], "wait() returned before the result existed"
    payload = {"refresh_token": "rt-1"}
    put_at = time.monotonic()
    store.set("key-a", payload, 10.0)
    thread.join(timeout=2.0)
    assert got == [payload]
    assert returned_at[0] - put_at < 0.05, returned_at[0] - put_at


def test_memory_wait_times_out_without_value() -> None:
    """没人写入时等到上限就返回 None，并把 Event 从字典里摘掉。"""
    store = MemoryGraceStore()
    started = time.monotonic()
    assert store.wait("key-b", 0.15) is None
    elapsed = time.monotonic() - started
    assert elapsed >= 0.1, elapsed
    assert "key-b" not in store._ready  # noqa: SLF001 - 断言条目不会随 key 泄漏


class _StubRedis:
    """只实现 wait/set 用到的那几个命令，避免为了一个用例引入 fakeredis 之类的第三方包。"""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.ready: list[str] = []
        self.expires: dict[str, int] = {}

    def get(self, key: str) -> str | None:
        return self.values.get(key)

    def setex(self, key: str, ttl: int, value: str) -> None:
        self.values[key] = value
        self.expires[key] = int(ttl)

    def pipeline(self):
        stub = self

        class _Pipe:
            def rpush(self, key: str, value: str):
                stub.ready.append(key)
                return self

            def expire(self, key: str, seconds: int):
                stub.expires[key] = int(seconds)
                return self

            def execute(self):
                return [True]

        return _Pipe()

    def blpop(self, keys: list[str], timeout: int):
        for index, key in enumerate(self.ready):
            if key in keys:
                self.ready.pop(index)
                return (key, "1")
        return None


def test_redis_wait_wakes_on_ready_signal() -> None:
    """redis 后端：set 会 LPUSH 就绪信号并设 TTL，wait 用 BLPOP 醒来后读结果。"""
    store = object.__new__(RedisGraceStore)
    store.backend = "redis"
    store._client = _StubRedis()  # noqa: SLF001 - 用桩替身隔离网络

    key = "prefix:grace:abc"
    assert store.wait(key, 0) is None  # 空缓存：BLPOP 立刻超时，get 仍为空
    store.set(key, {"refresh_token": "rt-2"}, 10)
    assert store._client.expires[ready_key(key)] == 11
    assert store.wait(key, 1) == {"refresh_token": "rt-2"}

def test_service_wait_for_grace_has_no_sleep() -> None:
    """回归锁：服务层等宽限结果必须走 store.wait，不得再出现 time.sleep 轮询。"""
    source = Path(__file__).resolve().parents[1] / "app" / "service.py"
    text = source.read_text(encoding="utf-8")
    assert "sleep(" not in text
    assert "store.wait(key, timeout_seconds)" in text
