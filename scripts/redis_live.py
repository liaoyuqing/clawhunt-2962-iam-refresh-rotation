"""连真实 Redis 验证宽限后端的三个原语：SET NX PX 取锁、PX 暂存、LPUSH/BLPOP 就绪通知。

tests/ 在缺 IAM_REDIS_URL 时走 memory 后端，Redis 实现只有「连不上就启动失败」这条被覆盖
（tests/test_grace_backend.py）。本脚本直接对真实 Redis 跑一遍原语，任何一条不符即 FAIL；
AC2 的「10 秒内两个并发请求拿到同一组令牌」由 pytest 在同一个 IAM_REDIS_URL 下覆盖
（tests/test_ac2_concurrent.py，宽限后端自动选 Redis）。

用法（仓库根目录）：
    IAM_REDIS_URL=redis://... python scripts/redis_live.py

连接串只从环境变量读，输出里的 DSN 打码；末行固定 `RESULT: PASS checks=<n>`，
缺环境变量退出码 2，任一断言失败退出码 1。
"""
from __future__ import annotations

import os
import pathlib
import sys
import threading
import time
import uuid
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = os.environ.get("IAM_REDIS_URL", "").strip()
PREFIX = (os.environ.get("IAM_REDIS_KEY_PREFIX") or "iam:") + f"liveprobe:{uuid.uuid4().hex[:8]}:"


def masked(url: str) -> str:
    """口令、主机一律打码，只留方言与库号。"""
    parts = urlsplit(url)
    db = parts.path.lstrip("/") or "0"
    return f"redis://***/{db}"


def main() -> int:
    if not URL:
        print("FAIL: set IAM_REDIS_URL to a reachable Redis")
        return 2

    sys.path.insert(0, str(ROOT))
    import redis

    from app.grace_store import RedisGraceStore, grace_key, lock_key, ready_key

    print(f"REDIS: {masked(URL)}")
    print(f"PREFIX: {PREFIX}")

    client = redis.Redis.from_url(URL, decode_responses=True, socket_timeout=10)
    store = RedisGraceStore(URL)

    failures: list[str] = []
    cases = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal cases
        cases += 1
        state = "PASS" if ok else "FAIL"
        print(f"[{state}] {name}" + (f" — {detail}" if detail else ""))
        if not ok:
            failures.append(name)

    try:
        check("PING", bool(client.ping()), "True")
        info = client.info("server")
        version = str(info.get("redis_version", ""))
        print(f"SERVER: redis_version={version}")
        check("server is Redis 7.x", version.startswith("7."), version)

        # 1) SET NX PX 取锁：只有一个赢家，锁带 TTL，释放只认 holder。
        lock = lock_key(PREFIX, "tokenhash")
        holder = store.acquire_lock(lock, 3000)
        check("acquire_lock returns a holder (SET NX)", bool(holder), str(holder)[:8])
        check("second acquire on the same lock fails (NX)", store.acquire_lock(lock, 3000) is None)
        pttl = client.pttl(lock)
        check("lock carries a PX ttl", 0 < pttl <= 3000, f"pttl={pttl}")
        store.release_lock(lock, "not-the-holder")
        check("release with a foreign holder is a no-op", client.exists(lock) == 1)
        store.release_lock(lock, holder)
        check("release with the holder deletes the lock", client.exists(lock) == 0)
        check("lock is acquirable again after release", store.acquire_lock(lock, 3000) is not None)
        client.delete(lock)

        # 2) PX 暂存那组新令牌，10 秒后自然过期。
        key = grace_key(PREFIX, "tokenhash")
        payload = {"access_token": "a", "refresh_token": "r", "family_id": "f"}
        store.set(key, payload, 10)
        check("get returns the stored payload", store.get(key) == payload, str(payload))
        pttl = client.pttl(key)
        check("payload carries a PX ttl", 0 < pttl <= 10000, f"pttl={pttl}")
        short = grace_key(PREFIX, "expiring")
        store.set(short, {"x": 1}, 1)
        time.sleep(1.3)
        check("expired payload reads as None", store.get(short) is None)

        # 2b) 就绪频道自带 TTL：没人消费时也会随窗口过期，不会堆成永久信号键。
        probe = grace_key(PREFIX, "probe")
        store.set(probe, {"ok": 1}, 10)
        probe_ttl = client.ttl(ready_key(probe))
        check("ready channel carries a ttl (no signal key pile-up)", 0 < probe_ttl <= 11,
              f"ttl={probe_ttl}")

        # 3) LPUSH/BLPOP 就绪通知：等待方阻塞到写入方 LPUSH，不是定间隔轮询。
        #    （BLPOP 是弹出语义：等待方醒来时信号键已被消费，所以上面用没有消费者的键查 TTL。）
        waited_key = grace_key(PREFIX, "waiting")
        seen: list = []
        started = time.monotonic()

        def waiter() -> None:
            seen.append((store.wait(waited_key, 10.0), time.monotonic()))

        thread = threading.Thread(target=waiter)
        thread.start()
        time.sleep(0.4)
        check("wait blocks until the result exists", seen == [], "no result after 0.4s")
        store.set(waited_key, {"ok": True}, 10)
        thread.join(timeout=15)
        elapsed = (seen[0][1] - started) if seen else 99.0
        check("BLPOP wakes the waiter", bool(seen) and seen[0][0] == {"ok": True}, f"elapsed={elapsed:.2f}s")
        check("wakeup is a notification, not a poll interval", 0.4 <= elapsed < 3.0,
              f"elapsed={elapsed:.2f}s")
        check("BLPOP consumed the ready signal", client.exists(ready_key(waited_key)) == 0)

        absent = grace_key(PREFIX, "absent")
        t0 = time.monotonic()
        store.wait(absent, 1.0)
        check("wait on an absent key returns after the timeout",
              1.0 <= time.monotonic() - t0 < 6.0, f"elapsed={time.monotonic() - t0:.2f}s")
    finally:
        keys = list(client.scan_iter(match=f"{PREFIX}*", count=500))
        if keys:
            client.delete(*keys)
        print(f"KEYS_LEFT: {len(list(client.scan_iter(match=f'{PREFIX}*', count=500)))}")

    print(f"RESULT: {'PASS' if not failures else 'FAIL'} checks={cases}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())