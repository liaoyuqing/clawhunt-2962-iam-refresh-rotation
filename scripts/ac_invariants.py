#!/usr/bin/env python3
"""AC1/AC2 不变量离线复算：九格「继任状态 x 距 used_at 秒数」矩阵，只导 app.token_logic。

判定表（grace_seconds = 10）：
  继任未用  0s / 5s / 9.999s  -> CONCURRENT（AC2：同一组新令牌，不吊销）
  继任未用  10.0s / 10.001s / 11s -> REPLAY（AC1：超窗即重放）
  继任已用  0s / 5s / 10.001s -> REPLAY（AC1：继任前进之后，窗口永不生效）
另附三条边界：used_at 在未来（时钟回拨）算重放；恰好 10.0s 落在窗口内（闭区间）；
从未使用（used_at 为空）不由 grace_decision 处理，调用即 ValueError。

末行固定输出：RESULT: PASS cells=9 concurrent=3 replay=6
"""
from __future__ import annotations

import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.token_logic import (  # noqa: E402  (stdlib-only)
    GraceDecision,
    grace_decision,
    utcnow,
)

GRACE = 10.0

CASES = [
    ("successor-unused", 0.0, GraceDecision.CONCURRENT),
    ("successor-unused", 5.0, GraceDecision.CONCURRENT),
    ("successor-unused", 9.999, GraceDecision.CONCURRENT),
    ("successor-unused", 10.0, GraceDecision.CONCURRENT),
    ("successor-unused", 10.001, GraceDecision.REPLAY),
    ("successor-unused", 11.0, GraceDecision.REPLAY),
    ("successor-used", 0.0, GraceDecision.REPLAY),
    ("successor-used", 5.0, GraceDecision.REPLAY),
    ("successor-used", 10.001, GraceDecision.REPLAY),
]


def decide(state: str, seconds: float, now) -> GraceDecision:
    """两个输入都由服务端可得：used_at 来自库，successor_used_at 由 parent_id 派生。"""
    used_at = now - timedelta(seconds=seconds)
    successor_used_at = used_at if state == "successor-used" else None
    return grace_decision(
        used_at=used_at,
        successor_used_at=successor_used_at,
        now=now,
        grace_seconds=GRACE,
    )


def main() -> int:
    now = utcnow()
    concurrent = replay = 0
    failures = 0
    for state, seconds, expected in CASES:
        got = decide(state, seconds, now)
        ok = got is expected
        failures += 0 if ok else 1
        concurrent += got is GraceDecision.CONCURRENT
        replay += got is GraceDecision.REPLAY
        print(f"[{'PASS' if ok else 'FAIL'}] {state:<16} t+{seconds:>7}s -> {got.value}")

    clock_skew = grace_decision(  # used_at 在 now 之后：负差值必须算重放
        used_at=now + timedelta(seconds=5),
        successor_used_at=None,
        now=now,
        grace_seconds=GRACE,
    )
    ok = clock_skew is GraceDecision.REPLAY
    failures += 0 if ok else 1
    print(f"[{'PASS' if ok else 'FAIL'}] used_at-in-future -> {clock_skew.value}")

    unused_rejected = False
    try:
        grace_decision(used_at=None, successor_used_at=None, now=now, grace_seconds=GRACE)
    except ValueError:
        unused_rejected = True
    failures += 0 if unused_rejected else 1
    print(f"[{'PASS' if unused_rejected else 'FAIL'}] used_at=None -> ValueError (走正常轮换)")

    if failures:
        print(f"RESULT: FAIL failed={failures}")
        return 1
    print(f"RESULT: PASS cells={len(CASES)} concurrent={concurrent} replay={replay}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
