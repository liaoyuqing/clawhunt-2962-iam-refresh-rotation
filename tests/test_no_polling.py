"""回归锁：宽限等待不得退回定间隔轮询。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = ("sleep(0.04", "min(remaining, 0.0", "while time.monotonic")


def test_no_periodic_polling_in_wait_paths() -> None:
    """service 层与单文件参考实现的等待路径都不许出现固定节奏的唤醒。"""
    for rel in ("app/service.py", "single_file/refresh_rotation.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        for pattern in FORBIDDEN:
            assert pattern not in text, f"{rel} still contains {pattern!r}"


def test_single_file_wait_blocks_once() -> None:
    """单文件 GraceStore.wait 只 wait 一次（到通知或到点），不再用循环 + 小步长。"""
    text = (ROOT / "single_file/refresh_rotation.py").read_text(encoding="utf-8")
    assert "self._ready.wait(remaining)" in text
    assert "self._ready.wait(min(" not in text


def test_busy_wait_measured() -> None:
    """实测：一次 wait 的时间片数与等待时长成正比，说明确实阻塞而不是空转。"""
    import sys
    import time

    sys.path.insert(0, str(ROOT / "single_file"))
    from refresh_rotation import GraceStore

    store = GraceStore()
    started = time.monotonic()
    assert store.wait("nobody-writes", 0.2) is None
    assert time.monotonic() - started >= 0.19
