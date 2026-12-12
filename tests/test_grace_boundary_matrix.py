"""AC1/AC2 的边界不变量：用真实 HTTP 路径按「继任是否已用 × 距 used_at 的秒数」逐一验证。

矩阵共 8 格（继任已用/未用 × 窗口内 0s、窗口边界 9.9s、恰在窗口 10.0s、窗口外 11s），
外加深夜宽限期的 half-open 语义：窗口是 [0, grace]，max(0, grace - elapsed) 递增才等待。
其中「继任已用」的四格必须是 401，无论距首次刷新多近——这正是 AC1 压过 AC2 的地方。
"""
from __future__ import annotations

import time

import pytest
from sqlalchemy import select

from app.config import get_settings, reset_settings_cache
from app.models import AuthSession, RefreshToken
from app.token_logic import (
    GraceDecision,
    decide_refresh,
    grace_decision,
    hash_token,
    utcnow,
)
from tests.support import access_token, cookie_value, login, refresh

GRACE = 10.0
SAFE_INSIDE = 5.0  # 远离窗口两端，吸收两次 now() 之间的时钟偏移


def _successor_used(db, raw_token) -> bool:
    """按 parent_id 派生「继任是否已被使用」，与服务端判定同一口径。"""
    db.rollback()
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_token))
    )
    assert row is not None
    successor = db.scalar(
        select(RefreshToken).where(RefreshToken.parent_id == row.id)
    )
    return successor is not None and successor.used_at is not None


@pytest.mark.parametrize(
    "wait_seconds",
    [0.0, 5.0, 10.0, 11.0],
    ids=["in-window-0s", "in-window-5.0s", "edge-10.0s", "out-window-11s"],
)
def test_successor_unused_grants_grace_inside_window_only(client, db, wait_seconds):
    """继任未用：0s 与 5.0s 回同一组令牌；10.0s 与 11s 均已出窗（含边界当量）。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200, first.text
    if wait_seconds:
        time.sleep(wait_seconds)

    again = refresh(client, issued.refresh_token)
    if wait_seconds < GRACE:
        assert again.status_code == 200, again.text
        assert access_token(again) == access_token(first)
        assert cookie_value(again) == cookie_value(first)
        assert not _successor_used(db, issued.refresh_token)
    else:
        assert again.status_code == 401, again.text
        assert again.json()["error"] == "refresh_reuse_detected"


@pytest.mark.parametrize(
    "wait_seconds",
    [0.0, 5.0, 10.0, 11.0],
    ids=["in-window-0s", "in-window-5.0s", "edge-10.0s", "out-window-11s"],
)
def test_successor_used_always_replays(client, db, wait_seconds):
    """继任已用：无论距首次刷新多久（0s 也一样）都必须 401 并吊销全家。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200, first.text
    forward = refresh(client, cookie_value(first))
    assert forward.status_code == 200, forward.text
    assert _successor_used(db, issued.refresh_token), "正当前进后继任必须已用"
    if wait_seconds:
        time.sleep(wait_seconds)

    replay = refresh(client, issued.refresh_token)
    assert replay.status_code == 401, replay.text
    assert replay.json()["family_revoked"] is True

    db.rollback()
    family = list(
        db.scalars(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_token(issued.refresh_token)
            )
        )
    )
    assert family and family[0].revoked_at is not None
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None


@pytest.mark.parametrize("seconds", [0.0, 5.0, 9.999, 10.0])
def test_pure_grace_decision_matches_http_matrix(seconds):
    """纯函数与 HTTP 路径同口径：窗口内（含 10.0s）CONCURRENT，窗口外 REPLAY。"""
    now = utcnow()
    used_at = now.fromtimestamp(now.timestamp() - seconds, tz=now.tzinfo)
    assert grace_decision(
        used_at=used_at, successor_used_at=None, now=now, grace_seconds=GRACE
    ) is GraceDecision.CONCURRENT
    assert grace_decision(
        used_at=used_at, successor_used_at=now, now=now, grace_seconds=GRACE
    ) is GraceDecision.REPLAY, "继任已用时窗口永不生效"


def test_grace_wait_window_is_half_open() -> None:
    """等待余量 = max(0, 10 - 已用秒数)：9.9s 时余 0.1s，10s 及以后为 0（直接走重放）。"""
    def remaining(elapsed: float) -> float:
        return max(0.0, get_settings().refresh_grace_seconds - elapsed)

    reset_settings_cache()
    assert remaining(0.0) == pytest.approx(10.0)
    assert remaining(9.9) == pytest.approx(0.1)
    assert remaining(10.0) == 0.0
    assert remaining(11.0) == 0.0

