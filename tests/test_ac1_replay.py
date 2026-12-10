"""AC1：已用过的刷新令牌再次提交返回 401，同 family 其他令牌全部失效。"""
from __future__ import annotations

import time

from sqlalchemy import select

from app.config import reset_settings_cache
from app.models import AuthEvent, AuthSession, RefreshToken
from app.token_logic import hash_token
from tests.support import access_token, cookie_value, login, refresh


def _family_rows(db, family_id):
    db.rollback()
    return list(
        db.scalars(
            select(RefreshToken)
            .where(RefreshToken.family_id == family_id)
            .order_by(RefreshToken.issued_at)
        )
    )


def test_ac1_replayed_refresh_token_returns_401_and_revokes_family(client, db, monkeypatch):
    """把宽限窗口压到 1 秒（等价于 10 秒窗口已过期），重放旧令牌必须 401 并吊销全家。"""
    monkeypatch.setenv("IAM_REFRESH_GRACE_SECONDS", "1")
    reset_settings_cache()
    try:
        issued = login(client)
        first = refresh(client, issued.refresh_token)
        assert first.status_code == 200, first.text
        rotated_token = cookie_value(first)
        assert rotated_token != issued.refresh_token

        time.sleep(1.3)  # 超过宽限窗口

        replay = refresh(client, issued.refresh_token)
        assert replay.status_code == 401, replay.text
        body = replay.json()
        assert body["error"] == "refresh_reuse_detected"
        assert body["family_revoked"] is True

        family_id = _family_of(db, issued.refresh_token)
        rows = _family_rows(db, family_id)
        assert len(rows) == 2
        assert all(row.revoked_at is not None for row in rows), [str(r.revoked_at) for r in rows]

        db.rollback()
        session_row = db.get(AuthSession, issued.session_id)
        assert session_row.revoked_at is not None, "replay 必须同时吊销会话"
        assert session_row.revoke_reason == "refresh_reuse_detected"

        sibling = refresh(client, rotated_token)
        assert sibling.status_code == 401, sibling.text

        db.rollback()
        events = list(
            db.scalars(
                select(AuthEvent).where(
                    AuthEvent.event_type == "refresh_reuse_detected",
                    AuthEvent.session_id == issued.session_id,
                )
            )
        )
        assert len(events) == 1
        assert events[0].detail["family_id"] == str(family_id)
        assert issued.refresh_token not in str(events[0].detail), "事件明细里不得出现令牌原文"
    finally:
        monkeypatch.undo()
        reset_settings_cache()


def _family_of(db, raw_token):
    db.rollback()
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_token))
    )
    assert row is not None
    return row.family_id


def test_ac1_duplicate_within_grace_window_returns_same_tokens(client, db):
    """同一条刷新令牌在 10 秒内重复提交：返回同一组新令牌，不判重放、不吊销。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    second = refresh(client, issued.refresh_token)
    assert first.status_code == second.status_code == 200
    assert access_token(first) == access_token(second), "宽限内两次刷新必须回同一枚访问令牌"
    assert cookie_value(first) == cookie_value(second)

    family_id = _family_of(db, issued.refresh_token)
    rows = _family_rows(db, family_id)
    assert len(rows) == 2, "宽限期内重复请求只能产生一枚新令牌"
    assert rows[0].used_at is not None
    assert rows[0].rotated_at is not None, "抢占成功必须记下 rotated_at"
    assert rows[1].parent_id == rows[0].id, "继任行必须用 parent_id 指向旧令牌"
    assert db.scalar(
        select(RefreshToken.used_at).where(RefreshToken.parent_id == rows[0].id)
    ) is None, "继任令牌尚未使用，才允许并发宽限（该状态由 parent_id 实时派生）"
    assert rows[0].revoked_at is None and rows[1].revoked_at is None

    db.rollback()
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is None


def test_successor_derived_by_parent_id(client, db):
    """轮换成功后新行 parent_id 必须指向旧行 id，宽限靠它定位继任。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200, first.text
    successor_raw = cookie_value(first)

    db.rollback()
    old = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_token(issued.refresh_token)
        )
    )
    new = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(successor_raw))
    )
    assert old is not None and new is not None
    assert old.used_at is not None and old.rotated_at is not None
    assert new.parent_id == old.id, "继任行必须用 parent_id 指向旧令牌"
    assert not hasattr(old, "rotated_to"), "表里不应再保留 rotated_to 列"


def test_ac1_replay_after_successor_used_is_rejected_within_grace_window(client, db):
    """继任令牌一旦被使用，旧令牌的提交立刻算重放——哪怕仍在 10 秒宽限内。"""
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200, first.text
    successor = cookie_value(first)

    second = refresh(client, successor)
    assert second.status_code == 200, second.text
    latest = cookie_value(second)
    assert latest not in {issued.refresh_token, successor}

    db.rollback()
    old = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_token(issued.refresh_token)
        )
    )
    assert old is not None
    assert old.rotated_at is not None
    assert db.scalar(
        select(RefreshToken.used_at).where(RefreshToken.parent_id == old.id)
    ) is not None, "继任令牌被使用后，经 parent_id 派生即可判定重放"

    replay = refresh(client, issued.refresh_token)  # 与第二次刷新几乎同时，远小于 10 秒
    assert replay.status_code == 401, replay.text
    body = replay.json()
    assert body["error"] == "refresh_reuse_detected"
    assert body["family_revoked"] is True
    assert issued.refresh_token not in replay.text, "401 响应体不得回显提交的令牌原文"

    db.rollback()
    family = _family_rows(db, old.family_id)
    assert len(family) == 3
    assert all(row.revoked_at is not None for row in family)
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None
    assert session_row.revoke_reason == "refresh_reuse_detected"

    sibling = refresh(client, latest)
    assert sibling.status_code == 401, sibling.text


def test_replay_writes_reuse_detected_event(client, db, monkeypatch):
    """重放 401 后 auth_events 恰有一行 refresh_reuse_detected，且 detail 不含原文。"""
    _assert_replay_event(client, db, monkeypatch)


def test_ac1_sequential_replay_after_normal_refresh_is_401(client, db):
    """顺序重放：先正常刷新一次，再拿旧令牌立即复用——仍在 10 秒内也必须 401 并吊销全家。

    这与并发宽限是两件事：宽限只覆盖「继任令牌尚未被使用」的并发重复，一旦继任
    令牌被使用（正常刷新前进了一步），旧令牌的任何提交都按重放处理（AC1）。
    """
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200, first.text
    successor = cookie_value(first)

    forward = refresh(client, successor)  # 合法用户正常前进
    assert forward.status_code == 200, forward.text
    latest = cookie_value(forward)

    stolen = refresh(client, issued.refresh_token)  # 旧令牌被窃后立即复用，距首次刷新约 0 秒
    assert stolen.status_code == 401, stolen.text
    body = stolen.json()
    assert body["error"] == "refresh_reuse_detected"
    assert body["family_revoked"] is True
    assert issued.refresh_token not in stolen.text

    db.rollback()
    family_id = _family_of(db, issued.refresh_token)
    family = _family_rows(db, family_id)
    assert len(family) == 3, "三次提交只应签发两枚新令牌（含被重放拒掉的那次）"
    assert all(row.revoked_at is not None for row in family), "重放必须吊销整条 family"
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.revoked_at is not None
    assert session_row.revoke_reason == "refresh_reuse_detected"

    assert refresh(client, latest).status_code == 401, "重放之后最新一枚也必须失效"


def test_replay_writes_exactly_one_event(client, db, monkeypatch):
    """顺序重放后 auth_events 里恰有一行 refresh_reuse_detected（事件独占性）。

    不变量：每一次重放判定只落一条事件，宽限命中不落重放事件；这里把「挪走库里
    已有事件」当成一个独立场景，而不是复用窗口外重放那条用例的状态。
    """
    issued = login(client)
    first = refresh(client, issued.refresh_token)
    assert first.status_code == 200, first.text
    forward = refresh(client, cookie_value(first))
    assert forward.status_code == 200, forward.text

    replay = refresh(client, issued.refresh_token)
    assert replay.status_code == 401, replay.text
    assert replay.json()["error"] == "refresh_reuse_detected"

    db.rollback()
    events = list(
        db.scalars(
            select(AuthEvent).where(
                AuthEvent.event_type == "refresh_reuse_detected",
                AuthEvent.session_id == issued.session_id,
            )
        )
    )
    assert len(events) == 1, f"一次重放只落一条事件，实际 {len(events)} 条"
    detail = events[0].detail or {}
    assert set(detail) <= {"token_ref", "token_id", "family_id", "reason"}
    assert issued.refresh_token not in str(detail), "事件 detail 不得含令牌原文"
    assert events[0].family_id is not None, "重放事件必须带 family_id 便于按 family 检索"
    assert detail.get("reason"), "重放事件必须写 reason"


def _assert_replay_event(client, db, monkeypatch):
    """辅助：窗口外重放后 audit 事件恰一行，detail 只有 hash8 与 id。"""
    monkeypatch.setenv("IAM_REFRESH_GRACE_SECONDS", "1")
    reset_settings_cache()
    try:
        issued = login(client)
        first = refresh(client, issued.refresh_token)
        assert first.status_code == 200, first.text
        time.sleep(1.3)

        replay = refresh(client, issued.refresh_token)
        assert replay.status_code == 401, replay.text
        assert replay.json()["error"] == "refresh_reuse_detected"
        assert replay.json()["family_revoked"] is True

        db.rollback()
        events = list(
            db.scalars(
                select(AuthEvent).where(
                    AuthEvent.event_type == "refresh_reuse_detected",
                    AuthEvent.session_id == issued.session_id,
                )
            )
        )
        assert len(events) == 1, [event.event_type for event in events]
        event = events[0]
        assert event.event_type == "refresh_reuse_detected"
        assert event.detail["token_ref"].startswith("hash8:")
        assert event.detail["family_id"] == str(_family_of(db, issued.refresh_token))
        assert issued.refresh_token not in str(event.detail)
        assert issued.refresh_token not in replay.text
    finally:
        monkeypatch.undo()
        reset_settings_cache()
