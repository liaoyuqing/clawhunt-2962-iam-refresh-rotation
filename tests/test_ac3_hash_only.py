"""AC3：数据库里只有刷新令牌哈希，没有原文。"""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from sqlalchemy import func, select, text

from app.models import AuthSession, RefreshToken
from app.token_logic import REFRESH_TOKEN_LENGTH, hash_token, token_entropy_bytes
from tests.support import cookie_value, login, refresh


@pytest.mark.skipif(
    not os.environ.get("IAM_TEST_DATABASE_URL"),
    reason="requires PostgreSQL: the detail::text cast is PG-only syntax",
)
def test_ac3_database_stores_only_token_hash(client, db):
    """登录与轮换之后，把每张表的每一列都串成文本，原文串一次都不许出现。"""
    issued = login(client)
    raw = issued.refresh_token
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    db.rollback()
    stored = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == digest)
    )
    assert stored is not None, "按 sha256(原文) 必须能查到那一行"
    assert stored.token_hash == digest

    # 用原文去查 token_hash 必须查不到（库里不可能存原文）
    assert db.scalar(
        select(func.count())
        .select_from(RefreshToken)
        .where(RefreshToken.token_hash == raw)
    ) == 0

    # 全表逐列扫描：任何一列的文本值都不包含原文
    for row in db.execute(text("select * from refresh_tokens")).mappings().all():
        assert raw not in str(dict(row))

    # 事件流水里同样没有原文
    for detail in db.execute(text("select detail::text from auth_events")).scalars().all():
        assert raw not in (detail or "")

    # 轮换出来的新令牌也只存哈希
    rotated = refresh(client, raw)
    assert rotated.status_code == 200, rotated.text
    new_raw = cookie_value(rotated)
    assert new_raw != raw

    db.rollback()
    hashes = set(db.execute(select(RefreshToken.token_hash)).scalars().all())
    assert hash_token(new_raw) in hashes
    assert new_raw not in hashes

    # 轮换之后新写的事件流水里同样不许出现原文（新旧两枚都查一遍）
    db.rollback()
    for detail in db.execute(text("select detail::text from auth_events")).scalars().all():
        assert new_raw not in (detail or "")
        assert raw not in (detail or "")


def test_ac3_refresh_token_is_256bit_random_not_jwt(client, db):
    """刷新令牌是 256 位随机串（43 字符 base64url），不是 JWT。"""
    issued = login(client)
    raw = issued.refresh_token
    assert len(raw) == REFRESH_TOKEN_LENGTH
    assert token_entropy_bytes(raw) == 32, "必须是 32 字节（256 位）随机熵"
    assert raw.count(".") == 0, "刷新令牌不得是 header.payload.signature 形态的 JWT"
    assert all(ch.isalnum() or ch in "-_" for ch in raw)


def _table_names(db) -> list[str]:
    bind = db.get_bind()
    if bind.dialect.name == "postgresql":
        sql = (
            "select table_name from information_schema.tables "
            "where table_schema = current_schema() and table_type = 'BASE TABLE'"
        )
    else:
        sql = "select name from sqlite_master where type = 'table' and name not like 'sqlite_%'"
    return list(db.execute(text(sql)).scalars().all())


def _dump_all_rows(db) -> list[str]:
    """把每张表的每一行序列化成文本（PG 用 to_jsonb，覆盖 json/jsonb/数组列）。"""
    bind = db.get_bind()
    blobs: list[str] = []
    for name in _table_names(db):
        if bind.dialect.name == "postgresql":
            sql = f'select to_jsonb(t)::text from "{name}" as t'
        else:
            sql = f'select * from "{name}"'
        rows = db.execute(text(sql)).all()
        blobs.extend(str(tuple(row)) for row in rows)
    return blobs


def test_ac3_full_schema_scan_after_replay_and_grace(client, db):
    """全库扫描：重放与并发宽限都发生过之后，任何文本列都不得出现令牌原文。"""
    issued = login(client)
    raw = issued.refresh_token

    first = refresh(client, raw)
    assert first.status_code == 200, first.text
    successor = cookie_value(first)

    duplicate = refresh(client, raw)  # 并发宽限路径（10 秒窗口内）
    assert duplicate.status_code == 200, duplicate.text
    assert cookie_value(duplicate) == successor

    used = refresh(client, successor)  # 继任者被使用
    assert used.status_code == 200, used.text
    latest = cookie_value(used)

    replay = refresh(client, raw)  # 继任者已用：立即算重放
    assert replay.status_code == 401, replay.text
    assert raw not in replay.text, "401 响应体不得回显令牌原文"

    db.rollback()
    blobs = _dump_all_rows(db)
    assert len(blobs) >= 5, "扫描集合必须非空（会话 + 令牌 + 事件）"
    for probe in (raw, successor, latest):
        hits = [blob for blob in blobs if probe in blob]
        assert not hits, f"令牌原文出现在库内文本列（前 6 位 {probe[:6]}…）"

    # 会话行按题面原样保存 ip 与 user_agent（不掩码、不摘要）；题面没有指纹列
    session_row = db.get(AuthSession, issued.session_id)
    assert session_row.ip == "198.51.100.10", "题面要求 ip 原样存"
    assert session_row.user_agent == "pytest/1.0"
    assert not hasattr(session_row, "client_fp"), "题面没有 client_fp 列"

    details = db.execute(text("select detail from auth_events")).scalars().all()
    assert details
    for detail in details:
        if isinstance(detail, str):
            detail = json.loads(detail or "{}")
        token_ref = (detail or {}).get("token_ref")
        if token_ref is not None:
            assert token_ref.startswith("hash8:"), token_ref
            assert len(token_ref) == len("hash8:") + 8, token_ref
