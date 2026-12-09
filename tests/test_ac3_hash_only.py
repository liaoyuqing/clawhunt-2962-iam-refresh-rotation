"""AC3：数据库里只有刷新令牌哈希，没有原文。"""
from __future__ import annotations

import hashlib
import os

import pytest

from sqlalchemy import func, select, text

from app.models import RefreshToken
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
