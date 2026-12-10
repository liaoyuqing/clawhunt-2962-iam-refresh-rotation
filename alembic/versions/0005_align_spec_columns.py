"""题面列对齐：删除两个自创的指纹列（0002/0003 加的审计列）

Revision ID: 0005_align_spec_columns
Revises: 0004_session_ip
Create Date: 2026-12-10

题面没有指纹列：refresh_tokens.claim_fp 与 auth_sessions.client_fp 是早期版本为审计自创的，
本迁移把它们删掉，保证 head 的两张表与题面逐列一致。题面要求的其余列已在前序迁移就位：
auth_sessions.ip 由 0004 补齐，device_label / user_agent / amr / created_at / last_seen_at /
expires_at / revoked_at / revoke_reason 在 0001；refresh_tokens 的 issued_at / expires_at /
used_at / revoked_at 也都在 0001。
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_align_spec_columns"
down_revision = "0004_session_ip"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """删除题面没有的指纹列；其余列不动。"""
    op.drop_column("auth_sessions", "client_fp")
    op.drop_column("refresh_tokens", "claim_fp")


def downgrade() -> None:
    """回滚只恢复两列（值不恢复），等效于 0004 的 schema。"""
    op.add_column("refresh_tokens", sa.Column("claim_fp", sa.String(length=32), nullable=True))
    op.add_column("auth_sessions", sa.Column("client_fp", sa.String(length=32), nullable=True))
