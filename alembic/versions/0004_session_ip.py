"""auth_sessions.ip：题面要求的会话 IP 列，存合法 IP 字面量（IPv4/IPv6 文本，45 字符够用）

Revision ID: 0004_session_ip
Revises: 0003_auth_events
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_session_ip"
down_revision = "0003_auth_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_sessions", sa.Column("ip", sa.String(length=45), nullable=True))


def downgrade() -> None:
    op.drop_column("auth_sessions", "ip")
