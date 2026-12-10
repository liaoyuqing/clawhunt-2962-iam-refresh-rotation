"""auth_events 审计表 + auth_sessions.client_fp（会话不存 IP 原文）

Revision ID: 0003_auth_events
Revises: 0002_refresh_claim_fp
Create Date: 2026-12-10
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_auth_events"
down_revision = "0002_refresh_claim_fp"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "auth_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=True),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("session_id", sa.Uuid(), nullable=True),
        sa.Column("family_id", sa.Uuid(), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column(
            "detail",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_auth_events_session", "auth_events", ["session_id", "created_at"])
    op.create_index("ix_auth_events_type", "auth_events", ["event_type", "created_at"])
    op.add_column("auth_sessions", sa.Column("client_fp", sa.String(length=32), nullable=True))


def downgrade() -> None:
    op.drop_column("auth_sessions", "client_fp")
    op.drop_index("ix_auth_events_type", table_name="auth_events")
    op.drop_index("ix_auth_events_session", table_name="auth_events")
    op.drop_table("auth_events")