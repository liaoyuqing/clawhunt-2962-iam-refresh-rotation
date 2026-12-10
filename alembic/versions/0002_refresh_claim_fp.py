"""refresh_tokens.claim_fp：首次轮换请求的来源指纹（只作审计）

Revision ID: 0002_refresh_claim_fp
Revises: 0001_iam_sessions
Create Date: 2026-12-09
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_refresh_claim_fp"
down_revision = "0001_iam_sessions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("refresh_tokens", sa.Column("claim_fp", sa.String(length=32), nullable=True))


def downgrade() -> None:
    op.drop_column("refresh_tokens", "claim_fp")
