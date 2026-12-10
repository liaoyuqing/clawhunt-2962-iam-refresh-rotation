"""SQLite 兜底建表：跳过 PostgreSQL 专有的正则 CHECK，其余结构与 PG 迁移一致。

只在没有配置 IAM_DATABASE_URL 的裸跑场景（pytest 无环境变量、scripts/demo_flow.py）
使用；生产与带 IAM_TEST_DATABASE_URL 的测试仍然走 Alembic 迁移。
"""
from __future__ import annotations

import sqlalchemy as sa

from .db import Base


def create_all(engine) -> None:
    """按模型建三张表；去掉只有 PostgreSQL 能解析的 CHECK 约束。"""
    metadata = sa.MetaData()
    for table in Base.metadata.sorted_tables:
        table.to_metadata(metadata)
    for table in metadata.tables.values():
        for constraint in list(table.constraints):
            if isinstance(constraint, sa.CheckConstraint):
                table.constraints.discard(constraint)
    metadata.create_all(engine)
