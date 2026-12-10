"""测试夹具：有 IAM_TEST_DATABASE_URL 时用 PostgreSQL（独立 schema + Alembic 迁移）；
没有时自动降级到临时文件 SQLite（裸跑也能 EXIT 0），依赖 PG 特性的用例自动 skip。

连接串只从环境变量读（IAM_TEST_DATABASE_URL / IAM_REDIS_URL），仓库里不写任何库地址或口令。
"""
from __future__ import annotations

import os
import pathlib
import secrets
import shutil
import tempfile
import uuid

import pytest

RUN_ID = uuid.uuid4().hex[:8]
SCHEMA = f"iam2962_t_{RUN_ID}"
ROOT = pathlib.Path(__file__).resolve().parents[1]

BASE_URL = os.environ.get("IAM_TEST_DATABASE_URL", "").strip()
LITE = not BASE_URL
LITE_DIR: pathlib.Path | None = None


def _with_search_path(url: str, schema: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query))
    query["options"] = f"-csearch_path={schema}"
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _libpq_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _shared_env() -> None:
    os.environ.setdefault("IAM_ACCESS_TOKEN_SECRET", secrets.token_hex(32))
    os.environ["IAM_REDIS_KEY_PREFIX"] = f"iam2962:t{RUN_ID}:"
    if not os.environ.get("IAM_REDIS_URL"):
        # 没有 Redis 的裸跑/单实例场景才允许内存宽限；默认 redis 的行为由安全用例单独覆盖。
        os.environ.setdefault("IAM_GRACE_BACKEND", "memory")


if BASE_URL:
    os.environ["IAM_DATABASE_URL"] = _with_search_path(BASE_URL, SCHEMA)
    _shared_env()
else:
    LITE_DIR = pathlib.Path(tempfile.mkdtemp(prefix="iam2962_lite_"))
    os.environ["IAM_DATABASE_URL"] = f"sqlite+pysqlite:///{(LITE_DIR / 'iam_lite.db').as_posix()}"
    _shared_env()


def pytest_configure(config):
    if LITE:
        print(
            "\n[conftest] IAM_TEST_DATABASE_URL is not set: falling back to a temporary SQLite "
            "database; PostgreSQL-only tests are skipped (set it to run every case).\n",
            flush=True,
        )


@pytest.fixture(scope="session", autouse=True)
def migrated_database():
    """PG：建独立 schema → Alembic 迁移 → 结束 DROP；SQLite：按模型建表 → 结束删目录。"""
    if LITE:
        from app import models  # noqa: F401  # 先导入模型，确保三张表都登记进 Base.metadata
        from app.db import get_engine
        from app.lite import create_all

        create_all(get_engine())
        yield
        get_engine().dispose()
        if LITE_DIR is not None:
            shutil.rmtree(LITE_DIR, ignore_errors=True)
        return

    import psycopg

    with psycopg.connect(_libpq_url(BASE_URL), connect_timeout=10) as conn:
        conn.execute(f'CREATE SCHEMA "{SCHEMA}"')
        conn.commit()

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", os.environ["IAM_DATABASE_URL"].replace("%", "%%"))
    command.upgrade(cfg, "head")

    yield

    from app.db import get_engine

    try:
        get_engine().dispose()
    except Exception:
        pass
    with psycopg.connect(_libpq_url(BASE_URL), connect_timeout=10) as conn:
        conn.execute(f'DROP SCHEMA "{SCHEMA}" CASCADE')
        conn.commit()


@pytest.fixture(scope="session")
def fastapi_app():
    from app.db import reset_engine_cache

    reset_engine_cache()
    from app.main import app

    return app


@pytest.fixture()
def client(fastapi_app):
    from fastapi.testclient import TestClient

    with TestClient(fastapi_app) as test_client:
        yield test_client


@pytest.fixture()
def db():
    from app.db import get_sessionmaker

    session = get_sessionmaker()()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture(scope="session")
def redis_url():
    return os.environ.get("IAM_REDIS_URL") or None


@pytest.fixture(scope="session", autouse=True)
def cleanup_redis_keys(redis_url):
    yield
    if not redis_url:
        return
    import redis

    client = redis.Redis.from_url(redis_url, decode_responses=True, socket_timeout=2)
    keys = list(client.scan_iter(match=f"iam2962:t{RUN_ID}:*", count=500))
    if keys:
        client.delete(*keys)
