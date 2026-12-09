"""测试夹具：每次运行建一个独立 schema，跑 Alembic 迁移，结束后整库清理。

连接串只从环境变量读（IAM_TEST_DATABASE_URL / IAM_REDIS_URL），仓库里不写任何库地址或口令。
"""
from __future__ import annotations

import os
import pathlib
import secrets
import uuid

import pytest

RUN_ID = uuid.uuid4().hex[:8]
SCHEMA = f"iam2962_t_{RUN_ID}"
ROOT = pathlib.Path(__file__).resolve().parents[1]

BASE_URL = os.environ.get("IAM_TEST_DATABASE_URL", "").strip()


def _with_search_path(url: str, schema: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query))
    query["options"] = f"-csearch_path={schema}"
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _libpq_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


if BASE_URL:
    os.environ["IAM_DATABASE_URL"] = _with_search_path(BASE_URL, SCHEMA)
    os.environ.setdefault("IAM_ACCESS_TOKEN_SECRET", secrets.token_hex(32))
    os.environ["IAM_ENABLE_DEV_LOGIN"] = "1"
    os.environ["IAM_REDIS_KEY_PREFIX"] = f"iam2962:t{RUN_ID}:"


def pytest_configure(config):
    if not BASE_URL:
        raise pytest.UsageError(
            "IAM_TEST_DATABASE_URL is required: point it at a PostgreSQL 16 test database, "
            "e.g. postgresql+psycopg://<user>:<password>@<host>:<port>/<database>"
        )


@pytest.fixture(scope="session", autouse=True)
def migrated_database():
    """建独立 schema → Alembic 迁移 → 测试结束后 DROP SCHEMA CASCADE。"""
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
