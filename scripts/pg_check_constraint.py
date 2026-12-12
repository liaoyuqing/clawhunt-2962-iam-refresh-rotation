"""在真实 PostgreSQL 上验证迁移里的 SHA-256 CHECK：非法 token_hash 必须被数据库拒绝。

迁移 0001 建的 CHECK 是 PG 专有正则（`token_hash ~ '^[0-9a-f]{64}$'`）；SQLite 兜底建表
（app/lite.py）会把这条约束去掉，所以它只在 PostgreSQL 上成立，也必须在 PostgreSQL 上
被验证。本脚本自建独立 schema → `alembic upgrade head` → 逐条试插，结束后 DROP schema；
连接串只从环境变量 IAM_TEST_DATABASE_URL 读，输出里的 DSN 一律打码。

用法（仓库根目录）：
    IAM_TEST_DATABASE_URL=postgresql+psycopg://... python scripts/pg_check_constraint.py

末行固定 `RESULT: PASS cases=<n>`；任一断言失败退出码 1，缺环境变量退出码 2。
"""
from __future__ import annotations

import os
import pathlib
import sys
import uuid
from urllib.parse import urlsplit, urlunsplit

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = f"pgchk_{uuid.uuid4().hex[:8]}"
BASE_URL = os.environ.get("IAM_TEST_DATABASE_URL", "").strip()
CONSTRAINT = "ck_refresh_tokens_hash_sha256_hex"

# 合法值：64 位小写十六进制（= 32 字节 SHA-256 摘要）。
VALID_HASH = "0123456789abcdef" * 4

# 非法值：都不是「64 位小写十六进制」。第三列是预期的拒绝方式：
#   check  = 被 CHECK 正则挡住（本单关心的那条约束）
#   length = 被列宽 varchar(64) 挡住（66 位先撞长度，撞不到 CHECK）
INVALID_HASHES = [
    ("plain text", "not-a-sha256-hash", "check"),
    ("62 hex chars", "a" * 62, "check"),
    ("66 hex chars", "a" * 66, "length"),
    ("uppercase hex", "A" * 64, "check"),
    ("non-hex characters", "g" * 64, "check"),
    ("empty string", "", "check"),
]


def masked(url: str) -> str:
    """只保留方言/端口，用户、口令、主机、库名全部打码。"""
    parts = urlsplit(url)
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://***@***{port}/***"


def with_search_path(url: str, schema: str) -> str:
    """把 schema 塞进 libpq 的 options；schema 名是脚本生成的 ASCII 标识符，不需要转义。"""
    query = f"options=-csearch_path={schema}"
    parts = urlsplit(url)
    merged = f"{parts.query}&{query}" if parts.query else query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, merged, parts.fragment))


def libpq_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def libpq_url_for_schema(schema: str) -> str:
    """psycopg 的 URI 解析器要求值里不能再出现 '='，所以把 -csearch_path= 的等号转义。"""
    base, _, _ = libpq_url(BASE_URL).partition("?")
    return f"{base}?options=-csearch_path%3D{schema}"


def main() -> int:
    if not BASE_URL:
        print("FAIL: set IAM_TEST_DATABASE_URL to a PostgreSQL 16 database")
        return 2

    sys.path.insert(0, str(ROOT))
    import psycopg
    from sqlalchemy import create_engine, text

    url = with_search_path(BASE_URL, SCHEMA)
    print(f"DSN: {masked(BASE_URL)}")
    print(f"SCHEMA: {SCHEMA}")

    # 独立 schema：不碰库里已有的表，结束后 DROP CASCADE。
    with psycopg.connect(libpq_url(BASE_URL), connect_timeout=15) as conn:
        conn.execute(f'CREATE SCHEMA "{SCHEMA}"')
        conn.commit()

    failures: list[str] = []
    cases = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal cases
        cases += 1
        state = "PASS" if ok else "FAIL"
        print(f"[{state}] {name}" + (f" — {detail}" if detail else ""))
        if not ok:
            failures.append(name)

    try:
        from alembic import command
        from alembic.config import Config

        os.environ["IAM_DATABASE_URL"] = url  # alembic/env.py 优先读这个变量
        cfg = Config(str(ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(ROOT / "alembic"))
        command.upgrade(cfg, "head")

        engine = create_engine(url)
        with engine.connect() as conn:
            version = conn.execute(text("select version()")).scalar() or ""
            head = conn.execute(text("select version_num from alembic_version")).scalar()
            print(f"PG: {version.split(' on ')[0]}")
            print(f"ALEMBIC: {head}")
            check("server is PostgreSQL", version.startswith("PostgreSQL"))
            check("migrated to head 0005_align_spec_columns",
                  str(head) == "0005_align_spec_columns", str(head))

            constraints = dict(
                conn.execute(
                    text(
                        "select conname, pg_get_constraintdef(oid) from pg_constraint "
                        "where conrelid = 'refresh_tokens'::regclass and contype = 'c'"
                    )
                ).all()
            )
            ddl = constraints.get(CONSTRAINT, "")
            check(f"CHECK {CONSTRAINT} exists on refresh_tokens", bool(ddl), ddl)
            check("CHECK is the SHA-256 hex regex", "^[0-9a-f]{64}$" in ddl, ddl)

        # CHECK 逐条试插：非法值必须被数据库挡住（不是应用层挡住）。
        with psycopg.connect(libpq_url_for_schema(SCHEMA), autocommit=True) as conn:
            sid = conn.execute(
                "insert into auth_sessions (id, org_id, user_id, expires_at) "
                "values (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), "
                "now() + interval '1 day') returning id"
            ).fetchone()[0]

            for label, value, expected in INVALID_HASHES:
                try:
                    conn.execute(
                        "insert into refresh_tokens "
                        "(id, org_id, session_id, token_hash, family_id, expires_at) "
                        "values (gen_random_uuid(), gen_random_uuid(), %s, %s, "
                        "gen_random_uuid(), now() + interval '1 day')",
                        (sid, value),
                    )
                except psycopg.errors.CheckViolation as exc:
                    name = getattr(exc.diag, "constraint_name", None)
                    check(
                        f"rejected {label}",
                        expected == "check" and name == CONSTRAINT,
                        f"CHECK constraint={name}",
                    )
                except psycopg.errors.StringDataRightTruncation:
                    check(f"rejected {label}", expected == "length", "varchar(64) length limit")
                else:
                    check(f"rejected {label}", False, "insert unexpectedly accepted")

            conn.execute(
                "insert into refresh_tokens "
                "(id, org_id, session_id, token_hash, family_id, expires_at) "
                "values (gen_random_uuid(), gen_random_uuid(), %s, %s, "
                "gen_random_uuid(), now() + interval '1 day')",
                (sid, VALID_HASH),
            )
            stored = conn.execute(
                "select count(*) from refresh_tokens where token_hash = %s",
                (VALID_HASH,),
            ).fetchone()[0]
            check("accepted 64 lowercase hex", stored == 1, f"rows={stored}")
    finally:
        with psycopg.connect(libpq_url(BASE_URL), connect_timeout=15, autocommit=True) as conn:
            conn.execute(f'DROP SCHEMA IF EXISTS "{SCHEMA}" CASCADE')

    print(f"RESULT: {'PASS' if not failures else 'FAIL'} cases={cases}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())