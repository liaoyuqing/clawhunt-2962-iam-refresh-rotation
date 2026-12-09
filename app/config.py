"""运行时配置：全部来自环境变量；代码内不保存任何密钥或口令字面量。"""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


class ConfigError(RuntimeError):
    """必需的环境变量缺失或格式错误。"""


def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"missing required environment variable: {name}")
    return value


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got: {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    database_url: str
    redis_url: str | None
    access_token_secret: str
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 14 * 24 * 3600
    session_absolute_ttl_seconds: int = 30 * 24 * 3600
    refresh_grace_seconds: int = 10
    redis_key_prefix: str = "iam:"
    cookie_name: str = "iam_refresh"
    cookie_path: str = "/api/iam/auth"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(
        database_url=_env("IAM_DATABASE_URL"),
        redis_url=(os.environ.get("IAM_REDIS_URL") or "").strip() or None,
        access_token_secret=_env("IAM_ACCESS_TOKEN_SECRET"),
        access_token_ttl_seconds=_env_int("IAM_ACCESS_TOKEN_TTL_SECONDS", 900),
        refresh_token_ttl_seconds=_env_int("IAM_REFRESH_TTL_SECONDS", 14 * 24 * 3600),
        session_absolute_ttl_seconds=_env_int("IAM_SESSION_ABSOLUTE_TTL_SECONDS", 30 * 24 * 3600),
        refresh_grace_seconds=_env_int("IAM_REFRESH_GRACE_SECONDS", 10),
        redis_key_prefix=(os.environ.get("IAM_REDIS_KEY_PREFIX") or "iam:"),
    )


def reset_settings_cache() -> None:
    """测试或热更新环境变量后清空缓存（生产不需要调用）。"""
    get_settings.cache_clear()
