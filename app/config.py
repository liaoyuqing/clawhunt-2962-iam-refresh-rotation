"""运行时配置：全部来自环境变量；代码内不保存任何密钥或口令字面量。"""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


class SettingsError(RuntimeError):
    """必需的环境变量缺失或格式错误；启动即抛出，绝不回退到内置默认值。"""


def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SettingsError(f"missing required env: {name}")
    return value


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise SettingsError(f"{name} must be an integer, got: {raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise SettingsError(f"{name} must be a number, got: {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    database_url: str
    redis_url: str | None
    access_token_secret: str
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 14 * 24 * 3600
    session_absolute_ttl_seconds: int = 30 * 24 * 3600
    refresh_grace_seconds: float = 10.0
    redis_key_prefix: str = "iam:"
    cookie_name: str = "rt"
    cookie_path: str = "/api/iam/auth"
    grace_backend: str = "redis"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    grace_backend = (os.environ.get("IAM_GRACE_BACKEND") or "redis").strip().lower()
    if grace_backend not in ("redis", "memory"):
        raise SettingsError(
            f"IAM_GRACE_BACKEND must be 'redis' or 'memory', got: {grace_backend!r}"
        )
    return Settings(
        database_url=_env("IAM_DATABASE_URL"),
        redis_url=_redis_url(grace_backend),
        access_token_secret=_env("IAM_ACCESS_TOKEN_SECRET"),
        access_token_ttl_seconds=_env_int("IAM_ACCESS_TOKEN_TTL_SECONDS", 900),
        refresh_token_ttl_seconds=_env_int("IAM_REFRESH_TTL_SECONDS", 14 * 24 * 3600),
        session_absolute_ttl_seconds=_env_int("IAM_SESSION_ABSOLUTE_TTL_SECONDS", 30 * 24 * 3600),
        refresh_grace_seconds=_env_float("IAM_REFRESH_GRACE_SECONDS", 10.0),
        redis_key_prefix=(os.environ.get("IAM_REDIS_KEY_PREFIX") or "iam:"),
        grace_backend=grace_backend,
    )


def _redis_url(grace_backend: str) -> str | None:
    """redis 后端必须给出连接串；只有显式 memory 才允许为空。"""
    value = (os.environ.get("IAM_REDIS_URL") or "").strip()
    if not value:
        if grace_backend == "redis":
            raise SettingsError(
                "missing required env: IAM_REDIS_URL (required by IAM_GRACE_BACKEND=redis;"
                " set IAM_GRACE_BACKEND=memory only for single-instance use)"
            )
        return None
    return value


def reset_settings_cache() -> None:
    """测试或热更新环境变量后清空缓存（生产不需要调用）。"""
    get_settings.cache_clear()
