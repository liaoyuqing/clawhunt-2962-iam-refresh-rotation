"""安全用例：宽限后端默认 redis；没有 Redis 必须启动失败，只有显式 memory 才允许单实例降级。"""
from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from app.config import SettingsError, reset_settings_cache
from app.grace_store import GraceBackendError, get_grace_store, reset_grace_store
from app.main import app


def test_safety_default_redis_backend_without_redis_fails_startup(monkeypatch):
    """默认 backend=redis 且没有 IAM_REDIS_URL：启动即失败，错误信息点名 redis。"""
    monkeypatch.delenv("IAM_REDIS_URL", raising=False)
    monkeypatch.setenv("IAM_GRACE_BACKEND", "redis")
    reset_settings_cache()
    reset_grace_store()
    try:
        with pytest.raises((GraceBackendError, SettingsError)) as excinfo:
            with TestClient(app):
                pass
        message = str(excinfo.value)
        assert "redis" in message.lower(), message
        assert "IAM_GRACE_BACKEND" in message, message
    finally:
        reset_settings_cache()
        reset_grace_store()


def test_safety_memory_backend_logs_single_instance_warning(monkeypatch, caplog):
    """显式 memory 后端：允许启动，但必须打印 single-instance only 警告。"""
    monkeypatch.setenv("IAM_GRACE_BACKEND", "memory")
    reset_settings_cache()
    reset_grace_store()
    try:
        with caplog.at_level(logging.WARNING, logger="app.grace"):
            store = get_grace_store()
        assert store.backend == "memory"
        assert "single-instance only" in caplog.text
    finally:
        reset_settings_cache()
        reset_grace_store()