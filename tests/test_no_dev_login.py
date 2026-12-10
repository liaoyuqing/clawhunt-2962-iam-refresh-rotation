"""安全：不提供任何开发登录后门（路由表与 OpenAPI 两处都要断言）。"""
from __future__ import annotations

import pathlib


def test_no_dev_login_route():
    """遍历真实路由表：没有任何路径或路由名包含 dev/login。"""
    from app.main import app

    routes = list(app.routes)
    paths = [getattr(route, "path", "") for route in routes]
    names = [getattr(route, "name", "") for route in routes]
    assert paths, "路由表不应为空（否则本断言没有约束力）"
    assert not [path for path in paths if "dev/login" in path], paths
    assert not [name for name in names if "dev_login" in name.lower()], names


def test_openapi_has_no_dev_login():
    """OpenAPI 文档里也不能出现开发登录端点（评委按文档调接口）。"""
    from app.main import app

    spec = app.openapi()
    hits = [path for path in spec["paths"] if "dev/login" in path]
    assert hits == [], hits
    operations = [
        operation
        for item in spec["paths"].values()
        for operation in item.values()
        if isinstance(operation, dict)
    ]
    assert not [op for op in operations if "dev_login" in str(op.get("operationId", "")).lower()]


def test_source_has_no_dev_login_switch():
    """源码里连开关都不该有，避免以后被人重新打开。"""
    root = pathlib.Path(__file__).resolve().parents[1]
    for path in sorted((root / "app").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "IAM_ENABLE_DEV_LOGIN" not in text, path
        assert "/dev/login" not in text, path