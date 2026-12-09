"""FastAPI 应用入口。"""
from __future__ import annotations

from fastapi import FastAPI

from .routes import router


def create_app() -> FastAPI:
    app = FastAPI(
        title="S2-IAM-009 auth sessions & refresh token rotation",
        version="1.0.0",
        description="会话与刷新令牌：一次性轮换、重放检测、10 秒并发宽限。",
    )
    app.include_router(router)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    return app


app = create_app()
