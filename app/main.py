"""FastAPI 应用入口。"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from .grace_store import get_grace_store
from .routes import router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """启动自检：宽限后端连不上就直接失败，不把问题拖到第一个线上请求。"""
    get_grace_store()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="S2-IAM-009 auth sessions & refresh token rotation",
        version="1.0.0",
        description="会话与刷新令牌：一次性轮换、重放检测、10 秒并发宽限。",
        lifespan=lifespan,
    )
    app.include_router(router)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    return app


app = create_app()