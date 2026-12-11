import asyncio
import logging
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app import models  # noqa: F401  (register tables)
from app.config import get_settings
from app.db import Base, get_engine
from app.routes import events, stats
from app.security import SecurityHeadersMiddleware
from app.services.demo import reseed

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


log = logging.getLogger("honeywatch")
DEMO_RESEED_INTERVAL = 3600


def _reseed_demo() -> None:
    with Session(get_engine()) as db:
        reseed(db)


async def _keep_demo_fresh() -> None:
    while True:
        await asyncio.sleep(DEMO_RESEED_INTERVAL)
        try:
            await asyncio.to_thread(_reseed_demo)
        except Exception:
            log.exception("demo reseed failed")


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Fine for a small project; switch to Alembic migrations once the schema starts changing.
    Base.metadata.create_all(get_engine())
    settings = get_settings()
    task = None
    if settings.demo_autoseed:
        if not settings.demo_mode:
            raise RuntimeError("HONEYWATCH_DEMO_AUTOSEED requires HONEYWATCH_DEMO_MODE=true")
        await asyncio.to_thread(_reseed_demo)  # data is ready before the first request
        task = asyncio.create_task(_keep_demo_fresh())
    yield
    if task:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="HoneyWatch",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None if settings.is_prod else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_prod else "/openapi.json",
    )
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.is_prod)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(events.router)
    app.include_router(stats.router)
    if FRONTEND_DIR.exists():
        app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
    return app


app = create_app()
