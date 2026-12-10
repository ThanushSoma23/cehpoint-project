"""FastAPI application entry point for SentinelDesk."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api import api_v1_router
from app.config import BASE_DIR, settings
from app.database import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Validate runtime security configuration and ensure database tables exist."""
    settings.resolve_signing_secret()
    init_db()
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach baseline defensive HTTP security headers to every response."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Requested-With"],
)

app.include_router(api_v1_router)


@app.get("/health", tags=["system"])
def health_check() -> dict[str, str]:
    """Return basic service health metadata."""
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
    }


def _configure_frontend_static_serving() -> None:
    """Serve the built React SPA from FastAPI when explicitly enabled for packaged runs."""
    serve_flag = os.environ.get("SERVE_FRONTEND", "").strip().lower() in {"1", "true", "yes"}
    dist_override = os.environ.get("FRONTEND_DIST_DIR", "").strip()
    if not serve_flag and not dist_override:
        return

    dist_dir = Path(dist_override).resolve() if dist_override else (BASE_DIR / "frontend" / "dist").resolve()
    index_file = dist_dir / "index.html"
    if not index_file.is_file():
        return

    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        candidate = (dist_dir / full_path).resolve()
        if full_path and candidate.is_relative_to(dist_dir) and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(index_file, headers={"Cache-Control": "no-cache"})


_configure_frontend_static_serving()
