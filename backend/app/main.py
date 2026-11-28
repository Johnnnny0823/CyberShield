from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app import __version__
from app.config import get_settings
from app.security import configure_logging


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    app = FastAPI(
        title="CyberShield AI API", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json"
    )

    from app.routers import (
        analyses,
        assets,
        audit_logs,
        auth,
        browser,
        dashboard,
        events,
        federation,
        findings,
        kb,
        users,
    )
    from app.routers import settings as settings_router

    for r in (
        auth,
        users,
        assets,
        browser,
        kb,
        analyses,
        findings,
        dashboard,
        events,
        audit_logs,
        settings_router,
        federation,
    ):
        app.include_router(r.router)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):  # never leak internals / secrets
        import logging

        logging.getLogger("cybershield").exception("unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "伺服器內部錯誤"}, status_code=500)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": __version__}

    return app


app = create_app()
