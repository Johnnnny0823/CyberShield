from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from app import __version__
from app.config import get_settings
from app.security import configure_logging

BROWSER_CORS_PATHS = ("/api/browser/events", "/api/browser/pair", "/api/browser/intel-bundle")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    from app.config import insecure_settings

    if problems := insecure_settings(settings):
        raise RuntimeError("Refusing to start with insecure configuration: " + "; ".join(problems))
    app = FastAPI(
        title="CyberShield AI API", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json"
    )

    from app.routers import (
        account,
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
        onboarding,
        reports,
        users,
    )
    from app.routers import settings as settings_router
    from app.routers import tasks as tasks_router

    for r in (
        auth,
        account,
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
        tasks_router,
        onboarding,
        reports,
    ):
        app.include_router(r.router)

    def _extension_origin_ok(origin: str) -> bool:
        allowed = [o.strip() for o in settings.extension_origins.split(";") if o.strip()]
        return any(
            origin == o or (o == "chrome-extension://*" and origin.startswith("chrome-extension://")) for o in allowed
        )

    @app.middleware("http")
    async def browser_events_cors(request: Request, call_next):
        """CORS only for the write-only browser event endpoint (no cookies; bearer device token)."""
        origin = request.headers.get("origin", "")
        if request.url.path not in BROWSER_CORS_PATHS or not _extension_origin_ok(origin):
            return await call_next(request)
        cors = {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Methods": "GET, POST",
            "Access-Control-Allow-Headers": "Authorization, Content-Type, If-None-Match",
            "Access-Control-Expose-Headers": "ETag",
            "Access-Control-Max-Age": "600",
            "Vary": "Origin",
        }
        if request.method == "OPTIONS":
            return Response(status_code=204, headers=cors)
        response = await call_next(request)
        response.headers.update(cors)
        return response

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
