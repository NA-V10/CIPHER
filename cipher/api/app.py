"""FastAPI application factory."""
from __future__ import annotations

import logging
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from cipher.api.routers import core, identity, ops, retrieval
from cipher.config import Settings
from cipher.core.errors import CipherError
from cipher.observability.context import correlation_id, set_correlation_id
from cipher.observability.logging import configure_logging
from cipher.services.container import Container, build_container

log = logging.getLogger("cipher.api")
DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"
MAX_BODY = 30 * 1024 * 1024
DASHBOARD_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                 "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
                 "form-action 'self'; frame-ancestors 'none'")


def create_app(container: Container | None = None, settings: Settings | None = None) -> FastAPI:
    settings = settings or (container.settings if container else Settings.from_env())
    configure_logging(settings.log_level)
    app = FastAPI(title="CIPHER", version="1.0.0",
                  description="Contextual Identity Protection, Hybrid Entity Resolution & Retrieval",
                  docs_url="/docs", redoc_url="/redoc")
    app.state.container = container or build_container(settings)

    @app.middleware("http")
    async def correlation(request: Request, call_next):
        cid = set_correlation_id(request.headers.get("x-correlation-id"))
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY:
            return JSONResponse({"error": "payload_too_large", "message": "request body too large",
                                 "correlation_id": cid}, status_code=413)
        t0 = time.perf_counter()
        response = await call_next(request)
        ms = (time.perf_counter() - t0) * 1000
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        app.state.container.metrics.inc("cipher_http_requests_total", endpoint=path, status=str(response.status_code))
        app.state.container.metrics.observe("cipher_http_latency_ms", ms, endpoint=path)
        response.headers["x-correlation-id"] = cid
        response.headers["cache-control"] = "no-store"
        response.headers["x-content-type-options"] = "nosniff"
        if request.url.path.startswith("/dashboard"):
            # Same-origin scripts, styles and API calls only; no inline script, no framing.
            response.headers["content-security-policy"] = DASHBOARD_CSP
            response.headers["x-frame-options"] = "DENY"
            response.headers["referrer-policy"] = "no-referrer"
        log.info("request", extra={"endpoint": path, "status": response.status_code, "ms": round(ms, 2)})
        return response

    @app.exception_handler(CipherError)
    async def cipher_error(_: Request, exc: CipherError):
        app.state.container.metrics.inc("cipher_errors_total", code=exc.code)
        return JSONResponse({"error": exc.code, "message": str(exc), "correlation_id": correlation_id()},
                            status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        # Do not echo input values back (they may contain PII): locations and messages only.
        errs = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "")} for e in exc.errors()]
        return JSONResponse({"error": "validation_failed", "message": "invalid request", "details": errs,
                             "correlation_id": correlation_id()}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception):
        log.error("unhandled_error", extra={"exc_type": type(exc).__name__})
        app.state.container.metrics.inc("cipher_errors_total", code="internal")
        return JSONResponse({"error": "internal_error", "message": "internal error", "correlation_id": correlation_id()},
                            status_code=500)

    for r in (core.router, retrieval.router, identity.router, ops.router):
        app.include_router(r)
    if DASHBOARD.exists():
        app.mount("/dashboard", StaticFiles(directory=DASHBOARD, html=True), name="dashboard")

        @app.get("/", include_in_schema=False)
        def root():
            return RedirectResponse("/dashboard/")
    return app
