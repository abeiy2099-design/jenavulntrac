import logging
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from . import __version__
from .api import account, auth, findings, orgs, projects
from .config import settings
from .db import SessionLocal

logging.basicConfig(level=settings.log_level, format='{"t":"%(asctime)s","lvl":"%(levelname)s","log":"%(name)s",'
                    '"msg":"%(message)s"}')

if not settings.encryption_keys:
    raise RuntimeError("JVT_ENCRYPTION_KEYS must be set (see deploy/.env.example)")

docs = os.environ.get("JVT_API_DOCS", "true").lower() == "true"
app = FastAPI(title="JenaVulnTrac API", version=__version__, docs_url="/api/docs" if docs else None,
              redoc_url=None, openapi_url="/api/openapi.json" if docs else None)

for r in (auth.router, auth.tokens, orgs.router, projects.router, findings.router, account.router):
    app.include_router(r, prefix="/api/v1")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Cache-Control", "no-store")
    if not request.url.path.startswith("/api/docs"):
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    logging.getLogger("jvt.api").exception("unhandled error on %s", request.url.path)
    return JSONResponse({"detail": "Something went wrong on our side. Try again."}, status_code=500)


@app.get("/healthz")
def healthz():
    return {"ok": True, "version": __version__}


@app.get("/readyz")
def readyz():
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        return {"ok": True}
    finally:
        db.close()
