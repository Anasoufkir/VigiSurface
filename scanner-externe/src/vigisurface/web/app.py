from __future__ import annotations

from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from . import admin, espace, interne, public
from .common import HERE

app = FastAPI(title="VigiSurface", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
app.include_router(interne.admin_router)
app.include_router(interne.espace_router)
app.include_router(interne.public_router)
app.include_router(admin.router)
app.include_router(espace.router)
app.include_router(public.router)

CSRF_EXEMPT = ("/stripe/webhook",)


@app.middleware("http")
async def security(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS") and not request.url.path.startswith(CSRF_EXEMPT):
        origin = request.headers.get("origin")
        if origin and origin != "null" and urlparse(origin).netloc != request.headers.get("host", ""):
            return PlainTextResponse("Origine refusée", status_code=403)
    response: Response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/sante")
def health() -> dict:
    return {"etat": "ok"}


@app.get("/metrics")
def metrics(request: Request):
    """Métriques Prometheus : jeton VS_METRICS_TOKEN, ou à défaut réseau privé (réseau Docker) seulement."""
    import hmac
    import ipaddress
    import os

    from ..metrics import render
    from .common import client_ip

    token = os.environ.get("VS_METRICS_TOKEN", "")
    if token:
        given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), token.encode()):
            return PlainTextResponse("Non autorisé", status_code=401)
    else:
        try:
            if not ipaddress.ip_address(client_ip(request)).is_private:
                return PlainTextResponse("Non autorisé", status_code=401)
        except ValueError:
            return PlainTextResponse("Non autorisé", status_code=401)
    return Response(render(), media_type="text/plain; version=0.0.4; charset=utf-8")

