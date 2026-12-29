"""CyberGuardian AI - FastAPI Application Entrypoint (SRS v2.1)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.bootstrap import init_db
from app.config import APP_VERSION, BASE_DIR
from app.routers import admin, auth, detection, knowledge, lookup, response

TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="CyberGuardian AI",
    description="Intelligent Cyber Threat Detection, Prevention, and Emergency Response System (SRS v2.1)",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Extension & mobile clients; tightened via explicit allowlists in production env
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(self), microphone=(self)"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    return resp


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

app.include_router(auth.router)
app.include_router(detection.router)
app.include_router(response.router)
app.include_router(lookup.router)
app.include_router(knowledge.router)
app.include_router(admin.router)


@app.get("/health")
@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": "CyberGuardian AI",
        "version": APP_VERSION,
    }


def _render_app(request: Request, initial_tab: str) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "index.html",
        {"initial_tab": initial_tab, "app_version": APP_VERSION},
    )


@app.get("/", response_class=HTMLResponse)
def home_page(request: Request):
    return _render_app(request, "detect")


@app.get("/support", response_class=HTMLResponse)
def support_page(request: Request):
    return _render_app(request, "support")


@app.get("/whatsapp", response_class=HTMLResponse)
def whatsapp_page(request: Request):
    return _render_app(request, "whatsapp")


@app.get("/emergency", response_class=HTMLResponse)
def emergency_page(request: Request):
    return _render_app(request, "scammed")


@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request):
    return _render_app(request, "admin")


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(request: Request, exc: Exception):
    # Safe error handling without leaking stack traces or secrets (SRS Section 4 Reliability)
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected error occurred while processing the request."},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
