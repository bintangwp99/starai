from __future__ import annotations

import os
import re
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import auth, db, report, runner
from .models import MODULES, ScanRequest
from .scanners.base import has_tool

STATIC = Path(__file__).parent / "static"
PUBLIC = {"/login", "/api/login", "/api/setup", "/healthz", "/favicon.ico"}


@asynccontextmanager
async def lifespan(_app):
    db.fail_running_scans()
    yield


app = FastAPI(title="StarAI", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    if path in PUBLIC or path.startswith("/static/"):
        return await call_next(request)
    user = auth.current_user(request.cookies.get(auth.COOKIE))
    if not user:
        if path.startswith("/api/"):
            return JSONResponse({"detail": "Silakan login."}, status_code=401)
        return RedirectResponse("/login", status_code=303)
    request.state.user = user
    return await call_next(request)


def _is_local(request: Request) -> bool:
    # Lewat nginx selalu ada X-Forwarded-For, jadi setup awal hanya bisa dari mesin itu sendiri
    return request.client and request.client.host in ("127.0.0.1", "::1") and "x-forwarded-for" not in request.headers


# ---------- auth ----------
class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


@app.get("/login")
def login_page():
    return FileResponse(STATIC / "login.html")


@app.get("/api/setup")
def setup_status(request: Request):
    return {"needs_setup": db.count_users() == 0, "allowed": _is_local(request)}


@app.post("/api/setup")
def setup(body: LoginIn, request: Request):
    if db.count_users() > 0:
        raise HTTPException(409, "Admin sudah ada. Silakan login.")
    if not _is_local(request):
        raise HTTPException(403, "Admin pertama hanya bisa dibuat dari server itu sendiri (python -m starai.admin buat-user).")
    err = auth.validate_new_password(body.username, body.password)
    if err:
        raise HTTPException(400, err)
    db.upsert_user(body.username, auth.hash_password(body.password))
    return {"ok": True}


@app.post("/api/login")
def login(body: LoginIn, request: Request):
    ip = request.client.host if request.client else "?"
    if auth.blocked(ip):
        raise HTTPException(429, "Terlalu banyak percobaan gagal. Coba lagi 15 menit lagi.")
    token = auth.login(body.username, body.password, ip)
    if not token:
        raise HTTPException(401, "Username atau password salah.")
    resp = JSONResponse({"ok": True})
    resp.set_cookie(auth.COOKIE, token, max_age=auth.SESSION_HOURS * 3600, httponly=True,
                    secure=auth.COOKIE_SECURE, samesite="strict", path="/")
    return resp


@app.post("/api/logout")
def logout(request: Request):
    auth.logout(request.cookies.get(auth.COOKIE))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.COOKIE, path="/")
    return resp


@app.get("/api/me")
def me(request: Request):
    return {"username": request.state.user["username"]}


@app.get("/healthz")
def healthz():
    db.count_users()  # memastikan database bisa diakses
    return {"ok": True}


# ---------- scans ----------
class ScanIn(BaseModel):
    project: str = Field(min_length=1, max_length=120)
    target_url: str = Field("", max_length=500)
    repo_path: str = Field("", max_length=500)
    server_host: str = Field("", max_length=255)
    modules: list[str]
    mode: str = "hybrid"
    consent: bool = False
    consent_by: str = Field("", max_length=200)


@app.get("/api/tools")
def tools():
    return {
        "external": {t: has_tool(t) for t in ("semgrep", "gitleaks", "trivy", "nuclei", "nmap")},
        "ai": os.environ.get("STARAI_AI", "1") != "0" and bool(
            os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN") or os.environ.get("ANTHROPIC_PROFILE")
            or (Path.home() / ".config" / "anthropic").exists()),
        "database": "MySQL" if db.IS_MYSQL else "SQLite",
    }


@app.post("/api/scans")
def create_scan(body: ScanIn, request: Request):
    if not body.consent or not body.consent_by.strip():
        raise HTTPException(400, "Konfirmasi izin pengujian dan nama penanggung jawab wajib diisi.")
    mods = [m for m in body.modules if m in MODULES]
    if not mods:
        raise HTTPException(400, "Pilih minimal satu modul.")
    if body.mode not in ("blackbox", "greybox", "whitebox", "hybrid"):
        raise HTTPException(400, "Mode tidak dikenal.")
    if body.target_url and not re.match(r"^https?://[^\s/]+", body.target_url):
        raise HTTPException(400, "URL target harus diawali http:// atau https://")
    if body.server_host and not re.match(r"^[A-Za-z0-9.\-:]+$", body.server_host):
        raise HTTPException(400, "Host server tidak valid.")
    needs = {"SAST": body.repo_path, "DAST": body.target_url, "Pentest": body.target_url, "VA": body.server_host}
    missing = [m for m in mods if not needs[m]]
    if missing:
        raise HTTPException(400, f"Target untuk modul {', '.join(missing)} belum diisi.")
    req = ScanRequest(project=body.project.strip(), target_url=body.target_url.strip(), repo_path=body.repo_path.strip(),
                      server_host=body.server_host.strip(), modules=mods, mode=body.mode, consent_by=body.consent_by.strip())
    return {"id": runner.start(req, created_by=request.state.user["username"])}


@app.get("/api/scans")
def list_scans(project: str | None = None):
    return db.list_scans(project)


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan tidak ditemukan")
    return scan


@app.get("/api/scans/{scan_id}/findings")
def get_findings(scan_id: int):
    return db.get_findings(scan_id)


@app.get("/api/scans/{scan_id}/report.pdf")
def get_report(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan or scan["status"] != "done":
        raise HTTPException(404, "Laporan belum tersedia")
    pdf = report.build_pdf(scan, db.get_findings(scan_id))
    name = re.sub(r"[^A-Za-z0-9.-]+", "_", scan["project"])
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="StarAI_{name}_{scan_id}.pdf"'})


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
