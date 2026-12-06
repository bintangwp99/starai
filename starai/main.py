from __future__ import annotations

import re
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import auth, db, llm, report, runner
from .models import MODULES, ScanRequest
from .scanners import catalog
from .scanners.base import has_tool
from .scanners.web import AuthConfig

STATIC = Path(__file__).parent / "static"
PUBLIC = {"/login", "/api/login", "/api/login/2fa", "/api/setup", "/healthz", "/favicon.ico"}


@asynccontextmanager
async def lifespan(_app):
    db.fail_running_scans()
    yield


app = FastAPI(title="StarAI", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    if path in PUBLIC or path.startswith("/static/"):
        resp = await call_next(request)
        # selalu validasi ulang ke server (ETag) agar pembaruan UI langsung terlihat setelah deploy
        resp.headers.setdefault("Cache-Control", "no-cache")
        return resp
    user = auth.current_user(request.cookies.get(auth.COOKIE))
    if not user:
        if path.startswith("/api/"):
            return JSONResponse({"detail": "Silakan login."}, status_code=401)
        return RedirectResponse("/login", status_code=303)
    request.state.user = user
    resp = await call_next(request)
    if path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    else:
        resp.headers.setdefault("Cache-Control", "no-cache")
    return resp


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


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _session_response(token: str) -> JSONResponse:
    resp = JSONResponse({"ok": True})
    resp.set_cookie(auth.COOKIE, token, max_age=auth.SESSION_HOURS * 3600, httponly=True,
                    secure=auth.COOKIE_SECURE, samesite="strict", path="/")
    return resp


@app.post("/api/login")
def login(body: LoginIn, request: Request):
    """Langkah 1: username + password. Bila 2FA aktif, balasan berisi token sementara untuk langkah 2 (kode TOTP)."""
    ip = _ip(request)
    if auth.blocked(ip):
        raise HTTPException(429, "Terlalu banyak percobaan gagal. Coba lagi 15 menit lagi.")
    user = auth.check_password(body.username, body.password, ip)
    if not user:
        raise HTTPException(401, "Username atau password salah.")
    if not auth.REQUIRE_2FA:
        return _session_response(auth.start_session(user["id"]))
    return auth.begin_login(user)


class TotpIn(BaseModel):
    pending: str = Field(max_length=100)
    code: str = Field(max_length=12)


@app.post("/api/login/2fa")
def login_2fa(body: TotpIn, request: Request):
    """Langkah 2: kode 6 digit dari Google Authenticator (sekaligus aktivasi pada login pertama)."""
    ip = _ip(request)
    if auth.blocked(ip):
        raise HTTPException(429, "Terlalu banyak percobaan gagal. Coba lagi 15 menit lagi.")
    try:
        token = auth.finish_login(body.pending, body.code, ip)
    except PermissionError as e:
        raise HTTPException(401, str(e)) from e
    if not token:
        raise HTTPException(401, "Kode autentikator salah. Pastikan jam HP sinkron (otomatis).")
    return _session_response(token)


@app.post("/api/logout")
def logout(request: Request):
    auth.logout(request.cookies.get(auth.COOKIE))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.COOKIE, path="/")
    return resp


@app.get("/api/me")
def me(request: Request):
    u = request.state.user
    return {"username": u["username"], "is_admin": u["is_admin"], "totp": u["totp"], "require_2fa": auth.REQUIRE_2FA}


class PasswordChangeIn(BaseModel):
    old_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)
    code: str = Field("", max_length=12)


@app.post("/api/me/password")
def change_my_password(body: PasswordChangeIn, request: Request):
    u = request.state.user
    full = db.get_user_by_id(u["id"])
    if not auth.verify_password(body.old_password, full["pw_hash"]):
        raise HTTPException(400, "Password lama salah.")
    if full.get("totp_secret"):
        step = auth.totp_verify(full["totp_secret"], body.code, int(full.get("totp_last") or 0))
        if step is None:
            raise HTTPException(400, "Kode autentikator salah.")
        db.set_totp_last(u["id"], step)
    err = auth.validate_new_password(u["username"], body.new_password)
    if err:
        raise HTTPException(400, err)
    if body.new_password == body.old_password:
        raise HTTPException(400, "Password baru harus berbeda dari password lama.")
    db.set_password(u["id"], auth.hash_password(body.new_password), keep_token_hash=u["token_hash"])
    return {"ok": True}


# ---------- admin pengguna ----------
def _require_admin(request: Request) -> dict:
    if not request.state.user.get("is_admin"):
        raise HTTPException(403, "Hanya admin.")
    return request.state.user


class NewUserIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)
    is_admin: bool = False


class UserUpdateIn(BaseModel):
    password: str | None = Field(None, max_length=200)
    is_admin: bool | None = None
    reset_2fa: bool = False


@app.get("/api/admin/users")
def admin_users(request: Request):
    _require_admin(request)
    return db.list_users()


@app.post("/api/admin/users")
def admin_create_user(body: NewUserIn, request: Request):
    _require_admin(request)
    username = body.username.strip()
    err = auth.validate_new_password(username, body.password)
    if err:
        raise HTTPException(400, err)
    if db.get_user(username):
        raise HTTPException(409, "Username sudah dipakai.")
    db.upsert_user(username, auth.hash_password(body.password), is_admin=body.is_admin)
    return {"ok": True}


@app.patch("/api/admin/users/{user_id}")
def admin_update_user(user_id: int, body: UserUpdateIn, request: Request):
    me_ = _require_admin(request)
    target = db.get_user_by_id(user_id)
    if not target:
        raise HTTPException(404, "Pengguna tidak ditemukan.")
    if body.password is not None:
        err = auth.validate_new_password(target["username"], body.password)
        if err:
            raise HTTPException(400, err)
        db.set_password(user_id, auth.hash_password(body.password), keep_token_hash=me_["token_hash"] if user_id == me_["id"] else "")
    if body.is_admin is not None:
        if not body.is_admin and target["is_admin"] and db.count_admins() <= 1:
            raise HTTPException(400, "Harus ada minimal satu admin.")
        db.set_admin(user_id, body.is_admin)
    if body.reset_2fa:
        db.set_totp(user_id, None)
    return {"ok": True}


@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: int, request: Request):
    me_ = _require_admin(request)
    if user_id == me_["id"]:
        raise HTTPException(400, "Tidak bisa menghapus akun sendiri.")
    target = db.get_user_by_id(user_id)
    if not target:
        raise HTTPException(404, "Pengguna tidak ditemukan.")
    if target["is_admin"] and db.count_admins() <= 1:
        raise HTTPException(400, "Harus ada minimal satu admin.")
    db.delete_user(user_id)
    return {"ok": True}


@app.get("/healthz")
def healthz():
    db.count_users()  # memastikan database bisa diakses
    return {"ok": True}


# ---------- sistem ----------
@app.get("/api/tools")
def tools():
    try:
        import paramiko  # noqa: F401, PLC0415
        ssh = True
    except ImportError:
        ssh = False
    return {
        "external": {t: has_tool(t) for t in ("semgrep", "gitleaks", "trivy", "osv-scanner", "bandit", "nuclei", "nikto",
                                               "wapiti", "nmap", "testssl", "ssh-audit", "sqlmap", "dalfox", "commix", "ffuf", "arjun", "zap.sh", "katana")},
        "ssh_audit": ssh,
        "catalog": catalog.catalog(),
        "ai": llm.status(),
        "database": "MySQL" if db.IS_MYSQL else "SQLite",
    }


@app.post("/api/ai/test")
async def ai_test():
    return await run_in_threadpool(llm.diagnose)


# ---------- scans ----------
class WebAuthIn(BaseModel):
    kind: str = "none"
    value: str = Field("", max_length=8000)
    header_name: str = Field("", max_length=100)
    username: str = Field("", max_length=200)
    password: str = Field("", max_length=500)
    login_url: str = Field("", max_length=500)
    user_field: str = Field("", max_length=100)
    pass_field: str = Field("", max_length=100)


class SshIn(BaseModel):
    username: str = Field("", max_length=64)
    password: str = Field("", max_length=500)
    private_key: str = Field("", max_length=20000)
    passphrase: str = Field("", max_length=500)
    port: int = Field(22, ge=1, le=65535)


class ScanIn(BaseModel):
    project: str = Field(min_length=1, max_length=120)
    target_url: str = Field("", max_length=500)
    repo_path: str = Field("", max_length=500)
    server_host: str = Field("", max_length=255)
    modules: list[str]
    mode: str = "hybrid"
    consent: bool = False
    consent_by: str = Field("", max_length=200)
    depth: str = "standar"
    pentest_level: str = "aman"
    branch: str = Field("", max_length=120)
    web_auth: WebAuthIn | None = None
    web_auth2: WebAuthIn | None = None   # akun kedua untuk uji IDOR antar-akun
    ssh: SshIn | None = None
    git_token: str = Field("", max_length=500)
    tools: dict[str, list[str]] | None = None


@app.post("/api/scans")
def create_scan(body: ScanIn, request: Request):
    if not body.consent or not body.consent_by.strip():
        raise HTTPException(400, "Konfirmasi izin pengujian dan nama penanggung jawab wajib diisi.")
    mods = [m for m in MODULES if m in body.modules]
    if not mods:
        raise HTTPException(400, "Pilih minimal satu modul.")
    if body.mode not in ("blackbox", "greybox", "whitebox", "hybrid"):
        raise HTTPException(400, "Mode tidak dikenal.")
    if body.depth not in ("cepat", "standar", "menyeluruh") or body.pentest_level not in ("aman", "standar"):
        raise HTTPException(400, "Opsi kedalaman/level tidak dikenal.")
    url = body.target_url.strip()
    if url and not re.match(r"^https?://[^\s/]+", url):
        raise HTTPException(400, "URL target harus diawali http:// atau https://")
    host = body.server_host.strip()
    if host and not re.match(r"^[A-Za-z0-9.\-:]+$", host):
        raise HTTPException(400, "Host server tidak valid.")
    if body.branch and not re.match(r"^[\w.\-/]+$", body.branch):
        raise HTTPException(400, "Nama cabang tidak valid.")
    needs = {"SAST": body.repo_path.strip(), "DAST": url, "Pentest": url, "VA": host or url}
    missing = [m for m in mods if not needs[m]]
    if missing:
        raise HTTPException(400, f"Target untuk modul {', '.join(missing)} belum diisi.")

    def _web_auth(wa: WebAuthIn | None, label: str) -> AuthConfig | None:
        if not wa or wa.kind == "none":
            return None
        if wa.kind not in ("cookie", "bearer", "header", "basic", "form", "json", "auto"):
            raise HTTPException(400, f"Jenis autentikasi {label} tidak dikenal.")
        if wa.kind == "auto":
            if not ((wa.username and wa.password) or wa.value):
                raise HTTPException(400, f"Kredensial {label}: isi username + password, atau cookie/token sesi.")
            if bool(wa.username) != bool(wa.password):
                raise HTTPException(400, f"Kredensial {label}: username dan password harus diisi keduanya.")
        if wa.kind in ("form", "json") and not (wa.login_url and wa.username and wa.password):
            raise HTTPException(400, f"Login form/API ({label}) butuh URL login, username, dan password.")
        if wa.login_url and (not re.match(r"^https?://", wa.login_url) or
                             (url and urlparse(wa.login_url).hostname != urlparse(url).hostname)):
            raise HTTPException(400, f"URL login {label} harus http(s) dan berada di domain yang sama dengan target.")
        if wa.kind in ("cookie", "bearer", "header") and not wa.value:
            raise HTTPException(400, f"Nilai cookie/token/header ({label}) wajib diisi.")
        if wa.kind == "header" and not re.match(r"^[A-Za-z0-9\-]+$", wa.header_name):
            raise HTTPException(400, f"Nama header ({label}) tidak valid.")
        if any(c in (wa.value + wa.header_name) for c in "\r\n"):
            raise HTTPException(400, "Nilai kredensial tidak boleh berisi baris baru.")
        return AuthConfig.from_dict(wa.model_dump())

    secrets: dict = {}
    infos: list[str] = []
    cfg = _web_auth(body.web_auth, "akun utama")
    if cfg:
        secrets["web"] = cfg.__dict__
        infos.append(cfg.describe())
    cfg2 = _web_auth(body.web_auth2, "akun kedua (IDOR)")
    if cfg2:
        secrets["web2"] = cfg2.__dict__
        infos.append("Akun kedua untuk uji IDOR: " + cfg2.describe())
    if body.ssh and body.ssh.username:
        if not (body.ssh.password or body.ssh.private_key):
            raise HTTPException(400, "Kredensial SSH butuh password atau private key.")
        secrets["ssh"] = body.ssh.model_dump()
        infos.append(f"SSH sebagai '{body.ssh.username}' port {body.ssh.port} ({'private key' if body.ssh.private_key else 'password'})")
    if body.git_token.strip():
        secrets["git_token"] = body.git_token.strip()
        infos.append("Token Git untuk repositori privat")
    options = {"depth": body.depth, "pentest_level": body.pentest_level, "branch": body.branch.strip(),
               "auth_info": "; ".join(infos)}
    if body.tools is not None:
        options["tools"] = {m: [k for k in v if k in catalog.keys(m)] for m, v in body.tools.items() if m in mods}
    if not db.get_project(body.project.strip()):
        db.create_project(body.project.strip(), request.state.user["username"], target_url=url,
                          repo_path=body.repo_path.strip(), server_host=host, branch=body.branch.strip())
    req = ScanRequest(project=body.project.strip(), target_url=url, repo_path=body.repo_path.strip(), server_host=host,
                      modules=mods, mode=body.mode, consent_by=body.consent_by.strip(), options=options, secrets=secrets)
    return {"id": runner.start(req, created_by=request.state.user["username"])}


@app.get("/api/scans")
def list_scans(project: str | None = None, module: str | None = None):
    scans = db.list_scans(project)
    if module:
        scans = [s for s in scans if module in s["modules"]]
    return scans


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan tidak ditemukan")
    return scan


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan tidak ditemukan")
    if scan["status"] == "running":
        raise HTTPException(409, "Scan masih berjalan")
    db.delete_scan(scan_id)
    return {"ok": True}


@app.get("/api/scans/{scan_id}/findings")
def get_findings(scan_id: int):
    return db.get_findings(scan_id)


class FindingStatusIn(BaseModel):
    status: str
    note: str = Field("", max_length=1000)


@app.patch("/api/findings/{finding_id}")
def set_finding_status(finding_id: int, body: FindingStatusIn, request: Request):
    if body.status not in ("verified", "false_positive"):
        raise HTTPException(400, "Status harus verified atau false_positive")
    f = db.get_finding(finding_id)
    if not f:
        raise HTTPException(404, "Temuan tidak ditemukan")
    note = body.note.strip() or ("Ditandai false positive" if body.status == "false_positive" else "Diverifikasi ulang")
    db.set_finding_status(finding_id, body.status, f"{note} (oleh {request.state.user['username']})")
    runner.recompute(f["scan_id"])
    return {"ok": True}


def _pdf_response(pdf: bytes, filename: str) -> Response:
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/scans/{scan_id}/report.pdf")
def get_report(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan or scan["status"] != "done":
        raise HTTPException(404, "Laporan belum tersedia")
    return _pdf_response(report.build_pdf(scan, db.get_findings(scan_id)), report.report_filename(scan["project"], scan["modules"]))


# ---------- proyek (gabungan hasil terbaru per modul) ----------
@app.get("/api/projects")
def projects():
    return runner.projects()


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=2000)
    owner: str = Field("", max_length=200)
    target_url: str = Field("", max_length=500)
    repo_path: str = Field("", max_length=500)
    branch: str = Field("", max_length=120)
    server_host: str = Field("", max_length=255)


def _clean_project(body: ProjectIn) -> dict:
    d = {k: (v or "").strip() for k, v in body.model_dump().items()}
    if not re.match(r"^[\w .\-]{1,120}$", d["name"]):
        raise HTTPException(400, "Nama proyek hanya boleh huruf, angka, spasi, titik, - dan _.")
    if d["target_url"] and not re.match(r"^https?://[^\s/]+", d["target_url"]):
        raise HTTPException(400, "URL aplikasi harus diawali http:// atau https://")
    if d["server_host"] and not re.match(r"^[A-Za-z0-9.\-:]+$", d["server_host"]):
        raise HTTPException(400, "Host server tidak valid.")
    if d["branch"] and not re.match(r"^[\w.\-/]+$", d["branch"]):
        raise HTTPException(400, "Nama cabang tidak valid.")
    return d


@app.post("/api/projects")
def create_project(body: ProjectIn, request: Request):
    d = _clean_project(body)
    if db.get_project(d["name"]):
        raise HTTPException(409, "Nama proyek sudah dipakai.")
    pid = db.create_project(d["name"], request.state.user["username"],
                            **{k: d[k] for k in db.PROJECT_FIELDS})
    return {"id": pid}


@app.put("/api/projects/{project_id}")
def update_project(project_id: int, body: ProjectIn):
    d = _clean_project(body)
    if not db.get_project_by_id(project_id):
        raise HTTPException(404, "Proyek tidak ditemukan.")
    other = db.get_project(d["name"])
    if other and other["id"] != project_id:
        raise HTTPException(409, "Nama proyek sudah dipakai.")
    db.update_project(project_id, d["name"], **{k: d[k] for k in db.PROJECT_FIELDS})
    return {"ok": True}


@app.delete("/api/projects/{project_id}")
def delete_project(project_id: int, request: Request):
    _require_admin(request)
    proj = db.get_project_by_id(project_id)
    if not proj:
        raise HTTPException(404, "Proyek tidak ditemukan.")
    if any(s["status"] == "running" for s in db.list_scans(proj["name"])):
        raise HTTPException(409, "Masih ada scan berjalan di proyek ini.")
    db.delete_project(project_id)
    return {"ok": True}


@app.get("/api/overview")
def overview(project: str):
    ov = runner.overview(project)
    if not ov:
        raise HTTPException(404, "Belum ada scan selesai untuk proyek ini")
    ov["scans"] = [{k: s[k] for k in ("id", "modules", "finished_at", "score", "consent_by", "created_by")} for s in ov["scans"]]
    return ov


@app.get("/api/report.pdf")
def project_report(project: str):
    ov = runner.overview(project)
    if not ov:
        raise HTTPException(404, "Belum ada scan selesai untuk proyek ini")
    ctx = report.context_from_overview(ov)
    return _pdf_response(report.build_report(ctx), report.report_filename(ctx["project"], ctx["modules"]))


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
