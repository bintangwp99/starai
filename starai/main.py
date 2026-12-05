from __future__ import annotations

import re
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import db, report, runner
from .models import MODULES, ScanRequest
from .scanners.base import has_tool

STATIC = Path(__file__).parent / "static"
app = FastAPI(title="StarAI")


class ScanIn(BaseModel):
    project: str = Field(min_length=1, max_length=120)
    target_url: str = ""
    repo_path: str = ""
    server_host: str = ""
    modules: list[str]
    mode: str = "hybrid"
    consent: bool = False
    consent_by: str = ""


@app.get("/api/tools")
def tools():
    import os
    return {
        "external": {t: has_tool(t) for t in ("semgrep", "gitleaks", "trivy", "nuclei", "nmap")},
        "ai": bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN") or os.environ.get("ANTHROPIC_PROFILE")
                   or (Path.home() / ".config" / "anthropic").exists()),
    }


@app.post("/api/scans")
def create_scan(body: ScanIn):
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
    return {"id": runner.start(req)}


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
