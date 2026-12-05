from __future__ import annotations

import math
import threading

from . import db, llm, triage
from .models import SEVERITIES, Finding, ScanRequest
from .scanners import dast, pentest, sast, va

WEIGHTS = {"critical": 20, "high": 8, "medium": 3, "low": 1, "info": 0}


def risk_score(verified: list[Finding]) -> int:
    """0-100, makin tinggi makin berisiko. Bentuk saturasi agar banyak temuan Low tidak mendominasi."""
    raw = sum(WEIGHTS[f.severity] for f in verified)
    return round(100 * (1 - math.exp(-raw / 60)))


def risk_label(score: int) -> str:
    return "Kritis" if score >= 85 else "Tinggi" if score >= 60 else "Sedang" if score >= 30 else "Rendah"


def _run(scan_id: int, req: ScanRequest) -> None:
    log = lambda msg: db.append_log(scan_id, msg)  # noqa: E731
    try:
        raw: list[Finding] = []
        plan = {"SAST": (sast.run, req.repo_path), "DAST": (dast.run, req.target_url),
                "VA": (va.run, req.server_host), "Pentest": (pentest.run, req.target_url)}
        for mod in req.modules:
            fn, arg = plan[mod]
            log(f"Mulai modul {mod}")
            try:
                raw += fn(arg, log)
            except Exception as e:  # noqa: BLE001
                log(f"Modul {mod} gagal: {e}")
        log(f"Total {len(raw)} temuan mentah")

        used_ai = triage.triage(raw, log)
        cfg = llm.config()
        verified = [f for f in raw if f.status == "verified"]
        counts = {s: sum(1 for f in verified if f.severity == s) for s in SEVERITIES}
        score = risk_score(verified)
        prev = db.previous_score(req.project, scan_id)
        summary = triage.summarize(verified, counts, score, req.__dict__, used_ai, log)
        summary.update({
            "counts": counts,
            "by_module": {m: sum(1 for f in verified if f.module == m) for m in ("SAST", "DAST", "VA", "Pentest")},
            "raw_total": len(raw),
            "false_positive": sum(1 for f in raw if f.status == "false_positive"),
            "verified_total": len(verified),
            "risk_label": risk_label(score),
            "previous_score": prev,
            "ai_triage": used_ai,
            "ai_engine": f"{cfg['provider']} / {cfg['model']}" if used_ai and cfg else "",
        })
        db.save_findings(scan_id, raw)
        db.finish_scan(scan_id, "done", score, summary)
        log(f"Selesai. Skor risiko {score}/100 ({risk_label(score)})")
    except Exception as e:  # noqa: BLE001
        log(f"Scan gagal: {e}")
        db.finish_scan(scan_id, "failed", None, None)


def start(req: ScanRequest, created_by: str = "") -> int:
    scan_id = db.create_scan(req, created_by)
    db.append_log(scan_id, f"Izin pengujian dikonfirmasi oleh {req.consent_by}. Mode: {req.mode}")
    threading.Thread(target=_run, args=(scan_id, req), daemon=True).start()
    return scan_id
