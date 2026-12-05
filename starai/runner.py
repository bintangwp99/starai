from __future__ import annotations

import math
import threading
import time

from . import db, kb, triage
from .models import MODULES, SEVERITIES, Finding, ScanRequest

WEIGHTS = {"critical": 20, "high": 8, "medium": 3, "low": 1, "info": 0}


def risk_score(verified) -> int:
    """0-100, makin tinggi makin berisiko. Bentuk saturasi agar banyak temuan Low tidak mendominasi."""
    raw = sum(WEIGHTS[(f["severity"] if isinstance(f, dict) else f.severity)] for f in verified)
    return round(100 * (1 - math.exp(-raw / 60)))


def risk_label(score: int) -> str:
    return "Kritis" if score >= 85 else "Tinggi" if score >= 60 else "Sedang" if score >= 30 else "Rendah"


def _sev_key(f: dict):
    try:
        cv = float(f.get("cvss") or 0)
    except ValueError:
        cv = 0
    return SEVERITIES.index(f["severity"]), -cv


def _stats(findings: list[dict]) -> dict:
    verified = [f for f in findings if f["status"] == "verified"]
    score = risk_score(verified)
    return {
        "counts": {s: sum(1 for f in verified if f["severity"] == s) for s in SEVERITIES},
        "by_module": {m: sum(1 for f in verified if f["module"] == m) for m in MODULES},
        "raw_total": len(findings),
        "false_positive": sum(1 for f in findings if f["status"] == "false_positive"),
        "verified_total": len(verified),
        "score": score,
        "risk_label": risk_label(score),
    }


def _run(scan_id: int, req: ScanRequest) -> None:
    log = lambda msg: db.append_log(scan_id, msg)  # noqa: E731
    from .scanners import dast, pentest, sast, va  # noqa: PLC0415

    t0 = time.time()
    try:
        raw: list[Finding] = []
        o, sec = req.options, req.secrets
        plan = {
            "SAST": lambda: sast.run(req.repo_path, log, o, sec),
            "DAST": lambda: dast.run(req.target_url, log, o, sec),
            "VA": lambda: va.run(req.server_host, log, o, sec, target_url=req.target_url),
            "Pentest": lambda: pentest.run(req.target_url, log, o, sec),
        }
        durations = {}
        for mod in req.modules:
            log(f"=== Mulai modul {mod} ===")
            m0 = time.time()
            try:
                raw += plan[mod]()
            except Exception as e:  # noqa: BLE001
                log(f"Modul {mod} gagal: {e}")
            durations[mod] = round(time.time() - m0)
        req.secrets = {}  # kredensial tidak dibutuhkan lagi
        log(f"Total {len(raw)} temuan mentah")

        ai_errors: list[str] = []
        used_models = triage.triage(raw, log, errors=ai_errors)
        for f in raw:
            kb.enrich(f)
        verified = [f for f in raw if f.status == "verified"]
        st = _stats([f.to_dict() for f in raw])
        prev = db.previous_score(req.project, scan_id)
        ctx = {"project": req.project, "mode": req.mode, "modules": req.modules}
        summary = triage.summarize(verified, st["counts"], st["score"], ctx, used_models, log, errors=ai_errors)
        summary.update({k: v for k, v in st.items() if k != "score"})
        summary.update({
            "previous_score": prev,
            "ai_triage": bool(used_models),
            "ai_engine": ", ".join(used_models),
            "ai_errors": ai_errors[-3:],
            "durations": durations,
            "duration_total": round(time.time() - t0),
        })
        db.save_findings(scan_id, raw)
        db.finish_scan(scan_id, "done", st["score"], summary)
        log(f"Selesai dalam {round(time.time() - t0)} dtk. Skor risiko {st['score']}/100 ({st['risk_label']})")
    except Exception as e:  # noqa: BLE001
        log(f"Scan gagal: {e}")
        db.finish_scan(scan_id, "failed", None, None)
    finally:
        req.secrets = {}


def start(req: ScanRequest, created_by: str = "") -> int:
    scan_id = db.create_scan(req, created_by)
    db.append_log(scan_id, f"Izin pengujian dikonfirmasi oleh {req.consent_by}. Mode: {req.mode}. Modul: {', '.join(req.modules)}")
    for m, keys in (req.options.get("tools") or {}).items():
        db.append_log(scan_id, f"Alat {m} dipilih: {', '.join(keys) or '(tidak ada)'}")
    if req.options.get("auth_info"):
        db.append_log(scan_id, f"Kredensial: {req.options['auth_info']} (tidak disimpan)")
    threading.Thread(target=_run, args=(scan_id, req), daemon=True).start()
    return scan_id


def recompute(scan_id: int) -> None:
    """Hitung ulang skor & jumlah setelah status temuan diubah manual."""
    scan = db.get_scan(scan_id)
    if not scan or scan["status"] != "done":
        return
    st = _stats(db.get_findings(scan_id))
    summary = {**scan["summary"], **{k: v for k, v in st.items() if k != "score"}}
    db.update_summary(scan_id, st["score"], summary)


# ---------------- agregasi per proyek ----------------
def overview(project: str, exclude: set[int] | None = None, with_prev: bool = True) -> dict | None:
    """Gabungan hasil terbaru per modul: SAST/DAST/VA/Pentest bisa dari scan yang berbeda."""
    exclude = exclude or set()
    scans = [s for s in db.list_scans(project) if s["status"] == "done" and s["id"] not in exclude]
    latest: dict[str, dict] = {}
    for s in scans:  # urutan terbaru dulu
        for m in s["modules"]:
            latest.setdefault(m, s)
    if not latest:
        return None
    findings: list[dict] = []
    cache: dict[int, list[dict]] = {}
    for m, s in latest.items():
        if s["id"] not in cache:
            cache[s["id"]] = db.get_findings(s["id"])
        findings += [{**f, "scan_id": s["id"]} for f in cache[s["id"]] if f["module"] == m]
    st = _stats(findings)
    used = {s["id"]: s for s in latest.values()}
    newest = max(used)
    prev = None
    if with_prev:
        p = overview(project, exclude | {newest}, with_prev=False)
        prev = p["score"] if p else None
    verified = sorted([f for f in findings if f["status"] == "verified"], key=_sev_key)
    if len(used) == 1 and used[newest]["summary"].get("priorities"):
        priorities = used[newest]["summary"]["priorities"][:3]
    else:
        priorities = [f"{f['title']} ({f['location']})" for f in verified if f["severity"] != "info"][:3]
    sums = [s["summary"] for s in used.values()]
    return {
        "project": project,
        **st,
        "previous_score": prev,
        "priorities": priorities,
        "ai_triage": any(x.get("ai_triage") for x in sums),
        "ai_engine": ", ".join(sorted({e.strip() for x in sums for e in (x.get("ai_engine") or "").split(",") if e.strip()})),
        "ai_errors": list(dict.fromkeys(e for x in sums for e in (x.get("ai_errors") or [])))[-3:],
        "last_at": used[newest]["finished_at"],
        "modules": {m: {"scan_id": s["id"], "finished_at": s["finished_at"], "score": s["score"]} for m, s in latest.items()},
        "scans": sorted(used.values(), key=lambda s: s["id"]),
        "findings": findings,
    }


def projects() -> list[dict]:
    """Proyek terdaftar + statistik scan (jumlah, terakhir, sedang berjalan, skor modul terakhir)."""
    out: dict[str, dict] = {}
    for pr in db.list_projects():
        out[pr["name"]] = {"project": pr["name"], "id": pr["id"], "scans": 0, "last_at": None, "running": 0, "score": None,
                           "modules": [], **{k: pr.get(k) or "" for k in db.PROJECT_FIELDS},
                           "created_by": pr.get("created_by") or "", "created_at": pr.get("created_at")}
    for s in db.list_scans():
        p = out.setdefault(s["project"], {"project": s["project"], "id": None, "scans": 0, "last_at": None, "running": 0,
                                          "score": None, "modules": [], **{k: "" for k in db.PROJECT_FIELDS}})
        p["scans"] += 1
        p["running"] += s["status"] == "running"
        if not p["last_at"] or (s["started_at"] or "") > p["last_at"]:
            p["last_at"] = s["started_at"]
        if s["status"] == "done" and p["score"] is None:
            p["score"] = s.get("score")
        for m in s["modules"]:
            if m not in p["modules"]:
                p["modules"].append(m)
    return sorted(out.values(), key=lambda x: (x["last_at"] or x.get("created_at") or ""), reverse=True)
