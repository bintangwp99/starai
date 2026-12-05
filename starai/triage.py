"""Triase temuan dengan LLM (provider dipilih di .env, lihat llm.py): saring false positive,
kalibrasi severity, tulis ringkasan. Tanpa AI aktif, dipakai triase heuristik sebagai cadangan.
"""
from __future__ import annotations

import json
import os
import re

from .models import SEVERITIES, Finding, MODULE_LABEL

from . import llm

CHUNK = 20

SYSTEM = (
    "Anda adalah analis keamanan aplikasi senior yang melakukan triase hasil pemindai otomatis "
    "(SAST, DAST, VA, pentest) untuk pengujian yang sudah diizinkan pemilik aset. "
    "Tugas Anda: menilai setiap temuan mentah apakah true positive atau false positive, "
    "menyesuaikan severity berdasarkan dampak nyata, menjelaskan dampak bisnis/teknis, dan menulis langkah perbaikan "
    "yang konkret dan dapat langsung dikerjakan developer (sebut berkas/konfigurasi/perintah bila relevan). "
    "Tandai false positive bila: berada di kode tes/contoh/dokumentasi, nilai jelas placeholder, duplikat temuan lain "
    "(lokasi dan akar masalah sama), atau bukti tidak mendukung klaim. Jika ragu, pertahankan sebagai true positive. "
    "Tulis semua teks dalam Bahasa Indonesia yang ringkas."
)

TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "idx": {"type": "integer"},
                    "verdict": {"type": "string", "enum": ["true_positive", "false_positive"]},
                    "severity": {"type": "string", "enum": SEVERITIES},
                    "reason": {"type": "string"},
                    "impact": {"type": "string"},
                    "remediation": {"type": "string"},
                },
                "required": ["idx", "verdict", "severity", "reason", "impact", "remediation"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["items"],
    "additionalProperties": False,
}

SUMMARY_SCHEMA = {
    "type": "object",
    "properties": {
        "executive_summary": {"type": "string"},
        "priorities": {"type": "array", "items": {"type": "string"}},
        "roadmap_quick": {"type": "string"},
        "roadmap_medium": {"type": "string"},
        "roadmap_long": {"type": "string"},
    },
    "required": ["executive_summary", "priorities", "roadmap_quick", "roadmap_medium", "roadmap_long"],
    "additionalProperties": False,
}


# ---------- cadangan heuristik ----------
TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|examples?|docs?|fixtures?|mocks?)(/|$)|\.(test|spec)\.", re.I)


def _heuristic(findings: list[Finding]) -> None:
    seen = set()
    for f in findings:
        key = (f.rule_id, f.location, f.title)
        if key in seen:
            f.status, f.ai_note = "false_positive", "Duplikat temuan lain."
            continue
        seen.add(key)
        if f.module == "SAST" and TEST_PATH.search(f.location.split(":")[0]):
            f.status, f.ai_note = "false_positive", "Berada di kode tes/contoh (heuristik)."
        else:
            f.status, f.ai_note = "verified", "Diverifikasi heuristik (AI tidak aktif)."


def _heuristic_summary(verified: list[Finding], counts: dict, score: int) -> dict:
    top = sorted(verified, key=lambda f: SEVERITIES.index(f.severity))[:3]
    pri = [f"{f.title} ({f.location})" for f in top]
    return {
        "executive_summary": (
            f"Pindai menemukan {len(verified)} temuan terverifikasi: "
            + ", ".join(f"{counts[s]} {s.capitalize()}" for s in SEVERITIES)
            + f". Skor risiko {score}/100. Temuan Critical harus ditutup dalam 7 hari."
        ),
        "priorities": pri,
        "roadmap_quick": "Tutup semua temuan Critical: perbaikan injeksi, rotasi kredensial bocor, patch layanan usang.",
        "roadmap_medium": "Header keamanan, flag cookie, rate limit, pembatasan port dan WAF.",
        "roadmap_long": "Integrasikan SAST/secret scanning di CI/CD dan pelatihan secure coding.",
    }


# ---------- API publik ----------
def triage(findings: list[Finding], log, errors: list | None = None) -> list[str]:
    """Mengisi status/severity/ai_note/remediation pada tiap temuan.

    Return daftar model AI yang benar-benar dipakai (kosong = seluruhnya heuristik).
    Jika satu kelompok temuan gagal di semua model, hanya kelompok itu yang memakai heuristik.
    """
    used: list[str] = []
    if not findings:
        return used
    models = llm.chain()
    if not models:
        reason = llm.status().get("reason", "")
        log(f"AI tidak aktif ({reason}): triase heuristik")
        if errors is not None:
            errors.append(f"AI tidak aktif: {reason}")
        _heuristic(findings)
        return used
    log(f"Triase AI: {len(models)} model tersedia, mulai dari {models[0]['provider']}:{models[0]['model']}")
    for start in range(0, len(findings), CHUNK):
        chunk = findings[start:start + CHUNK]
        payload = [
            {"idx": start + i, "module": f.module, "tool": f.tool, "rule": f.rule_id, "title": f.title,
             "severity": f.severity, "location": f.location, "param": f.param, "evidence": f.evidence[:300],
             "cwe": f.cwe, "description": f.description[:200]}
            for i, f in enumerate(chunk)
        ]
        log(f"Triase AI: temuan {start + 1}-{start + len(chunk)} dari {len(findings)}")
        try:
            data = llm.ask_json(SYSTEM, "Triase temuan berikut. Kembalikan satu item untuk setiap idx. "
                                "reason = alasan verdict (1-2 kalimat), impact = dampak bila dieksploitasi (1-2 kalimat), "
                                "remediation = langkah perbaikan konkret (2-4 kalimat).\n\n"
                                + json.dumps(payload, ensure_ascii=False), TRIAGE_SCHEMA, log=log, used=used)
        except Exception as e:  # noqa: BLE001
            log(f"Triase AI gagal untuk kelompok ini ({e}); pakai heuristik")
            if errors is not None:
                errors.append(str(e)[:300])
            _heuristic(chunk)
            continue
        for item in data.get("items", []):
            if not isinstance(item, dict):
                continue
            i = item.get("idx")
            if not isinstance(i, int) or item.get("severity") not in SEVERITIES:
                continue
            if not (start <= i < start + len(chunk)):
                continue
            f = findings[i]
            f.status = "false_positive" if item.get("verdict") == "false_positive" else "verified"
            f.severity = item["severity"]
            f.ai_note = str(item.get("reason", ""))[:1000]
            if item.get("impact"):
                f.impact = str(item["impact"])[:1000]
            if item.get("remediation"):
                f.remediation = str(item["remediation"])[:1000]
        for f in chunk:  # item yang terlewat tetap dianggap terverifikasi
            if f.status == "raw":
                f.status = "verified"
    return used


def summarize(verified: list[Finding], counts: dict, score: int, ctx: dict, used: list[str], log, errors: list | None = None) -> dict:
    if not used or not verified:
        return _heuristic_summary(verified, counts, score)
    top = sorted(verified, key=lambda f: SEVERITIES.index(f.severity))[:40]
    payload = {
        "proyek": ctx["project"], "mode": ctx["mode"], "modul": [MODULE_LABEL[m] for m in ctx["modules"]],
        "skor_risiko": score, "jumlah": counts,
        "temuan_teratas": [{"title": f.title, "severity": f.severity, "location": f.location, "module": f.module} for f in top],
    }
    try:
        log("AI menyusun ringkasan eksekutif dan roadmap")
        data = llm.ask_json(SYSTEM,
                            "Susun laporan untuk manajemen: executive_summary (3-4 kalimat, sebut jumlah per severity dan skor), "
                            "priorities (tepat 3 tindakan perbaikan paling penting minggu ini, tiap satu kalimat), "
                            "roadmap_quick (1 minggu), roadmap_medium (1 bulan), roadmap_long (kuartal).\n\n"
                            + json.dumps(payload, ensure_ascii=False), SUMMARY_SCHEMA, log=log, used=used)
        data["priorities"] = [str(p) for p in data.get("priorities", [])][:3]
        return data
    except Exception as e:  # noqa: BLE001
        log(f"Ringkasan AI gagal ({e}); pakai ringkasan heuristik")
        if errors is not None:
            errors.append(str(e)[:300])
        return _heuristic_summary(verified, counts, score)
