"""Triase temuan dengan Claude: saring false positive, kalibrasi severity, tulis ringkasan.

Tanpa kredensial Anthropic, dipakai triase heuristik sebagai cadangan.
"""
from __future__ import annotations

import json
import os
import re

from .models import SEVERITIES, Finding, MODULE_LABEL

MODEL = os.environ.get("STARAI_MODEL", "claude-opus-5-5")
CHUNK = 60

SYSTEM = (
    "Anda adalah analis keamanan aplikasi senior yang melakukan triase hasil pemindai otomatis "
    "(SAST, DAST, VA, pentest) untuk pengujian yang sudah diizinkan pemilik aset. "
    "Tugas Anda: menilai setiap temuan mentah apakah true positive atau false positive, "
    "menyesuaikan severity berdasarkan dampak nyata, dan menulis langkah perbaikan singkat yang konkret. "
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
                    "remediation": {"type": "string"},
                },
                "required": ["idx", "verdict", "severity", "reason", "remediation"],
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


def _client():
    if os.environ.get("STARAI_AI", "1") == "0":
        return None
    try:
        import anthropic
    except ImportError:
        return None
    try:
        return anthropic.Anthropic()
    except Exception:  # noqa: BLE001 - tidak ada kredensial
        return None


def _ask(client, prompt: str, schema: dict) -> dict:
    resp = client.beta.messages.create(
        model=MODEL,
        max_tokens=16000,
        system=SYSTEM,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": schema}},
        messages=[{"role": "user", "content": prompt}],
    )
    if resp.stop_reason == "refusal":
        raise RuntimeError("model menolak permintaan triase")
    if resp.stop_reason == "max_tokens":
        raise RuntimeError("respons triase terpotong (max_tokens)")
    text = next(b.text for b in resp.content if b.type == "text")
    return json.loads(text)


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
def triage(findings: list[Finding], log) -> bool:
    """Mengisi status/severity/ai_note/remediation pada tiap temuan. Return True jika memakai AI."""
    if not findings:
        return False
    client = _client()
    if client is None:
        log("Kredensial Anthropic tidak ada: triase heuristik")
        _heuristic(findings)
        return False
    try:
        for start in range(0, len(findings), CHUNK):
            chunk = findings[start:start + CHUNK]
            payload = [
                {"idx": start + i, "module": f.module, "tool": f.tool, "rule": f.rule_id, "title": f.title,
                 "severity": f.severity, "location": f.location, "evidence": f.evidence[:300], "cwe": f.cwe}
                for i, f in enumerate(chunk)
            ]
            log(f"Triase AI: temuan {start + 1}-{start + len(chunk)} dari {len(findings)}")
            data = _ask(client, "Triase temuan berikut. Kembalikan satu item untuk setiap idx.\n\n"
                        + json.dumps(payload, ensure_ascii=False), TRIAGE_SCHEMA)
            for item in data["items"]:
                i = item["idx"]
                if not (start <= i < start + len(chunk)):
                    continue
                f = findings[i]
                f.status = "verified" if item["verdict"] == "true_positive" else "false_positive"
                f.severity = item["severity"]
                f.ai_note = item["reason"]
                if item["remediation"]:
                    f.remediation = item["remediation"]
            for f in chunk:  # item yang terlewat tetap dianggap terverifikasi
                if f.status == "raw":
                    f.status = "verified"
        return True
    except Exception as e:  # noqa: BLE001
        log(f"Triase AI gagal ({e}); pakai heuristik")
        _heuristic(findings)
        return False


def summarize(verified: list[Finding], counts: dict, score: int, ctx: dict, use_ai: bool, log) -> dict:
    client = _client() if use_ai else None
    if client is None or not verified:
        return _heuristic_summary(verified, counts, score)
    top = sorted(verified, key=lambda f: SEVERITIES.index(f.severity))[:40]
    payload = {
        "proyek": ctx["project"], "mode": ctx["mode"], "modul": [MODULE_LABEL[m] for m in ctx["modules"]],
        "skor_risiko": score, "jumlah": counts,
        "temuan_teratas": [{"title": f.title, "severity": f.severity, "location": f.location, "module": f.module} for f in top],
    }
    try:
        log("AI menyusun ringkasan eksekutif dan roadmap")
        return _ask(client,
                    "Susun laporan untuk manajemen: executive_summary (3-4 kalimat, sebut jumlah per severity dan skor), "
                    "priorities (tepat 3 tindakan perbaikan paling penting minggu ini, tiap satu kalimat), "
                    "roadmap_quick (1 minggu), roadmap_medium (1 bulan), roadmap_long (kuartal).\n\n"
                    + json.dumps(payload, ensure_ascii=False), SUMMARY_SCHEMA)
    except Exception as e:  # noqa: BLE001
        log(f"Ringkasan AI gagal ({e}); pakai ringkasan heuristik")
        return _heuristic_summary(verified, counts, score)
