"""Laporan PDF (fpdf2, tanpa dependensi sistem)."""
from __future__ import annotations

from datetime import datetime

from fpdf import FPDF

from .models import FIX_DAYS, MODULE_LABEL, SEV_LABEL, SEVERITIES

BULAN = ["Januari", "Februari", "Maret", "April", "Mei", "Juni", "Juli", "Agustus", "September", "Oktober", "November", "Desember"]
MODE_LABEL = {"blackbox": "Blackbox", "greybox": "Greybox", "whitebox": "Whitebox", "hybrid": "Hibrida (Blackbox, Greybox, Whitebox)"}
SEV_RGB = {"critical": (176, 0, 32), "high": (214, 69, 0), "medium": (191, 135, 0), "low": (30, 110, 200), "info": (110, 110, 110)}
TOOLS = {"SAST": "Semgrep, Gitleaks, Trivy (jika terpasang) dan aturan bawaan StarAI",
         "DAST": "OWASP Nuclei (jika terpasang) dan pemeriksaan HTTP bawaan",
         "VA": "Nmap (jika terpasang) dan pemindai port bawaan",
         "Pentest": "Probe parameter non-destruktif (SQLi error-based, reflected XSS, open redirect)"}


def _t(s) -> str:
    s = str(s or "")
    s = s.replace("–", "-").replace("—", "-").replace("’", "'").replace("“", '"').replace("”", '"')
    return s.encode("latin-1", "replace").decode("latin-1")


def _tanggal(iso: str | None) -> str:
    d = datetime.fromisoformat(iso) if iso else datetime.now()
    return f"{d.day} {BULAN[d.month - 1]} {d.year}"


class _PDF(FPDF):
    project = ""

    def multi_cell(self, w, h=None, text="", *args, **kwargs):
        # selalu kembali ke margin kiri di baris berikutnya
        kwargs.setdefault("new_x", "LMARGIN")
        kwargs.setdefault("new_y", "NEXT")
        return super().multi_cell(w, h, text, *args, **kwargs)

    def header(self):
        if self.page_no() > 1:
            self.set_font("Helvetica", "", 8)
            self.set_text_color(120)
            self.cell(0, 6, _t(f"StarAI - Laporan Uji Keamanan - {self.project} - Rahasia"), align="R")
            self.ln(8)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120)
        self.cell(0, 6, f"Halaman {self.page_no()}", align="C")


def build_pdf(scan: dict, findings: list[dict]) -> bytes:
    s = scan["summary"] or {}
    counts = s.get("counts", {})
    verified = [f for f in findings if f["status"] == "verified"]
    verified.sort(key=lambda f: SEVERITIES.index(f["severity"]))

    pdf = _PDF(format="A4")
    pdf.project = scan["project"]
    pdf.set_auto_page_break(True, margin=16)
    pdf.set_margins(18, 16, 18)
    pdf.add_page()

    def h1(text):
        pdf.set_font("Helvetica", "B", 20); pdf.set_text_color(20); pdf.multi_cell(0, 10, _t(text)); pdf.ln(1)

    def h2(text):
        pdf.ln(3); pdf.set_font("Helvetica", "B", 13); pdf.set_text_color(20); pdf.multi_cell(0, 7, _t(text)); pdf.ln(1)

    def para(text, size=10):
        pdf.set_font("Helvetica", "", size); pdf.set_text_color(40); pdf.multi_cell(0, 5.2, _t(text), markdown=True); pdf.ln(1.5)

    pdf.set_font("Helvetica", "B", 11); pdf.set_text_color(90, 60, 200); pdf.cell(0, 6, "* StarAI"); pdf.ln(10)
    h1("Laporan Uji Keamanan")
    pdf.set_font("Helvetica", "", 10); pdf.set_text_color(100)
    pdf.cell(0, 6, _t(f"{scan['project']} - {_tanggal(scan.get('finished_at'))} - Versi 1.0 - Rahasia")); pdf.ln(10)

    h2("1. Ringkasan eksekutif")
    para(s.get("executive_summary", ""))
    para(f"Skor risiko: **{scan.get('score')}/100 ({s.get('risk_label', '-')})**. "
         f"Temuan mentah {s.get('raw_total', 0)}, disaring sebagai false positive {s.get('false_positive', 0)}, "
         f"terverifikasi **{s.get('verified_total', 0)}**.")

    pdf.set_font("Helvetica", "B", 10)
    with pdf.table(col_widths=(40, 30, 60), text_align=("LEFT", "CENTER", "LEFT"), line_height=6) as table:
        row = table.row(); [row.cell(c) for c in ("Severity", "Jumlah", "Target perbaikan")]
        pdf.set_font("Helvetica", "", 10)
        for sev in SEVERITIES:
            row = table.row()
            row.cell(SEV_LABEL[sev]); row.cell(str(counts.get(sev, 0))); row.cell(FIX_DAYS[sev])

    h2("Prioritas perbaikan")
    for i, p in enumerate(s.get("priorities", [])[:3], 1):
        para(f"{i}) {p}")

    h2("2. Ruang lingkup & metodologi")
    scope = []
    if scan.get("target_url"): scope.append(f"aplikasi web {scan['target_url']}")
    if scan.get("repo_path"): scope.append(f"repositori kode {scan['repo_path']}")
    if scan.get("server_host"): scope.append(f"server {scan['server_host']}")
    para(f"Pendekatan: **{MODE_LABEL.get(scan.get('mode'), scan.get('mode'))}**. Ruang lingkup: {', '.join(scope) or '-'}. "
         f"Modul: {', '.join(MODULE_LABEL[m] for m in scan['modules'])}. "
         "Standar acuan: OWASP Top 10, OWASP ASVS, PTES, NIST SP 800-115.")
    for m in scan["modules"]:
        para(f"- {MODULE_LABEL[m]}: {TOOLS[m]}")
    para((f"Triase temuan dilakukan oleh model bahasa ({s.get('ai_engine') or 'LLM'}) lalu dapat ditinjau penguji."
          if s.get("ai_triage") else "Triase temuan dilakukan dengan heuristik (AI tidak aktif)."))
    para(f"Izin pengujian dikonfirmasi oleh {scan.get('consent_by')} pada {scan.get('consent_at')}.", 9)

    h2("3. Rincian temuan")
    if not verified:
        para("Tidak ada temuan terverifikasi.")
    for i, f in enumerate(verified, 1):
        if pdf.will_page_break(30):
            pdf.add_page()
        r, g, b = SEV_RGB[f["severity"]]
        pdf.set_font("Helvetica", "B", 10); pdf.set_text_color(r, g, b)
        pdf.cell(22, 6, _t(SEV_LABEL[f["severity"]].upper()))
        pdf.set_text_color(20)
        pdf.multi_cell(0, 6, _t(f"{i}. {f['title']}"));
        pdf.set_font("Helvetica", "", 9); pdf.set_text_color(70)
        meta = f"Modul: {MODULE_LABEL[f['module']]} - Tool: {f['tool']} - Lokasi: {f['location']}"
        if f.get("cwe"): meta += f" - {f['cwe']}"
        pdf.multi_cell(0, 4.8, _t(meta))
        if f.get("evidence"):
            pdf.set_font("Courier", "", 8); pdf.multi_cell(0, 4.2, _t(f["evidence"][:300]))
        pdf.set_font("Helvetica", "", 9)
        if f.get("ai_note"): pdf.multi_cell(0, 4.8, _t(f"Analisis: {f['ai_note']}"))
        if f.get("remediation"): pdf.multi_cell(0, 4.8, _t(f"Perbaikan: {f['remediation']}"))
        pdf.ln(2.5)

    h2("Roadmap remediasi")
    para(f"**Quick wins (1 minggu):** {s.get('roadmap_quick', '')}")
    para(f"**Menengah (1 bulan):** {s.get('roadmap_medium', '')}")
    para(f"**Panjang (kuartal):** {s.get('roadmap_long', '')}")
    return bytes(pdf.output())
