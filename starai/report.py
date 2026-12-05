"""Laporan PDF lengkap (fpdf2, tanpa dependensi sistem).

Struktur mengikuti laporan pentest profesional: sampul, daftar isi, ringkasan eksekutif, ruang lingkup & batasan,
metodologi, ringkasan temuan, rincian temuan (deskripsi, dampak, bukti, langkah reproduksi, rekomendasi, referensi),
roadmap remediasi, dan lampiran (false positive, definisi severity).
"""
from __future__ import annotations

from datetime import datetime

from fpdf import FPDF
from fpdf.fonts import FontFace

from .models import FIX_DAYS, MODULE_LABEL, MODULES, SEV_LABEL, SEVERITIES

BULAN = ["Januari", "Februari", "Maret", "April", "Mei", "Juni", "Juli", "Agustus", "September", "Oktober", "November", "Desember"]
MODE_LABEL = {"blackbox": "Blackbox", "greybox": "Greybox", "whitebox": "Whitebox", "hybrid": "Hibrida (Blackbox, Greybox, Whitebox)"}
SEV_RGB = {"critical": (176, 0, 32), "high": (214, 69, 0), "medium": (191, 135, 0), "low": (30, 110, 200), "info": (110, 110, 110)}
CVSS_RANGE = {"critical": "9.0 - 10.0", "high": "7.0 - 8.9", "medium": "4.0 - 6.9", "low": "0.1 - 3.9", "info": "0.0"}
SEV_DEF = {
    "critical": "Dapat dieksploitasi dengan mudah dan berdampak langsung pada kerahasiaan/integritas data atau pengambilalihan sistem.",
    "high": "Berdampak signifikan; eksploitasi membutuhkan sedikit prasyarat.",
    "medium": "Berdampak terbatas atau membutuhkan kondisi tertentu untuk dieksploitasi.",
    "low": "Risiko kecil; praktik terbaik keamanan yang belum diterapkan.",
    "info": "Informasi untuk konteks; tidak langsung dapat dieksploitasi.",
}
PREFIX = {"SAST": "SAS", "DAST": "DAS", "VA": "VA", "Pentest": "PEN"}
# Judul sampul per modul: (judul pendek, judul sampul baris 1, baris 2)
TITLES = {
    "SAST": ("Laporan SAST", "Laporan SAST", "Static Application Security Testing"),
    "DAST": ("Laporan DAST", "Laporan DAST", "Dynamic Application Security Testing"),
    "VA": ("Laporan VA", "Laporan Vulnerability Assessment", "Aplikasi & Server"),
    "Pentest": ("Laporan Pentest", "Laporan Penetration Testing", "Aplikasi Web & API"),
}


def report_title(modules: list[str]) -> tuple[str, str, str]:
    if len(modules) == 1 and modules[0] in TITLES:
        return TITLES[modules[0]]
    return ("Laporan Uji Keamanan", "Laporan Uji Keamanan",
            " + ".join(m for m in MODULES if m in modules) if modules else "Aplikasi & Infrastruktur")


def report_filename(project: str, modules: list[str]) -> str:
    """Contoh: StarAI_DAST_starjastip.pdf, StarAI_SAST-DAST-VA-Pentest_starjastip.pdf"""
    import re  # noqa: PLC0415
    kind = "-".join(m for m in MODULES if m in modules) or "Laporan"
    name = re.sub(r"[^A-Za-z0-9.-]+", "_", project).strip("_") or "aplikasi"
    return f"StarAI_{kind}_{name}.pdf"
METHOD = {
    "SAST": ("Static Application Security Testing (whitebox)",
             "Analisis kode sumber tanpa menjalankan aplikasi: pola kode berbahaya (injeksi, eval, kripto lemah), secret/kredensial "
             "yang tersimpan di repositori, dependensi pihak ketiga dengan CVE, dan miskonfigurasi IaC/Dockerfile.",
             "Semgrep (aturan komunitas OWASP), Gitleaks, Trivy fs, OSV-Scanner, Bandit, aturan bawaan StarAI"),
    "DAST": ("Dynamic Application Security Testing (blackbox/greybox)",
             "Penjelajahan aplikasi yang berjalan (opsional dengan login), lalu pemeriksaan konfigurasi keamanan HTTP di setiap halaman: "
             "header keamanan, cookie, CORS, HTTPS/HSTS, berkas sensitif yang terekspos, listing direktori, kebocoran error, "
             "source map, metode HTTP, token CSRF, dan template Nuclei (misconfiguration, exposure, takeover).",
             "Crawler StarAI, OWASP Nuclei, Nikto, Wapiti, pemeriksaan HTTP bawaan"),
    "VA": ("Vulnerability Assessment aplikasi & server",
           "Pemetaan port dan layanan (Nmap -sV), pencocokan versi layanan ke basis data CVE (NSE vulners), konfigurasi TLS & sertifikat, "
           "algoritma SSH, layanan tanpa autentikasi (Redis/MongoDB/Memcached), komponen web dan library JavaScript usang, template "
           "Nuclei CVE/EOL/KEV, serta audit terautentikasi via SSH (OS EOL, patch tertunda, konfigurasi SSH, firewall) bila kredensial diberikan.",
           "Nmap + NSE, testssl.sh, ssh-audit, Nuclei, audit SSH StarAI, pemeriksaan TLS bawaan"),
    "Pentest": ("Penetration testing terpandu (PTES / OWASP WSTG)",
                "Uji aktif terkontrol pada setiap titik input yang ditemukan (parameter URL, form, endpoint API dari JavaScript): "
                "SQL injection (error, boolean, time-based), XSS reflected, SSTI, path traversal, command injection, open redirect, "
                "CRLF injection, kontrol akses (akses halaman terproteksi tanpa login), paparan API tanpa autentikasi, GraphQL "
                "introspection, analisis JWT, dan perlindungan brute force login. Payload non-destruktif.",
                "Mesin pentest StarAI, sqlmap, Dalfox, Wapiti, Nuclei mode DAST (fuzzing)"),
}


def _t(s) -> str:
    s = str(s or "")
    for a, b in (("–", "-"), ("—", "-"), ("’", "'"), ("‘", "'"), ("“", '"'), ("”", '"'), ("…", "..."), ("•", "-"), ("→", "->"),
                 ("\t", "    "), ("≥", ">="), ("≤", "<=")):
        s = s.replace(a, b)
    return s.encode("latin-1", "replace").decode("latin-1")


def _tanggal(iso: str | None) -> str:
    d = datetime.fromisoformat(iso) if iso else datetime.now()
    return f"{d.day} {BULAN[d.month - 1]} {d.year}"


def _waktu(iso: str | None) -> str:
    if not iso:
        return "-"
    d = datetime.fromisoformat(iso)
    return f"{_tanggal(iso)} {d:%H:%M}"


class _PDF(FPDF):
    project = ""
    doc_id = ""

    def multi_cell(self, w, h=None, text="", *args, **kwargs):
        kwargs.setdefault("new_x", "LMARGIN")
        kwargs.setdefault("new_y", "NEXT")
        return super().multi_cell(w, h, text, *args, **kwargs)

    def header(self):
        if self.page_no() > 1:
            self.set_font("Helvetica", "", 8)
            self.set_text_color(120)
            self.cell(0, 6, _t(f"StarAI | {self.title_short} | {self.project} | {self.doc_id} | RAHASIA"), align="R")
            self.ln(8)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120)
        self.cell(0, 6, f"Halaman {self.page_no()} dari {{nb}}", align="C")


# ---------------- konteks laporan ----------------
def context_from_scan(scan: dict, findings: list[dict]) -> dict:
    s = scan["summary"] or {}
    opts = scan.get("options") or {}
    return {
        "project": scan["project"], "doc_id": f"STARAI-{scan['id']:05d}", "date": scan.get("finished_at"),
        "score": scan.get("score") or 0, "summary": s, "modules": scan["modules"], "mode": scan.get("mode"),
        "scans": [scan], "findings": findings, "prepared_by": scan.get("created_by") or "-",
        "scope": _scope([scan]), "auth": [opts["auth_info"]] if opts.get("auth_info") else [],
    }


def context_from_overview(ov: dict) -> dict:
    scans = ov["scans"]
    s = {k: ov[k] for k in ("counts", "by_module", "raw_total", "false_positive", "verified_total", "risk_label",
                            "previous_score", "priorities", "ai_triage", "ai_engine")}
    texts = [x["summary"] for x in scans if x["summary"].get("executive_summary") and x["summary"].get("ai_triage")]
    s["executive_summary"] = (
        f"Laporan ini menggabungkan hasil terbaru setiap modul untuk proyek {ov['project']} ({len(scans)} sesi pengujian). "
        f"Ditemukan {ov['verified_total']} temuan terverifikasi: "
        + ", ".join(f"{ov['counts'][k]} {SEV_LABEL[k]}" for k in SEVERITIES)
        + f". Skor risiko gabungan {ov['score']}/100 ({ov['risk_label']}). "
        + " ".join(t["executive_summary"] for t in texts[-2:])
    )
    for k, default in (("roadmap_quick", "Tutup seluruh temuan Critical."), ("roadmap_medium", "Selesaikan temuan High."),
                       ("roadmap_long", "Integrasikan pengujian keamanan ke CI/CD.")):
        s[k] = " ".join(dict.fromkeys(t.get(k, "") for t in texts if t.get(k))) or default
    mods = [m for m in MODULES if m in ov["modules"]]
    auth = sorted({x["options"].get("auth_info") for x in scans if x.get("options", {}).get("auth_info")})
    return {
        "project": ov["project"], "doc_id": f"STARAI-P{max(x['id'] for x in scans):05d}", "date": ov["last_at"],
        "score": ov["score"], "summary": s, "modules": mods, "mode": scans[-1].get("mode"), "scans": scans,
        "findings": ov["findings"], "prepared_by": ", ".join(sorted({x.get("created_by") or "-" for x in scans})),
        "scope": _scope(scans), "auth": auth,
    }


def _scope(scans: list[dict]) -> list[tuple[str, str]]:
    rows = []
    for key, label in (("target_url", "Aplikasi web"), ("repo_path", "Repositori kode"), ("server_host", "Server / host")):
        vals = sorted({x.get(key) for x in scans if x.get(key)})
        for v in vals:
            rows.append((label, v))
    return rows


# ---------------- pembangun PDF ----------------
def build_pdf(scan: dict, findings: list[dict]) -> bytes:
    return build_report(context_from_scan(scan, findings))


TOC_TOP, TOC_BOTTOM = 26, 297 - 20
TOC_H = {0: 6.5, 1: 5.6}


def _toc_layout(entries: list[tuple[int, str, int]]) -> list[list[tuple[int, str, int]]]:
    """Bagi entri daftar isi per halaman (judul 'Daftar Isi' 22 mm di halaman pertama)."""
    pages, cur, y = [], [], TOC_TOP + 22
    for e in entries:
        h = TOC_H[e[0]]
        if y + h > TOC_BOTTOM:
            pages.append(cur)
            cur, y = [], TOC_TOP + 10
        cur.append(e)
        y += h
    pages.append(cur)
    return pages


def build_report(ctx: dict) -> bytes:
    """Dua tahap: tahap 1 mencatat halaman setiap bagian, tahap 2 menulis daftar isi dengan nomor halaman yang pasti.

    Tidak memakai insert_toc_placeholder fpdf2 karena perilakunya berubah antar versi (halaman kosong / judul terpotong).
    """
    sections: list[tuple[int, str, int]] = []
    _build(ctx, None, sections)
    return _build(ctx, _toc_layout(sections), [])


def _build(ctx: dict, toc: list | None, sections: list) -> bytes:
    s = ctx["summary"] or {}
    counts = s.get("counts", {})
    findings = ctx["findings"]
    verified = sorted([f for f in findings if f["status"] == "verified"],
                      key=lambda f: (SEVERITIES.index(f["severity"]), -_num(f.get("cvss"))))
    fps = [f for f in findings if f["status"] == "false_positive"]
    seq: dict[str, int] = {}
    for f in verified:
        seq[f["module"]] = seq.get(f["module"], 0) + 1
        f["_id"] = f"{PREFIX.get(f['module'], 'F')}-{seq[f['module']]:03d}"

    pdf = _PDF(format="A4")
    pdf.project, pdf.doc_id = ctx["project"], ctx["doc_id"]
    t_short, t_line1, t_line2 = report_title(ctx["modules"])
    pdf.title_short = t_short
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(True, margin=16)
    pdf.set_margins(18, 16, 18)
    pdf.set_title(_t(f"{t_short} - {ctx['project']}"))
    pdf.set_author("StarAI")
    W = pdf.epw

    def h1(text):
        pdf.start_section(_t(text), level=0)
        sections.append((0, _t(text), pdf.page_no()))
        pdf.set_font("Helvetica", "B", 16); pdf.set_text_color(15, 30, 45); pdf.multi_cell(0, 9, _t(text))
        pdf.set_draw_color(15, 30, 45); pdf.set_line_width(0.6); pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + W, pdf.get_y())
        pdf.ln(3)

    def h2(text, toc=True):
        if toc:
            pdf.start_section(_t(text), level=1)
            sections.append((1, _t(text), pdf.page_no()))
        pdf.ln(2); pdf.set_font("Helvetica", "B", 12); pdf.set_text_color(15, 30, 45); pdf.multi_cell(0, 7, _t(text)); pdf.ln(1)

    def para(text, size=10, style=""):
        pdf.set_font("Helvetica", style, size); pdf.set_text_color(40); pdf.multi_cell(0, 5.2, _t(text), markdown=True); pdf.ln(1.5)

    def label(text):
        pdf.set_font("Helvetica", "B", 9); pdf.set_text_color(15, 30, 45); pdf.multi_cell(0, 5, _t(text))

    def body(text, size=9):
        pdf.set_font("Helvetica", "", size); pdf.set_text_color(40); pdf.multi_cell(0, 4.7, _t(text)); pdf.ln(1.2)

    def code(text):
        pdf.set_font("Courier", "", 8); pdf.set_text_color(30); pdf.set_fill_color(240, 243, 246)
        pdf.multi_cell(0, 4, _t(text), fill=True, border=0, padding=(1.5, 2)); pdf.ln(1.2)

    head = FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=(15, 30, 45))

    def table(widths, size=9, **kw):
        """Tabel dengan gaya seragam; reset font/warna agar tidak mewarisi state sebelumnya."""
        pdf.set_font("Helvetica", "", size); pdf.set_text_color(30); pdf.set_fill_color(255, 255, 255)
        pdf.set_draw_color(200, 205, 210); pdf.set_line_width(0.2)
        kw.setdefault("text_align", "LEFT"); kw.setdefault("line_height", 5.2)
        kw.setdefault("cell_fill_color", (255, 255, 255)); kw.setdefault("cell_fill_mode", "ALL")
        return pdf.table(col_widths=widths, **kw)

    # ===== sampul =====
    pdf.add_page()
    pdf.set_fill_color(8, 16, 24); pdf.rect(0, 0, 210, 297, "F")
    pdf.set_fill_color(57, 255, 159); pdf.rect(0, 0, 6, 297, "F")
    pdf.set_xy(22, 40); pdf.set_font("Courier", "B", 14); pdf.set_text_color(57, 255, 159); pdf.cell(0, 8, "* STARAI // SECURITY OPS")
    pdf.set_xy(22, 70); pdf.set_font("Helvetica", "B", 30); pdf.set_text_color(255)
    pdf.multi_cell(170, 13, _t(t_line1), new_x="LEFT")
    pdf.set_x(22); pdf.set_font("Helvetica", "B", 20); pdf.set_text_color(200, 215, 225)
    pdf.multi_cell(170, 10, _t(t_line2), new_x="LEFT")
    pdf.set_x(22); pdf.set_font("Helvetica", "", 15); pdf.set_text_color(34, 211, 238); pdf.multi_cell(170, 9, _t(ctx["project"]), new_x="LEFT")
    pdf.ln(10)
    rows = [("Nomor dokumen", ctx["doc_id"]), ("Tanggal", _tanggal(ctx["date"])), ("Versi", "1.0"),
            ("Klasifikasi", "RAHASIA - hanya untuk pihak yang berwenang"), ("Disusun oleh", f"StarAI ({ctx['prepared_by']})"),
            ("Modul", ", ".join(MODULE_LABEL[m] for m in ctx["modules"])),
            ("Skor risiko", f"{ctx['score']}/100 ({s.get('risk_label', '-')})")]
    for k, v in rows:
        pdf.set_x(22); pdf.set_font("Helvetica", "B", 10); pdf.set_text_color(140, 160, 175); pdf.cell(42, 7, _t(k))
        pdf.set_font("Helvetica", "", 10); pdf.set_text_color(235); pdf.multi_cell(126, 7, _t(v), new_x="LEFT")
        pdf.set_x(22)
    pdf.set_xy(22, 255); pdf.set_font("Helvetica", "", 8); pdf.set_text_color(130, 150, 165)
    pdf.multi_cell(168, 4.2, _t("Dokumen ini berisi informasi kerentanan yang sensitif. Jangan disebarluaskan di luar pihak yang "
                                 "bertanggung jawab atas aset yang diuji. Pengujian dilakukan atas izin pemilik aset."), new_x="LEFT")

    # ===== daftar isi =====
    # Tahap 1 (toc=None) tetap menyisakan 1 halaman agar nomor halaman isi sama dengan tahap 2 + (jumlah halaman TOC - 1)
    toc_pages = toc or [[]]
    shift = len(toc_pages) - 1 if toc is not None else 0
    for i, chunk in enumerate(toc_pages):
        pdf.add_page()
        pdf.set_xy(pdf.l_margin, TOC_TOP)
        if i == 0:
            pdf.set_font("Helvetica", "B", 18); pdf.set_text_color(15, 30, 45); pdf.cell(W, 10, "Daftar Isi")
            pdf.set_draw_color(15, 30, 45); pdf.set_line_width(0.6); pdf.line(pdf.l_margin, TOC_TOP + 12, pdf.l_margin + W, TOC_TOP + 12)
            pdf.set_xy(pdf.l_margin, TOC_TOP + 22)
        else:
            pdf.set_xy(pdf.l_margin, TOC_TOP + 10)
        for level, name, page in chunk:
            page += shift
            h = TOC_H[level]
            pdf.set_font("Helvetica", "B" if level == 0 else "", 10 if level == 0 else 9)
            pdf.set_text_color(30 if level == 0 else 80)
            indent = 0 if level == 0 else 6
            link = pdf.add_link(page=page)
            pdf.set_x(pdf.l_margin + indent)
            while pdf.get_string_width(name) > W - indent - 18 and len(name) > 10:
                name = name[:-4].rstrip() + "..."
            name_w = pdf.get_string_width(name)
            pdf.cell(name_w + 1, h, name, link=link)
            # garis titik-titik penuntun ke nomor halaman
            dots_w = W - indent - name_w - 13
            if dots_w > 4:
                pdf.set_text_color(170)
                pdf.cell(dots_w, h, "." * int(dots_w / max(pdf.get_string_width("."), 0.1)), align="R")
                pdf.set_text_color(30 if level == 0 else 80)
            pdf.set_x(pdf.l_margin + W - 12)
            pdf.cell(12, h, str(page), align="R", link=link)
            pdf.ln(h)

    # ===== 1. ringkasan eksekutif =====
    pdf.add_page()
    h1("1. Ringkasan Eksekutif")
    para(s.get("executive_summary", ""))
    prev = s.get("previous_score")
    delta = ("pengujian pertama untuk proyek ini" if prev is None else "sama dengan pengujian sebelumnya" if prev == ctx["score"]
             else f"{'naik' if ctx['score'] > prev else 'turun'} {abs(ctx['score'] - prev)} poin dari pengujian sebelumnya ({prev})")
    para(f"Skor risiko: **{ctx['score']}/100 ({s.get('risk_label', '-')})**, {delta}. Dari {s.get('raw_total', 0)} temuan mentah, "
         f"{s.get('false_positive', 0)} disaring sebagai false positive sehingga tersisa **{s.get('verified_total', 0)}** temuan terverifikasi.")
    # grafik batang severity
    h2("Distribusi severity")
    mx = max([counts.get(k, 0) for k in SEVERITIES] + [1])
    y0 = pdf.get_y() + 1
    for i, k in enumerate(SEVERITIES):
        y = y0 + i * 7
        pdf.set_xy(pdf.l_margin, y); pdf.set_font("Helvetica", "B", 9); pdf.set_text_color(*SEV_RGB[k]); pdf.cell(22, 5.5, SEV_LABEL[k])
        pdf.set_fill_color(235, 238, 241); pdf.rect(pdf.l_margin + 24, y + 0.5, 110, 4.5, "F")
        pdf.set_fill_color(*SEV_RGB[k]); pdf.rect(pdf.l_margin + 24, y + 0.5, max(0.8, 110 * counts.get(k, 0) / mx), 4.5, "F")
        pdf.set_xy(pdf.l_margin + 137, y); pdf.set_text_color(30); pdf.cell(12, 5.5, str(counts.get(k, 0)))
        pdf.set_font("Helvetica", "", 8); pdf.set_text_color(110); pdf.cell(0, 5.5, _t(f"perbaikan: {FIX_DAYS[k].lower()}"))
    pdf.set_xy(pdf.l_margin, y0 + 5 * 7 + 2)
    h2("Temuan per modul")
    with table((52, 24, 22, 22, 22, 32), text_align=("LEFT", "CENTER", "CENTER", "CENTER", "CENTER", "LEFT"),
                   line_height=5.5, headings_style=head) as t:
        r = t.row()
        for c in ("Modul", "Terverifikasi", "Critical", "High", "Med/Low", "Sesi uji"):
            r.cell(c)
        for m in ctx["modules"]:
            fm = [f for f in verified if f["module"] == m]
            sc = next((x for x in reversed(ctx["scans"]) if m in x["modules"]), None)
            r = t.row()
            r.cell(_t(MODULE_LABEL[m])); r.cell(str(len(fm)))
            r.cell(str(sum(f["severity"] == "critical" for f in fm))); r.cell(str(sum(f["severity"] == "high" for f in fm)))
            r.cell(str(sum(f["severity"] in ("medium", "low") for f in fm)))
            r.cell(_t(f"#{sc['id']} {_tanggal(sc.get('finished_at'))}") if sc else "-")
    pdf.ln(3)
    h2("Prioritas perbaikan minggu ini")
    for i, p in enumerate(s.get("priorities", [])[:3], 1):
        para(f"**{i}.** {p}")
    if not s.get("priorities"):
        para("Tidak ada temuan prioritas.")

    # ===== 2. ruang lingkup =====
    pdf.add_page()
    h1("2. Ruang Lingkup & Batasan")
    h2("Target pengujian")
    with table((45, 129), line_height=5.5, headings_style=head) as t:
        r = t.row(); r.cell("Jenis"); r.cell("Target")
        for k, v in ctx["scope"] or [("-", "-")]:
            r = t.row(); r.cell(_t(k)); r.cell(_t(v))
    pdf.ln(2)
    h2("Sesi pengujian")
    with table((16, 50, 38, 38, 32), line_height=5.5, headings_style=head) as t:
        r = t.row()
        for c in ("ID", "Modul", "Mulai", "Selesai", "Penanggung jawab"):
            r.cell(c)
        for x in ctx["scans"]:
            r = t.row(); r.cell(f"#{x['id']}"); r.cell(_t(", ".join(MODULE_LABEL[m] for m in x["modules"])))
            r.cell(_t(_waktu(x.get("started_at")))); r.cell(_t(_waktu(x.get("finished_at")))); r.cell(_t(x.get("consent_by") or "-"))
    pdf.ln(2)
    h2("Autentikasi & izin")
    para("Pengujian terautentikasi: " + ("; ".join(ctx["auth"]) if ctx["auth"] else "tidak (hanya permukaan publik / tanpa login)")
         + ". Nilai kredensial tidak disimpan oleh StarAI.")
    for x in ctx["scans"]:
        para(f"Izin pengujian sesi #{x['id']} dikonfirmasi oleh {x.get('consent_by')} pada {_waktu(x.get('consent_at'))}.", 9)
    h2("Batasan")
    para("- Pengujian otomatis dan semi-otomatis pada satu titik waktu; perubahan setelah tanggal pengujian tidak tercakup.\n"
         "- Payload bersifat non-destruktif: tidak ada penghapusan/pengubahan data, uji beban (DoS), rekayasa sosial, atau "
         "uji fisik.\n- Temuan berbasis versi (CVE) dapat berupa false positive bila patch di-backport oleh distro.\n"
         "- Area di balik login hanya diuji bila kredensial diberikan; logika bisnis kompleks tetap memerlukan uji manual.", 9)

    # ===== 3. metodologi =====
    pdf.add_page()
    h1("3. Metodologi")
    para(f"Pendekatan: **{MODE_LABEL.get(ctx['mode'], ctx['mode'])}**. Acuan: OWASP Top 10 2021, OWASP ASVS 4.0, OWASP WSTG, "
         "PTES (Penetration Testing Execution Standard), NIST SP 800-115, dan CVSS v3.1 untuk penilaian severity.")
    para("Tahapan: (1) perencanaan & konfirmasi izin, (2) pengumpulan informasi & pemetaan permukaan serangan, (3) pemindaian "
         "dan pengujian per modul, (4) triase & verifikasi temuan, (5) penilaian risiko, (6) pelaporan & rekomendasi.")
    for m in ctx["modules"]:
        title, desc, tools = METHOD[m]
        h2(f"{MODULE_LABEL[m]}: {title}", toc=False)
        body(desc)
        body(f"Alat: {tools}.")
    used_tools = sorted({f["tool"] for f in findings})
    if used_tools:
        body(f"Mesin yang menghasilkan temuan pada laporan ini: {', '.join(used_tools)}.")
    h2("Triase temuan")
    para((f"Setiap temuan mentah ditriase oleh model bahasa ({s.get('ai_engine') or 'LLM'}) untuk menyaring false positive, "
          "mengkalibrasi severity, menjelaskan dampak, dan menyusun rekomendasi; lalu dapat ditinjau ulang oleh penguji di dashboard."
          if s.get("ai_triage") else
          "Triase dilakukan dengan heuristik (deduplikasi, pengecualian kode tes/contoh) karena AI tidak aktif saat pengujian. "
          "Penguji dapat menandai false positive secara manual di dashboard."))
    h2("Definisi severity")
    with table((24, 26, 26, 98), line_height=5, headings_style=head) as t:
        r = t.row()
        for c in ("Severity", "CVSS v3.1", "Target", "Definisi"):
            r.cell(c)
        for k in SEVERITIES:
            r = t.row(); r.cell(SEV_LABEL[k], style=FontFace(emphasis="BOLD", color=SEV_RGB[k])); r.cell(CVSS_RANGE[k])
            r.cell(_t(FIX_DAYS[k])); r.cell(_t(SEV_DEF[k]))
    para("Skor risiko 0-100 dihitung dari bobot temuan terverifikasi (Critical 20, High 8, Medium 3, Low 1) dengan fungsi "
         "saturasi 100 x (1 - e^(-bobot/60)), sehingga banyak temuan Low tidak menutupi temuan berat.", 8.5)

    # ===== 4. ringkasan temuan =====
    pdf.add_page()
    h1("4. Ringkasan Temuan")
    if not verified:
        para("Tidak ada temuan terverifikasi.")
    else:
        with table((17, 64, 18, 15, 60), size=8, line_height=4.6, headings_style=head,
                       text_align=("LEFT", "LEFT", "LEFT", "CENTER", "LEFT")) as t:
            r = t.row()
            for c in ("ID", "Temuan", "Severity", "CVSS", "Lokasi"):
                r.cell(c)
            for f in verified:
                r = t.row(); r.cell(f["_id"]); r.cell(_t(f["title"][:140]))
                r.cell(SEV_LABEL[f["severity"]], style=FontFace(emphasis="BOLD", color=SEV_RGB[f["severity"]]))
                r.cell(_t(f.get("cvss") or "-")); r.cell(_t(f["location"][:110]))

    # ===== 5. rincian temuan =====
    pdf.add_page()
    h1("5. Rincian Temuan")
    for f in verified:
        if pdf.will_page_break(60):
            pdf.add_page()
        pdf.start_section(_t(f"{f['_id']} {f['title'][:80]}"), level=1)
        sections.append((1, _t(f"{f['_id']} {f['title'][:70]}"), pdf.page_no()))
        rgb = SEV_RGB[f["severity"]]
        y = pdf.get_y()
        pdf.set_fill_color(*rgb); pdf.rect(pdf.l_margin, y, 1.6, 9, "F")
        pdf.set_xy(pdf.l_margin + 4, y); pdf.set_font("Helvetica", "B", 11); pdf.set_text_color(15, 30, 45)
        pdf.multi_cell(W - 4, 5.5, _t(f"{f['_id']}  {f['title']}"))
        pdf.ln(1.5)
        pdf.set_font("Helvetica", "", 8.5)
        meta = [("Severity", f"{SEV_LABEL[f['severity']]} (target perbaikan {FIX_DAYS[f['severity']]})"),
                ("CVSS v3.1", (f.get("cvss") or "-") + ("" if f["tool"] in ("nuclei", "trivy", "nmap-vulners") else " (estimasi)")),
                ("OWASP", f.get("owasp") or "-"), ("CWE", f.get("cwe") or "-"),
                ("Modul / alat", f"{MODULE_LABEL[f['module']]} / {f['tool']} ({f['rule_id']})"),
                ("Lokasi", f["location"])]
        if f.get("param"):
            meta.append(("Parameter / komponen", f["param"]))
        with table((36, 138), line_height=4.6, first_row_as_headings=False,
                       borders_layout="HORIZONTAL_LINES", padding=1) as t:
            for k, v in meta:
                r = t.row()
                r.cell(_t(k), style=FontFace(emphasis="BOLD", color=(70, 80, 90)))
                r.cell(_t(v), style=FontFace(color=rgb, emphasis="BOLD") if k == "Severity" else None)
        pdf.ln(2)
        desc = f.get("description") if f.get("description") and f.get("description") != f["title"] else ""
        if desc:
            label("Deskripsi"); body(desc)
        if f.get("impact"):
            label("Dampak"); body(f["impact"])
        if f.get("evidence"):
            label("Bukti"); code(f["evidence"][:1500])
        if f.get("steps"):
            label("Langkah reproduksi"); code(f["steps"][:1200])
        if f.get("remediation"):
            label("Rekomendasi perbaikan"); body(f["remediation"])
        if f.get("ai_note"):
            label("Analisis triase"); body(f["ai_note"])
        refs = [r for r in (f.get("references") or "").splitlines() if r.strip()]
        if refs:
            label("Referensi")
            pdf.set_font("Helvetica", "", 8); pdf.set_text_color(20, 90, 160)
            for ref in refs[:8]:
                pdf.multi_cell(0, 4.2, _t(f"- {ref}"), link=ref if ref.startswith("http") else "")
            pdf.set_text_color(40)
        pdf.ln(2); pdf.set_draw_color(210, 215, 220); pdf.set_line_width(0.2)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + W, pdf.get_y()); pdf.ln(4)
    if not verified:
        para("Tidak ada temuan terverifikasi.")

    # ===== 6. roadmap =====
    pdf.add_page()
    h1("6. Roadmap Remediasi")
    phases = [("Quick wins - 1 minggu", s.get("roadmap_quick", ""), ("critical",)),
              ("Menengah - 1 bulan", s.get("roadmap_medium", ""), ("high",)),
              ("Jangka panjang - 1 kuartal", s.get("roadmap_long", ""), ("medium", "low"))]
    for title, text, sevs in phases:
        h2(title)
        if text:
            body(text)
        ids = [f"{f['_id']} ({f['title'][:60]})" for f in verified if f["severity"] in sevs]
        if ids:
            body("Temuan terkait: " + "; ".join(ids[:25]) + (" ..." if len(ids) > 25 else ""), 8.5)
    h2("Rekomendasi umum")
    body("- Jadwalkan pengujian ulang (retest) setelah perbaikan untuk memverifikasi penutupan temuan.\n"
         "- Integrasikan SAST, secret scanning, dan pemindaian dependensi di pipeline CI/CD agar regresi tertangkap lebih awal.\n"
         "- Terapkan patch management rutin untuk OS, web server, dan dependensi aplikasi.\n"
         "- Aktifkan logging & monitoring keamanan (login gagal, error 5xx, akses admin) dan siapkan prosedur respons insiden.\n"
         "- Lakukan pentest manual berkala untuk logika bisnis yang tidak tercakup pengujian otomatis.")

    # ===== lampiran =====
    pdf.add_page()
    h1("Lampiran A. Temuan yang Disaring (False Positive)")
    if not fps:
        para("Tidak ada temuan yang disaring.")
    else:
        with table((58, 56, 60), size=8, line_height=4.4, headings_style=head) as t:
            r = t.row()
            for c in ("Temuan", "Lokasi", "Alasan"):
                r.cell(c)
            for f in fps[:200]:
                r = t.row(); r.cell(_t(f["title"][:120])); r.cell(_t(f["location"][:100])); r.cell(_t((f.get("ai_note") or "-")[:200]))
    h1("Lampiran B. Penafian")
    para("Laporan ini disusun berdasarkan pengujian dalam ruang lingkup dan waktu yang disebutkan. Tidak ditemukannya kerentanan "
         "tidak menjamin sistem bebas kerentanan. Rekomendasi perlu disesuaikan dengan konteks bisnis dan diuji di lingkungan "
         "staging sebelum diterapkan di produksi.", 9)
    return bytes(pdf.output())


def _num(v) -> float:
    try:
        return float(v or 0)
    except ValueError:
        return 0.0
