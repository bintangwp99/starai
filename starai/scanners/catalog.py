"""Katalog alat per modul: dipakai API (/api/tools), UI (checkbox pilihan alat), dan scanner (alat mana yang dijalankan)."""
from __future__ import annotations

from .base import has_tool

# key, label, fungsi, binary (None = bawaan StarAI), dipilih bawaan
CATALOG: dict[str, list[dict]] = {
    "SAST": [
        {"key": "semgrep", "label": "Semgrep", "bin": "semgrep", "desc": "Ribuan aturan keamanan kode multi-bahasa (OWASP Top 10)."},
        {"key": "gitleaks", "label": "Gitleaks", "bin": "gitleaks", "desc": "Secret dan kredensial yang tersimpan di kode."},
        {"key": "trivy", "label": "Trivy", "bin": "trivy", "desc": "CVE dependensi (npm, pip, composer, go, maven) dan miskonfigurasi Dockerfile/IaC."},
        {"key": "osv-scanner", "label": "OSV-Scanner", "bin": "osv-scanner", "desc": "CVE dependensi dari database OSV.dev (Google), lengkap dengan versi perbaikan."},
        {"key": "bandit", "label": "Bandit", "bin": "bandit", "desc": "Analisis keamanan khusus kode Python."},
        {"key": "builtin", "label": "Aturan bawaan StarAI", "bin": None,
         "desc": "Regex injeksi, kripto lemah, secret. Otomatis aktif bila Semgrep/Gitleaks tidak tersedia."},
    ],
    "DAST": [
        {"key": "builtin", "label": "Pemeriksaan bawaan StarAI", "bin": None,
         "desc": "Header keamanan, cookie, CORS, HTTPS/HSTS, ±40 berkas sensitif, listing direktori, error, source map, CSRF."},
        {"key": "nuclei", "label": "Nuclei", "bin": "nuclei", "desc": "Template misconfiguration, exposure, takeover, panel admin."},
        {"key": "ffuf", "label": "ffuf", "bin": "ffuf", "desc": "Temukan endpoint/berkas tersembunyi (admin, backup, .env, API) lalu ikut diperiksa."},
        {"key": "supabase", "label": "Uji backend Supabase", "bin": None,
         "desc": "Otomatis bila aplikasi memakai Supabase: RLS per tabel (tanpa login / antar-akun), storage, pendaftaran publik, kebocoran service_role."},
        {"key": "katana", "label": "katana", "bin": "katana", "desc": "Crawler yang mem-parse JavaScript: menemukan endpoint SPA (fetch/axios) dan URL tersembunyi."},
        {"key": "nikto", "label": "Nikto", "bin": "nikto", "desc": "Ribuan pengecekan web server: berkas berbahaya, versi usang, konfigurasi salah."},
        {"key": "wapiti", "label": "Wapiti (pasif)", "bin": "wapiti",
         "desc": "Modul backup, htaccess, metode HTTP, CSRF, fingerprint CMS/teknologi. Lebih lama."},
    ],
    "VA": [
        {"key": "nmap", "label": "Nmap + NSE", "bin": "nmap", "desc": "Port, versi layanan, CVE (vulners), cipher TLS, algoritma SSH, layanan tanpa auth."},
        {"key": "testssl", "label": "testssl.sh", "bin": "testssl", "desc": "Audit TLS lengkap: protokol, cipher, Heartbleed, ROBOT, POODLE, sertifikat."},
        {"key": "ssh-audit", "label": "ssh-audit", "bin": "ssh-audit", "desc": "Algoritma kex/cipher/MAC SSH yang lemah dan CVE versi OpenSSH."},
        {"key": "nuclei", "label": "Nuclei CVE/EOL/KEV", "bin": "nuclei", "desc": "Template CVE, software end-of-life, dan CISA KEV terhadap aplikasi."},
        {"key": "builtin", "label": "Pemeriksaan bawaan StarAI", "bin": None,
         "desc": "Sertifikat & TLS, versi web server/PHP, library JavaScript usang, port scan cadangan."},
        {"key": "ssh_audit", "label": "Audit server via SSH", "bin": None,
         "desc": "Butuh kredensial SSH: OS EOL, patch tertunda, sshd, firewall, fail2ban."},
    ],
    "Pentest": [
        {"key": "builtin", "label": "Mesin pentest StarAI (+ IDOR/BOLA)", "bin": None,
         "desc": "SQLi, XSS, SSTI, traversal, cmd injection, redirect, CRLF, kontrol akses, API, GraphQL, JWT, dan deteksi IDOR antar-akun."},
        {"key": "supabase", "label": "Uji backend Supabase", "bin": None,
         "desc": "Otomatis bila aplikasi memakai Supabase: RLS per tabel (tanpa login / antar-akun), storage, pendaftaran publik, kebocoran service_role."},
        {"key": "katana", "label": "katana", "bin": "katana", "desc": "Crawler yang mem-parse JavaScript: menemukan endpoint SPA (fetch/axios) dan URL tersembunyi."},
        {"key": "sqlmap", "label": "sqlmap", "bin": "sqlmap", "desc": "Konfirmasi SQL injection secara mendalam (risk 1, tanpa dump data)."},
        {"key": "dalfox", "label": "Dalfox", "bin": "dalfox", "desc": "Pemindai XSS (reflected, DOM) dengan verifikasi payload."},
        {"key": "commix", "label": "commix", "bin": "commix", "desc": "Konfirmasi command injection OS (non-destruktif, --batch)."},
        {"key": "ffuf", "label": "ffuf", "bin": "ffuf", "desc": "Temukan endpoint/berkas tersembunyi (admin, backup, API) yang memperluas uji IDOR."},
        {"key": "arjun", "label": "Arjun", "bin": "arjun", "desc": "Temukan parameter HTTP tersembunyi (user_id, account) untuk uji IDOR."},
        {"key": "zap", "label": "OWASP ZAP", "bin": "zap.sh", "desc": "Active scan menyeluruh (alternatif open-source Burp Suite). Level standar, lebih lama."},
        {"key": "nuclei", "label": "Nuclei fuzzing", "bin": "nuclei", "desc": "Template DAST/fuzzing Nuclei pada parameter (level standar)."},
        {"key": "wapiti", "label": "Wapiti (aktif)", "bin": "wapiti",
         "desc": "Modul sql, xss, exec, file, redirect, crlf, ldap. Lebih lama."},
    ],
}


def installed(entry: dict) -> bool:
    if entry["key"] == "ssh_audit":
        try:
            import paramiko  # noqa: F401, PLC0415
            return True
        except ImportError:
            return False
    return entry["bin"] is None or has_tool(entry["bin"])


def catalog() -> dict[str, list[dict]]:
    out = {}
    for mod, entries in CATALOG.items():
        rows = []
        for e in entries:
            ok = installed(e)
            default = ok and e.get("default", True)
            if mod == "SAST" and e["key"] == "builtin":
                default = not (has_tool("semgrep") and has_tool("gitleaks"))
            rows.append({"key": e["key"], "label": e["label"], "desc": e["desc"], "installed": ok, "default": default})
        out[mod] = rows
    return out


def keys(module: str) -> set[str]:
    return {e["key"] for e in CATALOG.get(module, [])}


def enabled(module: str, key: str, options: dict | None) -> bool:
    """Alat dipakai bila dipilih (atau belum ada pilihan sama sekali) dan terpasang."""
    entry = next((e for e in CATALOG.get(module, []) if e["key"] == key), None)
    if not entry or not installed(entry):
        return False
    chosen = (options or {}).get("tools", {}).get(module) if isinstance((options or {}).get("tools"), dict) else None
    if chosen is None:
        if module == "SAST" and key == "builtin":
            return not (has_tool("semgrep") and has_tool("gitleaks"))
        return entry.get("default", True)
    return key in chosen
