"""DAST: pemeriksaan pasif HTTP + probe berkas sensitif, ditambah Nuclei jika terpasang."""
from __future__ import annotations

import json
import time
from urllib.parse import urljoin, urlparse

import httpx

from ..models import Finding, norm_severity
from .base import Log, has_tool, run_tool

UA = "StarAI-Scanner/1.0 (authorized security test)"
DELAY = 0.2  # jeda antar request agar tidak membebani target

SEC_HEADERS = [
    ("strict-transport-security", "Header HSTS tidak ada", "medium", "Tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", "Header Content-Security-Policy tidak ada", "medium", "Definisikan CSP yang membatasi sumber skrip."),
    ("x-content-type-options", "Header X-Content-Type-Options tidak ada", "low", "Tambahkan X-Content-Type-Options: nosniff"),
    ("x-frame-options", "Perlindungan clickjacking tidak ada", "low", "Tambahkan X-Frame-Options: DENY atau CSP frame-ancestors."),
    ("referrer-policy", "Header Referrer-Policy tidak ada", "info", "Tambahkan Referrer-Policy: strict-origin-when-cross-origin"),
]

SENSITIVE_PATHS = [
    ("/.git/HEAD", "ref:", "critical", "Repositori .git dapat diunduh publik"),
    ("/.env", "=", "critical", "Berkas .env dapat diakses publik"),
    ("/.DS_Store", "", "low", "Berkas .DS_Store terekspos"),
    ("/server-status", "Apache", "medium", "Halaman server-status Apache terbuka"),
    ("/phpinfo.php", "phpinfo", "medium", "phpinfo() terekspos"),
    ("/actuator/env", "propertySources", "high", "Spring Actuator /env terbuka"),
    ("/swagger.json", "swagger", "info", "Dokumentasi API publik (swagger.json)"),
    ("/backup.zip", "", "high", "Berkas backup dapat diunduh"),
    ("/config.json", "{", "medium", "Berkas konfigurasi dapat diakses"),
]


def _client() -> httpx.Client:
    return httpx.Client(headers={"User-Agent": UA}, timeout=10, follow_redirects=True, verify=True)


def passive_checks(url: str, client: httpx.Client, log: Log) -> list[Finding]:
    out: list[Finding] = []
    r = client.get(url)
    h = {k.lower(): v for k, v in r.headers.items()}
    for name, title, sev, fix in SEC_HEADERS:
        if name == "strict-transport-security" and not url.startswith("https"):
            continue
        if name not in h:
            out.append(Finding("DAST", "builtin-dast", f"missing-{name}", title, sev, url, remediation=fix, cwe="CWE-693"))
    if not url.startswith("https"):
        out.append(Finding("DAST", "builtin-dast", "no-https", "Aplikasi dilayani tanpa HTTPS", "high", url,
                           remediation="Paksa HTTPS dan redirect HTTP ke HTTPS.", cwe="CWE-319"))
    for k in ("server", "x-powered-by", "x-aspnet-version"):
        if k in h and any(ch.isdigit() for ch in h[k]):
            out.append(Finding("DAST", "builtin-dast", f"banner-{k}", f"Versi software terekspos di header {k}", "low", url,
                               evidence=f"{k}: {h[k]}", remediation="Sembunyikan versi pada header respons.", cwe="CWE-200"))
    if h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials", "").lower() == "true":
        out.append(Finding("DAST", "builtin-dast", "cors-credentials", "CORS wildcard dengan credentials", "high", url, cwe="CWE-942",
                           remediation="Jangan gabungkan origin * dengan credentials; whitelist origin."))
    elif h.get("access-control-allow-origin") == "*":
        out.append(Finding("DAST", "builtin-dast", "cors-wildcard", "CORS mengizinkan semua origin", "low", url, cwe="CWE-942",
                           remediation="Batasi origin ke domain yang dipercaya."))
    for c in r.headers.get_list("set-cookie"):
        low = c.lower()
        name = c.split("=", 1)[0]
        missing = [f for f in ("secure", "httponly", "samesite") if f not in low]
        if missing:
            out.append(Finding("DAST", "builtin-dast", "cookie-flags", f"Cookie {name} tanpa flag {', '.join(missing)}", "medium", url,
                               evidence=c[:160], remediation="Set Secure, HttpOnly dan SameSite pada cookie sesi.", cwe="CWE-614"))
    log(f"DAST pasif: {len(out)} temuan dari {url}")
    return out


def sensitive_files(url: str, client: httpx.Client, log: Log) -> list[Finding]:
    out: list[Finding] = []
    base = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
    baseline = client.get(urljoin(base, "/starai-not-found-check-7f3a"))
    for path, marker, sev, title in SENSITIVE_PATHS:
        time.sleep(DELAY)
        try:
            r = client.get(urljoin(base, path), follow_redirects=False)
        except httpx.HTTPError:
            continue
        if r.status_code != 200 or not r.content:
            continue
        if baseline.status_code == 200 and len(r.content) == len(baseline.content):
            continue  # soft-404
        if marker and marker.lower() not in r.text[:5000].lower():
            continue
        out.append(Finding("DAST", "builtin-dast", f"exposed{path.replace('/', '-')}", title, sev, urljoin(base, path),
                           evidence=f"HTTP 200, {len(r.content)} byte", cwe="CWE-538",
                           remediation="Blokir akses ke berkas ini di web server dan hapus dari webroot."))
    log(f"DAST berkas sensitif: {len(out)} temuan")
    return out


def nuclei_scan(url: str, log: Log) -> list[Finding]:
    code, out, err = run_tool(["nuclei", "-u", url, "-jsonl", "-silent", "-rl", "20",
                               "-severity", "critical,high,medium,low"], timeout=1800)
    res = []
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = d.get("info", {})
        res.append(Finding("DAST", "nuclei", d.get("template-id", ""), info.get("name", d.get("template-id", "")),
                           norm_severity(info.get("severity")), d.get("matched-at", url),
                           description=(info.get("description") or "")[:300],
                           remediation=(info.get("remediation") or "")[:300]))
    log(f"Nuclei: {len(res)} temuan")
    return res


def run(target_url: str, log: Log) -> list[Finding]:
    if not target_url:
        log("DAST dilewati: URL target kosong")
        return []
    findings: list[Finding] = []
    try:
        with _client() as client:
            findings += passive_checks(target_url, client, log)
            findings += sensitive_files(target_url, client, log)
    except httpx.HTTPError as e:
        log(f"DAST: target tidak dapat dihubungi ({e})")
    if has_tool("nuclei"):
        try:
            findings += nuclei_scan(target_url, log)
        except Exception as e:  # noqa: BLE001
            log(f"nuclei gagal: {e}")
    else:
        log("nuclei tidak terpasang, hanya pemeriksaan bawaan")
    return findings
