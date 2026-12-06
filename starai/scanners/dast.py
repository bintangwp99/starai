"""DAST: crawling (opsional dengan login) + pemeriksaan konfigurasi HTTP pada setiap halaman,
probe berkas sensitif, CORS, cookie, source map, listing direktori, dan Nuclei (tanpa template CVE,
yang dijalankan di modul VA) jika terpasang.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

import httpx

from ..models import Finding, norm_severity
from .base import Log, has_tool, run_tool  # noqa: F401
from .catalog import enabled
from .web import DELAY, UA, AuthConfig, SiteMap, crawl, login, new_client, redact

__all__ = ["run", "UA", "DELAY", "nuclei_scan"]

SEC_HEADERS = [
    ("strict-transport-security", "Header HSTS tidak ada", "medium", "CWE-319",
     "Tambahkan `Strict-Transport-Security: max-age=31536000; includeSubDomains` di web server/reverse proxy."),
    ("content-security-policy", "Header Content-Security-Policy tidak ada", "medium", "CWE-693",
     "Definisikan CSP, mis. `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`."),
    ("x-content-type-options", "Header X-Content-Type-Options tidak ada", "low", "CWE-693",
     "Tambahkan `X-Content-Type-Options: nosniff`."),
    ("x-frame-options", "Perlindungan clickjacking tidak ada", "medium", "CWE-1021",
     "Tambahkan `X-Frame-Options: DENY` atau CSP `frame-ancestors 'none'`."),
    ("referrer-policy", "Header Referrer-Policy tidak ada", "low", "CWE-200",
     "Tambahkan `Referrer-Policy: strict-origin-when-cross-origin`."),
    ("permissions-policy", "Header Permissions-Policy tidak ada", "info", "CWE-693",
     "Batasi fitur browser, mis. `Permissions-Policy: camera=(), microphone=(), geolocation=()`."),
]

# (path, penanda isi, severity, judul)
SENSITIVE_PATHS = [
    ("/.git/HEAD", "ref:", "critical", "Repositori .git dapat diunduh publik"),
    ("/.git/config", "[core]", "critical", "Konfigurasi .git dapat diunduh publik"),
    ("/.svn/entries", "", "high", "Metadata SVN terekspos"),
    ("/.env", "=", "critical", "Berkas .env dapat diakses publik"),
    ("/.env.local", "=", "critical", "Berkas .env.local dapat diakses publik"),
    ("/.env.production", "=", "critical", "Berkas .env.production dapat diakses publik"),
    ("/config.json", "{", "medium", "Berkas konfigurasi config.json dapat diakses"),
    ("/config.php.bak", "<?php", "critical", "Backup konfigurasi PHP dapat diunduh"),
    ("/wp-config.php.bak", "DB_", "critical", "Backup wp-config.php dapat diunduh"),
    ("/web.config", "<configuration", "high", "web.config dapat diunduh"),
    ("/.htpasswd", ":", "high", "Berkas .htpasswd dapat diunduh"),
    ("/.npmrc", "registry", "high", "Berkas .npmrc (bisa berisi token) dapat diunduh"),
    ("/.aws/credentials", "aws_access_key_id", "critical", "Kredensial AWS dapat diunduh"),
    ("/id_rsa", "PRIVATE KEY", "critical", "Private key SSH dapat diunduh"),
    ("/docker-compose.yml", "services", "high", "docker-compose.yml dapat diunduh"),
    ("/Dockerfile", "FROM", "low", "Dockerfile dapat diunduh"),
    ("/package.json", "\"dependencies\"", "low", "package.json terekspos (daftar dependensi & versi)"),
    ("/composer.json", "\"require\"", "low", "composer.json terekspos (daftar dependensi & versi)"),
    ("/.DS_Store", "", "low", "Berkas .DS_Store terekspos"),
    ("/backup.zip", "", "high", "Berkas backup.zip dapat diunduh"),
    ("/backup.sql", "INSERT", "critical", "Dump database backup.sql dapat diunduh"),
    ("/dump.sql", "INSERT", "critical", "Dump database dump.sql dapat diunduh"),
    ("/database.sql", "INSERT", "critical", "Dump database database.sql dapat diunduh"),
    ("/server-status", "Apache", "medium", "Halaman server-status Apache terbuka"),
    ("/server-info", "Apache", "medium", "Halaman server-info Apache terbuka"),
    ("/nginx_status", "Active connections", "low", "Halaman status nginx terbuka"),
    ("/phpinfo.php", "phpinfo", "medium", "phpinfo() terekspos"),
    ("/info.php", "phpinfo", "medium", "phpinfo() terekspos"),
    ("/actuator/env", "propertySources", "high", "Spring Actuator /env terbuka"),
    ("/actuator/heapdump", "", "critical", "Spring Actuator heapdump dapat diunduh"),
    ("/elmah.axd", "Error Log", "high", "Log error ELMAH terbuka"),
    ("/debug/vars", "memstats", "medium", "Go expvar /debug/vars terbuka"),
    ("/_profiler", "Symfony", "high", "Symfony profiler terbuka"),
    ("/telescope", "Telescope", "high", "Laravel Telescope terbuka"),
    ("/storage/logs/laravel.log", "Stack trace", "high", "Log Laravel dapat diunduh"),
    ("/swagger.json", "swagger", "info", "Dokumentasi API publik (swagger.json)"),
    ("/openapi.json", "openapi", "info", "Dokumentasi API publik (openapi.json)"),
    ("/api-docs", "swagger", "info", "Dokumentasi API publik (/api-docs)"),
    ("/phpmyadmin/", "phpMyAdmin", "medium", "phpMyAdmin dapat diakses publik"),
    ("/adminer.php", "Adminer", "high", "Adminer (manajer database) dapat diakses publik"),
]

ERROR_LEAK = re.compile(
    r"(Traceback \(most recent call last\)|at [\w$.]+\([\w]+\.java:\d+\)|Stack trace:|Fatal error</b>:|"
    r"Warning</b>:|Notice</b>:|SQLSTATE\[|Exception in thread|Microsoft OLE DB|ORA-\d{5}|"
    r"node_modules/.+\.js:\d+|DEBUG = True|Whoops! There was an error|Werkzeug Debugger)", re.I)


def _f(rule: str, title: str, sev: str, loc: str, **kw) -> Finding:
    return Finding("DAST", kw.pop("tool", "builtin-dast"), rule, title, sev, loc, **kw)


def header_checks(sm: SiteMap, auth: AuthConfig, log: Log) -> list[Finding]:
    """Header keamanan dan cookie diperiksa di setiap halaman HTML; temuan yang sama digabung per jenis."""
    out: list[Finding] = []
    html_pages = [p for p in sm.pages if "html" in p.ctype and p.status < 400] or sm.pages[:1]
    missing: dict[str, list[str]] = {}
    for p in html_pages:
        for name, *_ in SEC_HEADERS:
            if name == "strict-transport-security" and not p.url.startswith("https"):
                continue
            if name not in p.headers:
                missing.setdefault(name, []).append(p.url)
    for name, title, sev, cwe, fix in SEC_HEADERS:
        urls = missing.get(name)
        if urls:
            out.append(_f(f"missing-{name}", title, sev, urls[0], cwe=cwe, remediation=fix,
                          evidence=f"Tidak ada di {len(urls)} dari {len(html_pages)} halaman HTML. Contoh: " + ", ".join(urls[:3]),
                          steps=f"curl -sI {urls[0]} | grep -i {name}  (tidak ada output)"))
    csp = next((p.headers.get("content-security-policy", "") for p in html_pages if p.headers.get("content-security-policy")), "")
    if csp and re.search(r"script-src[^;]*('unsafe-inline'|'unsafe-eval'|\*)", csp):
        out.append(_f("weak-csp", "CSP mengizinkan unsafe-inline/unsafe-eval/wildcard pada script-src", "low", sm.base,
                      evidence=csp[:200], cwe="CWE-693",
                      remediation="Hapus 'unsafe-inline'/'unsafe-eval'; gunakan nonce atau hash untuk skrip inline."))
    hsts = next((p.headers.get("strict-transport-security", "") for p in html_pages if p.headers.get("strict-transport-security")), "")
    m = re.search(r"max-age=(\d+)", hsts)
    if m and int(m.group(1)) < 15552000:
        out.append(_f("hsts-short", "HSTS max-age terlalu pendek (< 180 hari)", "low", sm.base, evidence=hsts, cwe="CWE-319",
                      remediation="Set max-age minimal 31536000 (1 tahun)."))
    first = sm.pages[0] if sm.pages else None
    if first and not first.url.startswith("https"):
        out.append(_f("no-https", "Aplikasi dilayani tanpa HTTPS", "high", first.url, cwe="CWE-319",
                      remediation="Pasang sertifikat TLS (mis. Let's Encrypt) dan redirect seluruh HTTP ke HTTPS."))
    banners = {}
    for p in sm.pages:
        for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
            v = p.headers.get(k)
            if v and any(ch.isdigit() for ch in v):
                banners[k] = (v, p.url)
    for k, (v, url) in banners.items():
        out.append(_f(f"banner-{k}", f"Versi software terekspos di header {k}", "low", url, evidence=f"{k}: {v}", cwe="CWE-200",
                      remediation="Sembunyikan versi (nginx: `server_tokens off;`, PHP: `expose_php = Off`, Express: `app.disable('x-powered-by')`)."))
    seen_cookie = set()
    for p in sm.pages:
        raw = p.headers.get("set-cookie", "")
        for c in raw.split("\n") if raw else []:
            name = c.split("=", 1)[0].strip()
            if not name or name in seen_cookie:
                continue
            seen_cookie.add(name)
            low = c.lower()
            miss = [flag for flag, ok in (("Secure", "secure" in low or not p.url.startswith("https")),
                                          ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
            if miss:
                sessionish = re.search(r"sess|sid|auth|token|jwt|login", name, re.I)
                out.append(_f("cookie-flags", f"Cookie {name} tanpa flag {', '.join(miss)}", "medium" if sessionish else "low",
                              p.url, evidence=redact(c.strip()[:160], auth), cwe="CWE-614", param=name,
                              remediation="Set `Secure; HttpOnly; SameSite=Lax` (atau Strict) pada cookie sesi."))
    log(f"DAST header & cookie: {len(out)} temuan dari {len(html_pages)} halaman")
    return out


def cors_check(sm: SiteMap, client: httpx.Client, log: Log) -> list[Finding]:
    out = []
    targets = [sm.pages[0].url] if sm.pages else []
    targets += [urljoin(sm.base, p) for p in sorted(sm.api_paths)[:5]]
    evil = "https://starai-cors-check.example"
    for url in targets:
        time.sleep(DELAY)
        try:
            r = client.get(url, headers={"Origin": evil})
        except httpx.HTTPError:
            continue
        acao = r.headers.get("access-control-allow-origin", "")
        cred = r.headers.get("access-control-allow-credentials", "").lower() == "true"
        if acao == evil or acao == "null":
            out.append(_f("cors-reflect", "CORS memantulkan origin sembarang" + (" dengan credentials" if cred else ""),
                          "high" if cred else "medium", url, evidence=f"Origin: {evil} -> Access-Control-Allow-Origin: {acao}"
                          + (", Allow-Credentials: true" if cred else ""), cwe="CWE-942",
                          steps=f"curl -s -I -H 'Origin: {evil}' {url}",
                          remediation="Validasi Origin terhadap daftar domain tepercaya; jangan pantulkan nilai Origin apa adanya."))
            break
        if acao == "*" and cred:
            out.append(_f("cors-credentials", "CORS wildcard dengan credentials", "high", url, cwe="CWE-942",
                          evidence="Access-Control-Allow-Origin: * + Allow-Credentials: true",
                          remediation="Jangan gabungkan origin * dengan credentials; whitelist origin."))
            break
        if acao == "*" and url == targets[0]:
            out.append(_f("cors-wildcard", "CORS mengizinkan semua origin", "low", url, cwe="CWE-942", evidence="Access-Control-Allow-Origin: *",
                          remediation="Batasi origin ke domain yang dipercaya bila respons berisi data non-publik."))
    return out


def sensitive_files(base: str, client: httpx.Client, log: Log) -> list[Finding]:
    out: list[Finding] = []
    try:
        baseline = client.get(urljoin(base, "/starai-not-found-check-7f3a"), follow_redirects=False)
    except httpx.HTTPError:
        return out
    for path, marker, sev, title in SENSITIVE_PATHS:
        time.sleep(DELAY)
        url = urljoin(base, path)
        try:
            r = client.get(url, follow_redirects=False)
        except httpx.HTTPError:
            continue
        if r.status_code != 200 or not r.content:
            continue
        if baseline.status_code == 200 and abs(len(r.content) - len(baseline.content)) < 50:
            continue  # soft-404 (SPA mengembalikan index.html untuk semua path)
        if "html" in r.headers.get("content-type", "") and path.endswith((".env", ".git/HEAD", ".git/config", ".sql", "id_rsa", "credentials")):
            continue
        if marker and marker.lower() not in r.text[:20000].lower():
            continue
        snippet = re.sub(r"(?i)(password|secret|key|token)(\s*[=:]\s*)\S+", r"\1\2****", r.text[:120]).replace("\n", " ")
        out.append(_f(f"exposed{path.replace('/', '-').rstrip('-')}", title, sev, url, cwe="CWE-538",
                      evidence=f"HTTP 200, {len(r.content)} byte: {snippet}", steps=f"curl -s {url} | head",
                      remediation="Blokir akses berkas ini di web server (mis. nginx `location ~ /\\. { deny all; }`), hapus dari webroot, "
                                  "dan rotasi kredensial yang mungkin sudah bocor."))
    try:
        time.sleep(DELAY)
        r = client.get(urljoin(base, "/.well-known/security.txt"), follow_redirects=False)
        if r.status_code != 200 or "contact:" not in r.text.lower():
            out.append(_f("no-security-txt", "security.txt tidak tersedia", "info", urljoin(base, "/.well-known/security.txt"),
                          cwe="CWE-1188", remediation="Sediakan /.well-known/security.txt (RFC 9116) berisi kontak pelaporan kerentanan.",
                          references="https://www.rfc-editor.org/rfc/rfc9116"))
    except httpx.HTTPError:
        pass
    log(f"DAST berkas sensitif: {len(out)} temuan dari {len(SENSITIVE_PATHS)} path")
    return out


def content_checks(sm: SiteMap, client: httpx.Client, auth: AuthConfig, log: Log) -> list[Finding]:
    out: list[Finding] = []
    https = sm.base.startswith("https")
    reported = set()
    for p in sm.pages:
        if "Index of /" in p.text[:3000] and "listing" not in reported:
            reported.add("listing")
            out.append(_f("dir-listing", "Directory listing aktif", "medium", p.url, cwe="CWE-548", evidence="Halaman berisi 'Index of /'",
                          remediation="Matikan autoindex (nginx `autoindex off;`, Apache `Options -Indexes`)."))
        m = ERROR_LEAK.search(p.text[:200000])
        if m and "error" not in reported:
            reported.add("error")
            out.append(_f("error-disclosure", "Pesan error/stack trace terekspos", "medium", p.url, cwe="CWE-209",
                          evidence=redact(p.text[max(0, m.start() - 60):m.end() + 100].replace("\n", " "), auth)[:240],
                          remediation="Tampilkan halaman error generik di produksi; catat detail error hanya di log server."))
        if https and "html" in p.ctype and "mixed" not in reported:
            mm = re.search(r"""<(?:script|iframe|link)[^>]+(?:src|href)=["'](http://[^"']+)""", p.text, re.I)
            if mm:
                reported.add("mixed")
                out.append(_f("mixed-content", "Mixed content: sumber daya dimuat lewat HTTP di halaman HTTPS", "medium", p.url,
                              evidence=mm.group(1)[:160], cwe="CWE-319", remediation="Muat semua sumber daya lewat HTTPS."))
        if "html" in p.ctype:
            for mm in re.finditer(r"<input[^>]+type=[\"']?password[^>]*>", p.text, re.I):
                if "autocomplete" not in mm.group(0).lower() and "autocomplete" not in reported:
                    reported.add("autocomplete")
                    out.append(_f("pw-autocomplete", "Field password tanpa atribut autocomplete", "info", p.url, cwe="CWE-200",
                                  remediation="Tambahkan autocomplete=\"current-password\" / \"new-password\" agar pengelola password bekerja benar."))
    # Form POST tanpa token CSRF
    for f in sm.forms:
        if f["method"] != "post":
            continue
        names = " ".join(i["name"].lower() for i in f["inputs"])
        if not re.search(r"csrf|xsrf|token|authenticity|_wpnonce|__requestverificationtoken", names):
            out.append(_f("csrf-missing", "Form POST tanpa token anti-CSRF", "medium", f["action"], cwe="CWE-352",
                          evidence=f"Form di {f['page']} dengan field: {', '.join(i['name'] for i in f['inputs'])[:150]}",
                          param=", ".join(i["name"] for i in f["inputs"])[:120],
                          remediation="Tambahkan token anti-CSRF per sesi pada form dan validasi di server; set cookie SameSite=Lax/Strict."))
            break
    # Source map JavaScript
    for js in list(sm.scripts)[:10]:
        time.sleep(DELAY)
        try:
            r = client.get(js + ".map", follow_redirects=False)
        except httpx.HTTPError:
            continue
        if r.status_code == 200 and '"sources"' in r.text[:5000]:
            out.append(_f("sourcemap-exposed", "Source map JavaScript dapat diunduh", "low", js + ".map", cwe="CWE-540",
                          evidence=f"HTTP 200, {len(r.content)} byte", remediation="Jangan deploy berkas .map ke produksi atau batasi aksesnya."))
            break
    # Metode HTTP berbahaya
    try:
        time.sleep(DELAY)
        r = client.request("TRACE", sm.base + "/", headers={"X-StarAI-Trace": "1"})
        if r.status_code == 200 and "x-starai-trace" in r.text.lower():
            out.append(_f("http-trace", "Metode HTTP TRACE aktif", "low", sm.base, cwe="CWE-693",
                          remediation="Matikan TRACE (Apache `TraceEnable off`)."))
        r = client.request("OPTIONS", sm.base + "/")
        allow = r.headers.get("allow", "")
        risky = [m for m in ("PUT", "DELETE", "PATCH", "CONNECT") if m in allow.upper()]
        if risky and r.status_code < 400:
            out.append(_f("http-methods", f"Server mengizinkan metode {', '.join(risky)} di root", "low", sm.base,
                          evidence=f"Allow: {allow}", cwe="CWE-650", remediation="Batasi metode HTTP hanya yang diperlukan."))
    except httpx.HTTPError:
        pass
    # HTTP -> HTTPS redirect
    if https:
        try:
            r = httpx.get("http://" + urlparse(sm.base).netloc + "/", follow_redirects=False, timeout=8, headers={"User-Agent": UA})
            loc = r.headers.get("location", "")
            if not (r.is_redirect and loc.startswith("https://")):
                out.append(_f("no-https-redirect", "HTTP tidak dialihkan ke HTTPS", "medium", "http://" + urlparse(sm.base).netloc + "/",
                              evidence=f"HTTP {r.status_code} {('Location: ' + loc) if loc else ''}", cwe="CWE-319",
                              remediation="Redirect 301 seluruh permintaan HTTP ke HTTPS dan aktifkan HSTS."))
        except httpx.HTTPError:
            pass
    log(f"DAST konten & konfigurasi: {len(out)} temuan")
    return out


def _auth_headers(client: httpx.Client) -> list[str]:
    out = []
    if client.headers.get("Authorization"):
        out.append(f"Authorization: {client.headers['Authorization']}")
    cookies = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
    if client.headers.get("Cookie"):
        cookies = "; ".join(filter(None, [client.headers["Cookie"], cookies]))
    if cookies:
        out.append(f"Cookie: {cookies}")
    return out


def nuclei_scan(urls: list[str], log: Log, module: str = "DAST", extra: list[str] | None = None,
                headers: list[str] | None = None, auth: AuthConfig | None = None, timeout: int = 2400) -> list[Finding]:
    fd, lst = tempfile.mkstemp(suffix=".txt")
    os.close(fd)
    Path(lst).write_text("\n".join(urls), encoding="utf-8")
    args = ["nuclei", "-l", lst, "-jsonl", "-silent", "-rl", "30", "-c", "10", "-timeout", "10",
            "-severity", "critical,high,medium,low", "-no-color", "-disable-update-check"]
    for h in headers or []:
        args += ["-H", h]
    try:
        code, out, err = run_tool(args + (extra or []), timeout=timeout)
    finally:
        os.unlink(lst)
    res, seen = [], set()
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = d.get("info", {})
        key = (d.get("template-id"), d.get("matched-at"))
        if key in seen:
            continue
        seen.add(key)
        cls = info.get("classification") or {}
        cwe = ", ".join(c.upper() for c in (cls.get("cwe-id") or [])[:2])
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        cve = ", ".join(c.upper() for c in (cls.get("cve-id") or [])[:3])
        extracted = ", ".join(d.get("extracted-results") or [])[:200]
        res.append(Finding(module, "nuclei", d.get("template-id", ""),
                           (info.get("name") or d.get("template-id", "")) + (f" ({cve})" if cve else ""),
                           norm_severity(info.get("severity")), d.get("matched-at", urls[0] if urls else ""),
                           evidence=redact((extracted or d.get("matcher-name") or "")[:240], auth),
                           description=(info.get("description") or "").strip()[:600],
                           remediation=(info.get("remediation") or "").strip()[:600], cwe=cwe,
                           cvss=str(cls.get("cvss-score") or ""),
                           references="\n".join(r for r in refs if isinstance(r, str))[:1000],
                           steps=redact((d.get("curl-command") or "")[:400], auth)))
    if code not in (0, 1) and not res:
        log(f"nuclei keluar dengan kode {code}: {err.strip()[:200]}")
    log(f"Nuclei ({module}): {len(res)} temuan")
    return res


def run(target_url: str, log: Log, options: dict | None = None, secrets: dict | None = None) -> list[Finding]:
    if not target_url:
        log("DAST dilewati: URL target kosong")
        return []
    options, secrets = options or {}, secrets or {}
    auth = AuthConfig.from_dict(secrets.get("web"))
    max_pages = {"cepat": 30, "standar": 90, "menyeluruh": 200}.get(options.get("depth", "standar"), 90)
    findings: list[Finding] = []
    headers: list[str] = []
    try:
        with new_client(auth) as client:
            if auth.kind != "none":
                log(f"Autentikasi: {auth.describe()}")
                if not login(client, auth, log, target_url):
                    log("PERINGATAN: login tidak terkonfirmasi, scan dilanjutkan; halaman di balik login mungkin tidak terjangkau")
            sm = crawl(target_url, client, log, max_pages=max_pages)
            if not sm.pages:
                log("DAST: target tidak dapat dihubungi")
                return []
            from .expand import client_headers, deepen, supabase_checks  # noqa: PLC0415
            deepen(target_url, client, auth, sm, log, options, "DAST", auth.kind != "none")
            findings += supabase_checks(sm, client, auth, None, log, options, "DAST", "aman")
            if enabled("DAST", "builtin", options):
                findings += header_checks(sm, auth, log)
                findings += cors_check(sm, client, log)
                findings += sensitive_files(sm.base, client, log)
                findings += content_checks(sm, client, auth, log)
            else:
                log("Pemeriksaan bawaan tidak dipilih, dilewati")
            headers = list(dict.fromkeys(_auth_headers(client) + client_headers(client)))
            urls = list(dict.fromkeys([target_url] + [p.url for p in sm.pages if p.status < 400 and ("html" in p.ctype or "json" in p.ctype)]))[:60]
    except httpx.HTTPError as e:
        log(f"DAST: target tidak dapat dihubungi ({e})")
        return findings
    from . import extra  # noqa: PLC0415
    if enabled("DAST", "ffuf", options) and options.get("depth") != "cepat":
        try:
            found, fres = extra.ffuf_discover(sm.base, log, headers, max_seconds=180 if options.get("depth") == "standar" else 360,
                                              module="DAST")
            findings += fres
            urls = list(dict.fromkeys(urls + found))[:80]
        except Exception as e:  # noqa: BLE001
            log(f"ffuf gagal: {e}")
    if enabled("DAST", "nuclei", options):
        try:
            log(f"Nuclei: template misconfig/exposure/xss/takeover pada {len(urls)} URL")
            findings += nuclei_scan(urls, log, "DAST", ["-etags", "cve,dos,fuzz,intrusive,brute-force,osint", "-type", "http"],
                                    headers, auth)
        except Exception as e:  # noqa: BLE001
            log(f"nuclei gagal: {e}")
    if enabled("DAST", "nikto", options):
        try:
            log("Nikto: pengecekan web server (tanpa uji DoS, maks 15 menit)")
            findings += extra.nikto_scan(target_url, log, headers, max_minutes=8 if options.get("depth") == "cepat" else 15)
        except Exception as e:  # noqa: BLE001
            log(f"nikto gagal: {e}")
    if enabled("DAST", "wapiti", options) and options.get("depth") != "cepat":
        try:
            log(f"Wapiti: modul {extra.WAPITI_DAST}")
            findings += extra.wapiti_scan(target_url, log, "DAST", extra.WAPITI_DAST, headers)
        except Exception as e:  # noqa: BLE001
            log(f"wapiti gagal: {e}")
    for f in findings:
        f.evidence = redact(f.evidence, auth)
    return findings
