"""Integrasi alat eksternal tambahan: Bandit, OSV-Scanner, Nikto, Wapiti, testssl.sh, ssh-audit, sqlmap, Dalfox.

Semua alat dijalankan tanpa shell, output dibaca dari JSON (atau teks untuk sqlmap), lalu dipetakan ke Finding.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, norm_severity
from .base import Log, run_tool


def _tmpdir() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(prefix="starai-tool-")


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace") or "null")
    except (OSError, json.JSONDecodeError):
        return None


def _cvss_sev(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


# =========================== SAST ===========================
def bandit_scan(root: Path, log: Log) -> list[Finding]:
    code, out, err = run_tool(["bandit", "-r", str(root), "-f", "json", "-q", "-x",
                               ",".join(str(root / d) for d in ("tests", "test", "venv", ".venv", "node_modules"))], timeout=1200)
    data = json.loads(out or "{}") if out.strip().startswith("{") else {}
    res = []
    for r in data.get("results", []):
        if r.get("issue_confidence") == "LOW":
            continue
        cwe = r.get("issue_cwe") or {}
        path = Path(r.get("filename", ""))
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.as_posix()
        res.append(Finding("SAST", "bandit", r.get("test_id", ""), f"{r.get('issue_text', '').rstrip('.')} ({r.get('test_name')})",
                           norm_severity(r.get("issue_severity")), f"{rel}:{r.get('line_number')}",
                           evidence=(r.get("code") or "").strip()[:300], cwe=f"CWE-{cwe['id']}" if cwe.get("id") else "",
                           references="\n".join(x for x in (r.get("more_info"), cwe.get("link")) if x),
                           description=f"Bandit {r.get('test_id')}: {r.get('issue_text')} (keyakinan {r.get('issue_confidence')})"))
    if code not in (0, 1) and not res:
        log(f"bandit keluar dengan kode {code}: {err.strip()[:200]}")
    log(f"Bandit: {len(res)} temuan")
    return res


def _osv_fixed(vuln: dict, pkg: str) -> str:
    for a in vuln.get("affected", []) or []:
        if (a.get("package") or {}).get("name") not in (pkg, None):
            continue
        for rng in a.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if ev.get("fixed"):
                    return ev["fixed"]
    return ""


def osv_scan(root: Path, log: Log) -> list[Finding]:
    code, out, err = run_tool(["osv-scanner", "scan", "source", "-r", "--format", "json", str(root)], timeout=1200)
    try:
        data = json.loads(out or "{}")
    except json.JSONDecodeError:
        log(f"osv-scanner: output tidak terbaca ({err.strip()[:200]})")
        return []
    res = []
    for result in data.get("results", []) or []:
        src = (result.get("source") or {}).get("path", "")
        try:
            src = Path(src).relative_to(root).as_posix()
        except ValueError:
            pass
        for p in result.get("packages", []) or []:
            pkg = p.get("package") or {}
            vulns = {v.get("id"): v for v in p.get("vulnerabilities", []) or []}
            for g in p.get("groups", []) or [{"ids": [k]} for k in vulns]:
                ids = g.get("ids") or []
                v = next((vulns[i] for i in ids if i in vulns), None)
                if not v:
                    continue
                aliases = sorted(set(ids + (g.get("aliases") or [])))
                cve = next((a for a in aliases if a.startswith("CVE-")), ids[0])
                try:
                    score = float(g.get("max_severity") or 0)
                except ValueError:
                    score = 0.0
                sev = _cvss_sev(score) if score else norm_severity((v.get("database_specific") or {}).get("severity") or "medium")
                fixed = _osv_fixed(v, pkg.get("name"))
                refs = [f"https://osv.dev/vulnerability/{ids[0]}"] + [r.get("url") for r in (v.get("references") or [])[:4]]
                res.append(Finding("SAST", "osv-scanner", cve,
                                   f"Dependensi rentan: {pkg.get('name')} {pkg.get('version')} ({cve})", sev, src or "dependensi",
                                   description=(v.get("summary") or v.get("details") or "")[:600],
                                   evidence=f"{pkg.get('ecosystem')} {pkg.get('name')}@{pkg.get('version')}; ID: {', '.join(aliases[:5])}",
                                   cwe=", ".join(((v.get("database_specific") or {}).get("cwe_ids") or [])[:2]) or "CWE-1395",
                                   cvss=str(score) if score else "", param=pkg.get("name", ""),
                                   references="\n".join(r for r in refs if r),
                                   remediation=(f"Perbarui {pkg.get('name')} ke versi {fixed} atau lebih baru." if fixed
                                                else "Belum ada versi perbaikan; pertimbangkan mitigasi atau ganti paket.")))
    log(f"OSV-Scanner: {len(res)} temuan")
    return res


# =========================== DAST ===========================
def nikto_scan(url: str, log: Log, headers: list[str] | None = None, max_minutes: int = 15) -> list[Finding]:
    with _tmpdir() as tmp:
        out_file = Path(tmp) / "nikto.json"
        u = urlparse(url)
        # Tuning x6 = semua tes kecuali DoS; -ask no agar tidak interaktif
        args = ["nikto", "-h", url, "-Format", "json", "-output", str(out_file), "-ask", "no", "-nointeractive",
                "-Tuning", "x6", "-maxtime", f"{max_minutes}m", "-timeout", "10"]
        if u.scheme == "https":
            args.append("-ssl")
        for h in headers or []:  # cookie sesi / Authorization untuk scan terautentikasi
            args += ["-Add-header", h]
        code, out, err = run_tool(args, timeout=max_minutes * 60 + 120)
        data = _load_json(out_file)
    if data is None:
        log(f"nikto: tidak ada output JSON (kode {code}) {err.strip()[:200]}")
        return []
    hosts = data if isinstance(data, list) else [data]
    res = []
    for h in hosts:
        base = f"{u.scheme}://{h.get('host') or u.hostname}" + (f":{h.get('port')}" if str(h.get("port")) not in ("80", "443", "") else "")
        for v in h.get("vulnerabilities", []) or []:
            msg = (v.get("msg") or "").strip()
            if not msg:
                continue
            low = msg.lower()
            sev = ("medium" if re.search(r"backup|password|database|\.sql|config|phpinfo|shell|admin|directory indexing|default (account|file)|traversal|inject|xss|vulnerab|cve-", low)
                   else "info" if re.search(r"retrieved|uncommon header|server banner|appears to be|fingerprint|etag", low) else "low")
            loc = v.get("url") or "/"
            refs = v.get("references")
            if isinstance(refs, list):
                refs = "\n".join(refs)
            res.append(Finding("DAST", "nikto", f"nikto-{v.get('id', '')}", msg[:160], sev,
                               loc if loc.startswith("http") else base + loc,
                               evidence=f"{v.get('method', 'GET')} {loc}: {msg}"[:400], references=str(refs or "")[:800],
                               steps=f"curl -sk -X {v.get('method', 'GET')} '{loc if loc.startswith('http') else base + loc}'"))
    log(f"Nikto: {len(res)} temuan")
    return res


WAPITI_LEVEL = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
WAPITI_DAST = "backup,htaccess,methods,csrf,cms,takeover,wapp"
WAPITI_PENTEST = "sql,xss,permanentxss,exec,file,redirect,crlf,ldap,shellshock"


def wapiti_scan(url: str, log: Log, module: str, modules: str, headers: list[str] | None = None,
                max_minutes: int = 20, depth: int = 20) -> list[Finding]:
    with _tmpdir() as tmp:
        out_file = Path(tmp) / "wapiti.json"
        args = ["wapiti", "-u", url, "-m", modules, "-f", "json", "-o", str(out_file), "--flush-session",
                "--scope", "folder" if urlparse(url).path.strip("/") else "domain", "-d", str(depth),
                "--max-links-per-page", "50", "--max-scan-time", str(max_minutes * 60),
                "--max-attack-time", str(max(60, max_minutes * 60 // 4)), "--tasks", "8", "-t", "15",
                "--store-session", tmp]
        for h in headers or []:
            args += ["-H", h]
        code, out, err = run_tool(args, timeout=max_minutes * 60 + 300)
        data = _load_json(out_file)
    if not isinstance(data, dict):
        log(f"wapiti: tidak ada laporan (kode {code}) {(err or out).strip()[-200:]}")
        return []
    cls = data.get("classifications") or {}
    res = []
    for section, is_vuln in (("vulnerabilities", True), ("anomalies", False), ("additionals", False)):
        for name, items in (data.get(section) or {}).items():
            meta = cls.get(name) or {}
            refs = meta.get("ref") or {}
            for it in items or []:
                level = it.get("level", 1 if is_vuln else 0)
                sev = WAPITI_LEVEL.get(level, "low")
                if section == "additionals":
                    sev = "info"
                path = it.get("path") or url
                if path.startswith("/"):
                    p = urlparse(url)
                    path = f"{p.scheme}://{p.netloc}{path}"
                res.append(Finding(module, "wapiti", f"wapiti-{name.lower().replace(' ', '-')}", f"{name}: {it.get('info', '')[:120]}",
                                   sev, path, param=it.get("parameter") or "",
                                   evidence=(it.get("http_request") or it.get("info") or "")[:500],
                                   description=(meta.get("desc") or "")[:600], remediation=(meta.get("sol") or "")[:600],
                                   references="\n".join(f"{v}" for v in refs.values())[:1000] if isinstance(refs, dict) else "",
                                   steps=(it.get("curl_command") or "")[:500]))
    log(f"Wapiti ({module}): {len(res)} temuan")
    return res


# =========================== VA ===========================
TESTSSL_SKIP = re.compile(r"^(scanTime|service|engine_problem|pre_|clientsimulation|cipher_|cipherorder|host_certificate_Problem)")


def testssl_scan(host: str, port: int, log: Log, timeout: int = 1200) -> list[Finding]:
    with _tmpdir() as tmp:
        out_file = Path(tmp) / "testssl.json"
        args = ["testssl", "--jsonfile", str(out_file), "--quiet", "--warnings", "off", "--color", "0",
                "--sneaky", "--ip", "one", f"{host}:{port}"]
        code, out, err = run_tool(args, timeout=timeout)
        data = _load_json(out_file)
    if not isinstance(data, list):
        log(f"testssl.sh: tidak ada output JSON (kode {code}) {(err or out).strip()[-200:]}")
        return []
    res = []
    for d in data:
        sev = (d.get("severity") or "").upper()
        if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL") or TESTSSL_SKIP.match(d.get("id", "")):
            continue
        cve = d.get("cve") or ""
        res.append(Finding("VA", "testssl", d.get("id", ""), f"TLS: {d.get('id')} - {d.get('finding', '')[:110]}",
                           norm_severity(sev), f"{host}:{port}", evidence=(d.get("finding") or "")[:400],
                           cwe=d.get("cwe") or "CWE-326", description=f"testssl.sh {d.get('id')}" + (f" ({cve})" if cve else ""),
                           references="\n".join(f"https://nvd.nist.gov/vuln/detail/{c}" for c in cve.split() if c.startswith("CVE-"))
                                      or "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                           remediation="Nonaktifkan protokol/cipher yang lemah, gunakan TLS 1.2+ dengan cipher AEAD (ECDHE + AES-GCM/ChaCha20), "
                                       "dan perbarui OpenSSL/web server.",
                           steps=f"testssl.sh --fast {host}:{port}"))
    log(f"testssl.sh: {len(res)} temuan")
    return res


def ssh_audit_scan(host: str, port: int, log: Log) -> list[Finding]:
    code, out, err = run_tool(["ssh-audit", "-j", "-t", "15", "-p", str(port), host], timeout=180)
    try:
        data = json.loads(out or "{}")
    except json.JSONDecodeError:
        log(f"ssh-audit: output tidak terbaca (kode {code}) {err.strip()[:200]}")
        return []
    loc = f"{host}:{port}"
    banner = (data.get("banner") or {}).get("raw", "")
    res = []
    for c in data.get("cves", []) or []:
        score = float(c.get("cvssv2") or 0)
        res.append(Finding("VA", "ssh-audit", c.get("name", ""), f"SSH: {c.get('name')} pada {banner or 'server SSH'}",
                           _cvss_sev(score), loc, evidence=f"Banner: {banner}", description=(c.get("description") or "")[:500],
                           cvss=str(score) if score else "", references=f"https://nvd.nist.gov/vuln/detail/{c.get('name')}",
                           remediation="Perbarui OpenSSH ke versi terbaru dari distro.", steps=f"ssh-audit -p {port} {host}"))
    weak: dict[str, list[str]] = {"fail": [], "warn": []}
    for cat in ("kex", "key", "enc", "mac"):
        for a in data.get(cat, []) or []:
            notes = a.get("notes") or {}
            for lvl in ("fail", "warn"):
                if notes.get(lvl):
                    weak[lvl].append(f"{cat}: {a.get('algorithm')} ({'; '.join(notes[lvl])[:80]})")
    for lvl, sev, title in (("fail", "medium", "Algoritma SSH tidak aman masih diizinkan"),
                            ("warn", "low", "Algoritma SSH lemah masih diizinkan")):
        if weak[lvl]:
            res.append(Finding("VA", "ssh-audit", f"ssh-weak-{lvl}", title, sev, loc, cwe="CWE-327",
                               evidence="\n".join(weak[lvl][:15])[:900],
                               remediation="Hapus algoritma tersebut dari KexAlgorithms/Ciphers/MACs/HostKeyAlgorithms di sshd_config "
                                           "(panduan: https://www.ssh-audit.com/hardening_guides.html), lalu restart sshd.",
                               references="https://www.ssh-audit.com/hardening_guides.html", steps=f"ssh-audit -p {port} {host}"))
    log(f"ssh-audit: {len(res)} temuan")
    return res


# =========================== Pentest ===========================
SQLMAP_BLOCK = re.compile(r"Parameter: (?P<param>.+?) \((?P<place>[^)]+)\)\n(?P<body>(?:\s{4}.+\n?)+)")


def sqlmap_scan(targets: list[dict], log: Log, headers: list[str] | None = None, level: str = "aman",
                per_target: int = 240) -> list[Finding]:
    """targets: [{"url":..., "data": "a=1&b=2" (opsional, POST)}]. Risk 1 = tanpa payload yang mengubah data."""
    res = []
    for t in targets:
        with _tmpdir() as tmp:
            args = ["sqlmap", "-u", t["url"], "--batch", "--level", "1" if level == "aman" else "2", "--risk", "1",
                    "--technique", "BEU" if level == "aman" else "BEUST", "--threads", "2", "--timeout", "15", "--retries", "1",
                    "--output-dir", tmp, "--flush-session", "--disable-coloring", "--smart", "--time-sec", "5"]
            if t.get("data"):
                args += ["--data", t["data"]]
            if headers:
                args += ["--headers", "\n".join(headers)]
            try:
                code, out, err = run_tool(args, timeout=per_target)
            except Exception as e:  # noqa: BLE001 - timeout satu target tidak menghentikan yang lain
                log(f"sqlmap {t['url']}: {e}")
                continue
        for m in SQLMAP_BLOCK.finditer(out):
            body = m.group("body")
            types = re.findall(r"Type: (.+)", body)
            payload = (re.findall(r"Payload: (.+)", body) or [""])[0]
            dbms = (re.findall(r"back-end DBMS: (.+)", out) or [""])[0]
            res.append(Finding("Pentest", "sqlmap", "sqlmap-sqli", f"SQL injection terkonfirmasi sqlmap pada parameter '{m.group('param')}'",
                               "critical", t["url"], param=m.group("param"), cwe="CWE-89",
                               evidence=(f"Tempat: {m.group('place')}; teknik: {', '.join(types)}; payload: {payload}"
                                         + (f"; DBMS: {dbms}" if dbms else ""))[:600],
                               steps=f"sqlmap -u '{t['url']}'" + (f" --data '{t['data']}'" if t.get("data") else "")
                                     + " --batch --risk 1 --level 1",
                               remediation="Gunakan parameterized query / prepared statement untuk semua query; validasi tipe input; "
                                           "pakai akun database dengan hak minimum."))
    log(f"sqlmap: {len(targets)} target diuji, {len(res)} injeksi terkonfirmasi")
    return res


def dalfox_scan(urls: list[str], log: Log, headers: list[str] | None = None, timeout: int = 1500) -> list[Finding]:
    if not urls:
        return []
    with _tmpdir() as tmp:
        lst = Path(tmp) / "urls.txt"
        lst.write_text("\n".join(urls), encoding="utf-8")
        out_file = Path(tmp) / "dalfox.json"
        args = ["dalfox", "scan", str(lst), "-f", "json", "-o", str(out_file), "--no-color"]
        for h in headers or []:
            args += ["-H", h]
        code, out, err = run_tool(args, timeout=timeout)
        data = _load_json(out_file)
        if data is None and out.strip().startswith("{"):
            data = json.loads(out)
    if not isinstance(data, dict):
        log(f"dalfox: tidak ada output JSON (kode {code}) {err.strip()[-200:]}")
        return []
    res, seen = [], set()
    for f in data.get("findings", []) or []:
        if f.get("type") not in ("V", "A", "R"):
            continue
        key = (f.get("param"), urlparse(f.get("data", "")).path, f.get("type"))
        if key in seen:
            continue
        seen.add(key)
        verified = f.get("type") == "V"
        res.append(Finding("Pentest", "dalfox", f"dalfox-{f.get('inject_type', 'xss')}",
                           f"XSS {'terverifikasi' if verified else 'terpantul (perlu dicek)'} pada parameter '{f.get('param')}'",
                           "high" if verified else "medium" if f.get("type") == "A" else "low",
                           f.get("data", ""), param=f.get("param") or "", cwe=f.get("cwe") or "CWE-79",
                           evidence=f"{f.get('message_str', '')}; {f.get('evidence', '')}"[:500],
                           description=f.get("type_description", ""),
                           steps=f"Buka di browser: {f.get('data', '')}"[:500],
                           remediation="Encode output sesuai konteks (HTML/atribut/JS), validasi input, dan terapkan Content-Security-Policy."))
    log(f"Dalfox: {len(res)} temuan XSS")
    return res


# =========================== discovery & alat pentest tambahan ===========================
WORDLIST = Path(__file__).parent / "wordlists" / "content.txt"


def ffuf_discover(base: str, log: Log, headers: list[str] | None = None, max_seconds: int = 240,
                  module: str = "Pentest") -> tuple[list[str], list[Finding]]:
    """Temukan endpoint/berkas tersembunyi. Return (url yang ditemukan untuk diuji lebih lanjut, temuan menarik)."""
    if not WORDLIST.exists():
        return [], []
    base = base.rstrip("/")
    with _tmpdir() as tmp:
        out_file = Path(tmp) / "ffuf.json"
        args = ["ffuf", "-u", f"{base}/FUZZ", "-w", str(WORDLIST), "-of", "json", "-o", str(out_file),
                "-mc", "200,201,204,301,302,307,401,403,405", "-ac", "-t", "40", "-maxtime", str(max_seconds),
                "-rate", "60", "-s", "-noninteractive"]
        for h in headers or []:
            args += ["-H", h]
        run_tool(args, timeout=max_seconds + 120)
        data = _load_json(out_file)
    found, res = [], []
    for r in (data or {}).get("results", []) if isinstance(data, dict) else []:
        url, status = r.get("url", ""), r.get("status", 0)
        if not url:
            continue
        if status in (200, 201, 204, 301, 302, 307):
            found.append(url)
        if status in (401, 403):      # ada tapi terlindung: kandidat uji kontrol akses/IDOR
            found.append(url)
            res.append(Finding(module, "ffuf", "ffuf-protected", f"Endpoint terlindung ditemukan (HTTP {status}): {urlparse(url).path}",
                               "info", url, cwe="CWE-200", evidence=f"ffuf: {url} -> HTTP {status}",
                               description="Endpoint tersembunyi yang membalas 401/403. Periksa apakah otorisasinya benar (kandidat IDOR/akses).",
                               steps=f"curl -sI '{url}'"))
        elif re.search(r"/(\.env|\.git|backup|dump|\.sql|phpinfo|actuator|swagger|adminer|phpmyadmin)", url, re.I) and status < 400:
            res.append(Finding(module, "ffuf", "ffuf-sensitive", f"Berkas/endpoint sensitif terekspos: {urlparse(url).path}",
                               "medium", url, cwe="CWE-538", evidence=f"ffuf: {url} -> HTTP {status}",
                               remediation="Hapus dari produksi atau batasi aksesnya.", steps=f"curl -s '{url}'"))
    log(f"ffuf: {len(found)} endpoint ditemukan dari {WORDLIST.name}, {len(res)} menarik")
    return list(dict.fromkeys(found)), res


def arjun_params(urls: list[str], log: Log, headers: list[str] | None = None, max_seconds: int = 300) -> dict[str, list[str]]:
    """Temukan parameter tersembunyi per URL (berguna untuk IDOR: user_id, account, dll.). Return {url: [param, ...]}."""
    if not urls:
        return {}
    found: dict[str, list[str]] = {}
    with _tmpdir() as tmp:
        for url in urls[:8]:
            out_file = Path(tmp) / "arjun.json"
            args = ["arjun", "-u", url, "-oJ", str(out_file), "-q", "-t", "10", "-m", "GET"]
            if headers:
                args += ["--headers", "\n".join(headers)]
            try:
                run_tool(args, timeout=max_seconds)
            except Exception as e:  # noqa: BLE001
                log(f"arjun {url}: {e}")
                continue
            data = _load_json(out_file)
            for u, info in (data or {}).items() if isinstance(data, dict) else []:
                params = info.get("params") if isinstance(info, dict) else info
                if isinstance(params, list) and params:
                    found.setdefault(u, [])
                    found[u] += [p for p in params if isinstance(p, str)]
    total = sum(len(v) for v in found.values())
    log(f"arjun: {total} parameter tersembunyi ditemukan di {len(found)} URL")
    return found


ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def zap_scan(url: str, log: Log, headers: list[str] | None = None, max_minutes: int = 20) -> list[Finding]:
    """OWASP ZAP quick scan (spider + pasif + aktif), alternatif open-source Burp Suite. Headless."""
    with _tmpdir() as tmp:
        out_file = Path(tmp) / "zap.json"
        args = ["zap.sh", "-cmd", "-quickurl", url, "-quickout", str(out_file), "-quickprogress"]
        for i, h in enumerate(headers or []):
            name, _, val = h.partition(":")
            args += ["-config", f"replacer.full_list({i}).description=auth{i}",
                     "-config", f"replacer.full_list({i}).enabled=true",
                     "-config", f"replacer.full_list({i}).matchtype=REQ_HEADER",
                     "-config", f"replacer.full_list({i}).matchstr={name.strip()}",
                     "-config", f"replacer.full_list({i}).regex=false",
                     "-config", f"replacer.full_list({i}).replacement={val.strip()}"]
        code, out, err = run_tool(args, timeout=max_minutes * 60 + 180, env={"JAVA_TOOL_OPTIONS": "-Xmx768m"})
        data = _load_json(out_file)
    if not isinstance(data, dict):
        log(f"ZAP: tidak ada laporan (kode {code}) {(err or out).strip()[-200:]}")
        return []
    res, seen = [], set()
    for site in data.get("site", []) or []:
        for a in site.get("alerts", []) or []:
            sev = ZAP_RISK.get(str(a.get("riskcode")), "info")
            if sev == "info":
                continue
            inst = (a.get("instances") or [{}])[0]
            loc = inst.get("uri") or site.get("@name") or url
            key = (a.get("pluginid") or a.get("alertRef"), urlparse(loc).path)
            if key in seen:
                continue
            seen.add(key)
            cwe = a.get("cweid")
            res.append(Finding("Pentest", "zap", f"zap-{a.get('pluginid', '')}", a.get("name", "Temuan ZAP"), sev, loc,
                               param=inst.get("param", ""), cwe=f"CWE-{cwe}" if cwe and cwe not in ("-1", "0") else "",
                               evidence=(f"{inst.get('method', 'GET')} {loc}" + (f" | {inst.get('evidence')}" if inst.get("evidence") else ""))[:400],
                               description=_strip_html(a.get("desc", ""))[:600], remediation=_strip_html(a.get("solution", ""))[:600],
                               references=(a.get("reference") or "").replace("<p>", "").replace("</p>", "\n").strip()[:1000]))
    log(f"OWASP ZAP: {len(res)} temuan")
    return res


def _strip_html(s: str) -> str:
    return re.sub(r"<[^>]+>", " ", s or "").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").strip()


COMMIX_HIT = re.compile(r"parameter '?([^' ]+)'? (?:is|appears to be|seems to be).{0,40}(?:injectable|vulnerable)", re.I)


def commix_scan(targets: list[dict], log: Log, headers: list[str] | None = None, per_target: int = 180) -> list[Finding]:
    """Konfirmasi command injection dengan commix (teknik non-destruktif, --batch)."""
    res = []
    for t in targets:
        with _tmpdir() as tmp:
            args = ["commix", "--batch", "--url", t["url"], "--output-dir", tmp, "--level", "1", "--timeout", "15", "--technique", "cb"]
            if t.get("data"):
                args += ["--data", t["data"]]
            if headers:
                args += ["--headers", "\\n".join(headers)]
            try:
                code, out, err = run_tool(args, timeout=per_target)
            except Exception as e:  # noqa: BLE001
                log(f"commix {t['url']}: {e}")
                continue
        m = COMMIX_HIT.search(out)
        if m or "is vulnerable to" in out.lower():
            param = m.group(1) if m else ""
            res.append(Finding("Pentest", "commix", "commix-cmdi", f"Command injection terkonfirmasi commix" + (f" (parameter {param})" if param else ""),
                               "critical", t["url"], param=param, cwe="CWE-78", owasp="A03:2021 Injection",
                               evidence="commix mengonfirmasi eksekusi perintah OS lewat input ini.",
                               remediation="Jangan teruskan input ke shell. Pakai API tanpa shell dan daftar argumen; validasi ketat.",
                               references="https://owasp.org/Top10/A03_2021-Injection/\nhttps://cwe.mitre.org/data/definitions/78.html",
                               steps=f"commix --batch -u '{t['url']}'" + (f" --data '{t['data']}'" if t.get("data") else "")))
    log(f"commix: {len(targets)} target diuji, {len(res)} command injection terkonfirmasi")
    return res


def katana_crawl(url: str, log: Log, headers: list[str] | None = None, depth: int = 3, max_seconds: int = 300) -> list[str]:
    """Crawler ProjectDiscovery katana: mem-parse JavaScript (endpoint SPA, fetch/axios) dan berkas yang dikenal
    (robots, sitemap). Mode standar (tanpa headless browser). Return daftar URL in-scope."""
    from .web import LOGOUT, STATIC_EXT  # noqa: PLC0415
    with _tmpdir() as tmp:
        out_file = Path(tmp) / "katana.jsonl"
        args = ["katana", "-u", url, "-jc", "-kf", "all", "-d", str(depth), "-ct", str(max_seconds), "-fs", "fqdn",
                "-c", "10", "-rl", "30", "-timeout", "10", "-silent", "-jsonl", "-o", str(out_file), "-nc", "-duc"]
        for h in headers or []:
            args += ["-H", h]
        code, out, err = run_tool(args, timeout=max_seconds + 120)
        lines = out_file.read_text(encoding="utf-8", errors="replace").splitlines() if out_file.exists() else []
    urls = []
    for line in lines:
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        u = ((d.get("request") or {}).get("endpoint") or d.get("endpoint") or "").split("#")[0]
        if u.startswith("http") and not LOGOUT.search(u) and not STATIC_EXT.search(u):
            urls.append(u)
    urls = list(dict.fromkeys(urls))
    if not lines and code not in (0, None):
        log(f"katana keluar dengan kode {code}: {(err or '').strip()[-200:]}")
    log(f"katana: {len(urls)} URL ditemukan (parsing JavaScript, kedalaman {depth})")
    return urls
