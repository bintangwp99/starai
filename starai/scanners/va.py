"""VA menyeluruh: aplikasi + server.

Server  : Nmap -sV + skrip NSE aman (vulners/CVE, TLS, SSH, FTP, SMB, Redis, MongoDB, ...), cadangan
          pemindai TCP bawaan; audit terautentikasi lewat SSH (opsional, perintah baca-saja).
Aplikasi: sertifikat & protokol TLS, versi web server/bahasa, library JavaScript usang,
          Nuclei template CVE/EOL (jika terpasang).
"""
from __future__ import annotations

import re
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import httpx

from ..kb import cvss_severity
from ..models import Finding
from . import extra
from .base import Log, has_tool, run_tool  # noqa: F401
from .catalog import enabled
from .web import DELAY, AuthConfig, new_client, parse_html

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 2049, 2375, 2376,
             3000, 3306, 3389, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 8000, 8080, 8081, 8443, 8888, 9000,
             9090, 9200, 9300, 10250, 11211, 15672, 27017]

RISKY = {
    21: ("FTP terbuka (kredensial tidak terenkripsi)", "medium"),
    23: ("Telnet terbuka", "high"),
    111: ("RPCbind terbuka ke internet", "medium"),
    135: ("MS-RPC terbuka ke internet", "medium"),
    139: ("NetBIOS terbuka ke internet", "high"),
    445: ("SMB terbuka ke internet", "high"),
    1433: ("MSSQL dapat diakses dari luar", "high"),
    1521: ("Oracle DB dapat diakses dari luar", "high"),
    2049: ("NFS terbuka ke internet", "high"),
    2375: ("Docker API tanpa TLS terbuka", "critical"),
    2376: ("Docker API terbuka ke internet", "high"),
    3306: ("MySQL/MariaDB dapat diakses dari luar", "high"),
    3389: ("RDP terbuka ke internet", "medium"),
    5432: ("PostgreSQL dapat diakses dari luar", "high"),
    5601: ("Kibana dapat diakses dari luar", "medium"),
    5672: ("RabbitMQ (AMQP) dapat diakses dari luar", "medium"),
    5900: ("VNC terbuka", "high"),
    5984: ("CouchDB dapat diakses dari luar", "high"),
    6379: ("Redis dapat diakses dari luar", "critical"),
    6443: ("Kubernetes API dapat diakses dari luar", "medium"),
    9200: ("Elasticsearch dapat diakses dari luar", "critical"),
    9300: ("Elasticsearch transport terbuka", "high"),
    10250: ("Kubelet API terbuka", "critical"),
    11211: ("Memcached dapat diakses dari luar", "high"),
    15672: ("Panel RabbitMQ dapat diakses dari luar", "medium"),
    27017: ("MongoDB dapat diakses dari luar", "critical"),
}

# Versi minimum yang dianggap sudah ditambal / masih didukung
MIN_VERSIONS = {
    "openssh": ((9, 8), "high", "OpenSSH versi lama (rentan CVE-2024-6387 regreSSHion dan lainnya)", "CVE-2024-6387"),
    "apache": ((2, 4, 62), "medium", "Apache httpd versi lama", ""),
    "nginx": ((1, 26), "low", "nginx versi lama", ""),
    "php": ((8, 2), "high", "PHP versi sudah EOL (tidak mendapat patch keamanan)", ""),
    "microsoft-iis": ((10,), "high", "Microsoft IIS versi EOL", ""),
    "openssl": ((3, 0), "high", "OpenSSL 1.x sudah EOL", ""),
    "proftpd": ((1, 3, 8), "medium", "ProFTPD versi lama", ""),
    "vsftpd": ((3, 0, 5), "low", "vsftpd versi lama", ""),
    "exim": ((4, 98), "high", "Exim versi lama", ""),
    "mysql": ((8, 0, 36), "medium", "MySQL versi lama", ""),
    "mariadb": ((10, 6), "medium", "MariaDB versi EOL", ""),
    "postgresql": ((13,), "medium", "PostgreSQL versi EOL", ""),
    "redis": ((7, 2), "medium", "Redis versi lama", ""),
}

# Library frontend: (regex nama, versi aman minimum, severity, judul, CVE/referensi)
JS_LIBS = [
    ("jquery", re.compile(r"jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js|jQuery v(\d+\.\d+\.\d+)|jquery@(\d+\.\d+\.\d+)", re.I), (3, 5, 0),
     "medium", "jQuery versi lama rentan XSS", "CVE-2020-11022, CVE-2020-11023"),
    ("jquery-ui", re.compile(r"jquery-ui[.-]?(\d+\.\d+\.\d+)|jQuery UI - v(\d+\.\d+\.\d+)", re.I), (1, 13, 0),
     "medium", "jQuery UI versi lama rentan XSS", "CVE-2021-41182, CVE-2021-41183, CVE-2021-41184"),
    ("bootstrap", re.compile(r"bootstrap[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js|Bootstrap v(\d+\.\d+\.\d+)|bootstrap@(\d+\.\d+\.\d+)", re.I),
     (4, 3, 1), "medium", "Bootstrap versi lama rentan XSS", "CVE-2019-8331"),
    ("angularjs", re.compile(r"angular[.-]?(1\.\d+\.\d+)(?:\.min)?\.js|AngularJS v(1\.\d+\.\d+)|angular@(1\.\d+\.\d+)", re.I), (2, 0, 0),
     "medium", "AngularJS 1.x sudah EOL (tidak ada patch keamanan)", "CVE-2022-25869, CVE-2023-26116"),
    ("lodash", re.compile(r"lodash[.-]?(\d+\.\d+\.\d+)|lodash@(\d+\.\d+\.\d+)|lodash (\d+\.\d+\.\d+)", re.I), (4, 17, 21),
     "high", "lodash versi lama rentan prototype pollution / command injection", "CVE-2021-23337, CVE-2020-8203"),
    ("moment", re.compile(r"moment[.-]?(\d+\.\d+\.\d+)|moment@(\d+\.\d+\.\d+)|//! moment\.js\s*//! version : (\d+\.\d+\.\d+)", re.I),
     (2, 29, 4), "medium", "Moment.js versi lama rentan ReDoS / path traversal", "CVE-2022-31129, CVE-2022-24785"),
    ("handlebars", re.compile(r"handlebars[.-]?v?(\d+\.\d+\.\d+)|handlebars@(\d+\.\d+\.\d+)", re.I), (4, 7, 7),
     "high", "Handlebars versi lama rentan prototype pollution / RCE", "CVE-2021-23369, CVE-2021-23383"),
    ("dompurify", re.compile(r"dompurify@(\d+\.\d+\.\d+)|DOMPurify (\d+\.\d+\.\d+)", re.I), (3, 1, 3),
     "medium", "DOMPurify versi lama dapat di-bypass (XSS)", "CVE-2024-45801, CVE-2024-47875"),
]

DISTRO = re.compile(r"(ubuntu|debian|deb\d+u\d+|\.el\d|el\d_|rhel|centos|alpine|amzn)", re.I)
NSE_SCRIPTS = ("vulners,ssl-enum-ciphers,ssl-cert,ssh2-enum-algos,ftp-anon,http-methods,http-server-header,"
               "smb2-security-mode,redis-info,mongodb-info,memcached-info,mysql-info")


def _ver(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def _f(rule: str, title: str, sev: str, loc: str, tool: str = "builtin-va", **kw) -> Finding:
    return Finding("VA", tool, rule, title, sev, loc, **kw)


def _version_findings(loc: str, banner: str, tool: str) -> list[Finding]:
    out = []
    low = banner.lower()
    for product, (minv, sev, title, cve) in MIN_VERSIONS.items():
        m = re.search(re.escape(product).replace("\\-", "[- ]?") + r"[_/ ]?v?(\d+(?:\.\d+){0,2})", low)
        if not m or _ver(m.group(1)) >= minv:
            continue
        note = ""
        if DISTRO.search(banner):
            sev = "low" if sev in ("high", "medium") else sev
            note = ("Versi berasal dari paket distro; patch keamanan sering di-backport tanpa mengubah nomor versi. "
                    "Pastikan paket sudah versi terbaru dari repositori distro (audit SSH StarAI memeriksanya).")
        out.append(_f(f"outdated-{product}", title + (f" ({cve})" if cve else ""), sev, loc, tool, evidence=banner[:200], cwe="CWE-1104",
                      description=note, remediation=f"Perbarui {product} ke versi >= {'.'.join(map(str, minv))} atau paket keamanan terbaru dari distro."))
    return out


# ---------------- server: port & layanan ----------------
def _probe(host: str, port: int) -> tuple[int, str] | None:
    try:
        with socket.create_connection((host, port), timeout=1.5) as s:
            s.settimeout(1.5)
            try:
                if port in (80, 8080, 8000, 3000, 5000, 8888, 9000, 8081, 9090):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(256).decode("latin-1", "replace").strip()
            except OSError:
                banner = ""
            return port, banner
    except OSError:
        return None


def builtin_scan(host: str, log: Log) -> list[Finding]:
    with ThreadPoolExecutor(max_workers=20) as ex:
        results = [r for r in ex.map(lambda p: _probe(host, p), TOP_PORTS) if r]
    out = []
    for port, banner in results:
        first = banner.splitlines()[0] if banner else ""
        server = next((ln for ln in banner.splitlines() if ln.lower().startswith("server:")), first)
        if port in RISKY:
            title, sev = RISKY[port]
            out.append(_f(f"open-port-{port}", title, sev, f"{host}:{port}", evidence=first[:160], cwe="CWE-284",
                          remediation="Tutup port di firewall (mis. `ufw deny`) atau batasi ke IP internal/VPN; bind layanan ke 127.0.0.1."))
        out += _version_findings(f"{host}:{port}", server, "builtin-va")
    log(f"VA bawaan: {len(results)} dari {len(TOP_PORTS)} port umum terbuka, {len(out)} temuan")
    out.append(_f("open-ports", f"Port terbuka: {', '.join(str(p) for p, _ in results) or 'tidak ada'}", "info", host,
                  evidence="\n".join(f"{p}/tcp {b.splitlines()[0][:80] if b else ''}" for p, b in results),
                  remediation="Pastikan hanya layanan yang diperlukan yang terbuka ke internet."))
    return out


def _nse(script) -> tuple[str, str]:
    return script.get("id", ""), script.get("output", "") or ""


def _vulners(script, loc: str, svc_desc: str) -> Finding | None:
    rows = []
    for t in script.iter("table"):
        el = {e.get("key"): (e.text or "") for e in t.findall("elem")}
        if el.get("id") and el.get("cvss"):
            try:
                rows.append((float(el["cvss"]), el["id"], el.get("type", ""), el.get("is_exploit") == "true"))
            except ValueError:
                continue
    if not rows:
        for m in re.finditer(r"((?:CVE|PRION:CVE)-\d{4}-\d+|[A-Z0-9_:\-]{6,})\s+(\d+\.\d+)\s+https?://\S+(\s+\*EXPLOIT\*)?", _nse(script)[1]):
            rows.append((float(m.group(2)), m.group(1), "cve" if "CVE" in m.group(1) else "", bool(m.group(3))))
    cves = sorted({r for r in rows if "CVE-" in r[1]}, key=lambda r: -r[0])
    if not cves:
        return None
    top = cves[0][0]
    sev = cvss_severity(top)
    note = ""
    if DISTRO.search(svc_desc):
        sev = {"critical": "medium", "high": "medium"}.get(sev, sev)
        note = ("Layanan berasal dari paket distro: banyak CVE di bawah mungkin sudah ditambal lewat backport. "
                "Verifikasi dengan audit SSH (paket yang menunggu update keamanan) atau changelog paket. ")
    exploits = sum(1 for r in cves if r[3])
    listing = "\n".join(f"{r[1].replace('PRION:', '')}  CVSS {r[0]}{'  [exploit publik]' if r[3] else ''}" for r in cves[:12])
    refs = "\n".join(f"https://nvd.nist.gov/vuln/detail/{r[1].replace('PRION:', '')}" for r in cves[:5])
    return _f("known-cves", f"{svc_desc or 'Layanan'}: {len(cves)} CVE diketahui (CVSS tertinggi {top})", sev, loc, "nmap-vulners",
              evidence=listing, cvss=str(top), cwe="CWE-1104", references=refs,
              description=note + f"Dicocokkan dari versi layanan (CPE) ke basis data Vulners. {exploits} CVE memiliki exploit publik.",
              remediation="Perbarui layanan ke versi terbaru yang didukung vendor/distro; bila belum bisa, batasi akses jaringan ke layanan ini.")


def _nse_findings(host: str, port: int, svc_desc: str, scripts: list, log: Log) -> list[Finding]:
    out = []
    loc = f"{host}:{port}"
    for sc in scripts:
        sid, text = _nse(sc)
        if sid == "vulners":
            f = _vulners(sc, loc, svc_desc)
            if f:
                out.append(f)
        elif sid == "ssl-enum-ciphers":
            old = [v for v in ("SSLv3", "TLSv1.0", "TLSv1.1") if re.search(rf"^\s*{re.escape(v)}:", text, re.M)]
            if old:
                out.append(_f("tls-old-protocol", f"Protokol usang diizinkan: {', '.join(old)}", "medium", loc, "nmap", cwe="CWE-326",
                              evidence=text[:400], remediation="Nonaktifkan SSLv3/TLS 1.0/1.1; izinkan hanya TLS 1.2 dan 1.3 "
                                                               "(nginx: `ssl_protocols TLSv1.2 TLSv1.3;`).",
                              references="https://ssl-config.mozilla.org/"))
            m = re.search(r"least strength:\s*([A-F])", text)
            if m and m.group(1) in "CDEF":
                out.append(_f("tls-weak-cipher", f"Cipher TLS lemah (nilai terendah {m.group(1)})", "medium", loc, "nmap", cwe="CWE-326",
                              evidence=text[:400], remediation="Pakai daftar cipher 'intermediate' dari Mozilla SSL Config Generator.",
                              references="https://ssl-config.mozilla.org/"))
        elif sid == "ssl-cert":
            m = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", text)
            if m:
                days = (datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
                if days < 0:
                    out.append(_f("cert-expired", "Sertifikat TLS sudah kedaluwarsa", "high", loc, "nmap", cwe="CWE-298",
                                  evidence=f"Not valid after: {m.group(1)}", remediation="Perbarui sertifikat dan aktifkan perpanjangan otomatis (certbot renew)."))
                elif days < 14:
                    out.append(_f("cert-expiring", f"Sertifikat TLS kedaluwarsa dalam {days} hari", "medium", loc, "nmap", cwe="CWE-298",
                                  evidence=f"Not valid after: {m.group(1)}", remediation="Perbarui sertifikat; pastikan timer certbot aktif."))
        elif sid == "ssh2-enum-algos":
            weak = sorted(set(re.findall(r"(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|"
                                         r"ssh-dss|arcfour\w*|[\w-]+-cbc|hmac-md5[\w@.-]*|hmac-sha1-96|umac-64[\w@.-]*)", text)))
            if weak:
                out.append(_f("ssh-weak-algos", "SSH mengizinkan algoritma lemah", "low", loc, "nmap", cwe="CWE-327",
                              evidence=", ".join(weak)[:300],
                              remediation="Batasi KexAlgorithms/Ciphers/MACs di sshd_config ke algoritma modern (curve25519, chacha20-poly1305, "
                                          "aes-gcm, hmac-sha2-*-etm).", references="https://www.ssh-audit.com/hardening_guides.html"))
        elif sid == "ftp-anon" and "Anonymous FTP login allowed" in text:
            out.append(_f("ftp-anonymous", "FTP mengizinkan login anonim", "high", loc, "nmap", cwe="CWE-284", evidence=text[:300],
                          remediation="Matikan anonymous login (vsftpd: `anonymous_enable=NO`) atau ganti dengan SFTP."))
        elif sid == "http-methods" and "Potentially risky methods" in text:
            out.append(_f("http-risky-methods", "Metode HTTP berisiko diizinkan", "low", loc, "nmap", cwe="CWE-650", evidence=text[:200],
                          remediation="Batasi metode HTTP (GET, POST, HEAD) di web server."))
        elif sid == "smb2-security-mode" and "not required" in text:
            out.append(_f("smb-signing", "SMB signing tidak diwajibkan", "medium", loc, "nmap", cwe="CWE-294", evidence=text[:200],
                          remediation="Wajibkan SMB signing dan jangan buka SMB ke internet."))
        elif sid == "redis-info" and re.search(r"Version|Operating System", text):
            out.append(_f("redis-noauth", "Redis dapat diakses tanpa autentikasi", "critical", loc, "nmap", cwe="CWE-306", evidence=text[:300],
                          remediation="Aktifkan `requirepass`/ACL, bind ke 127.0.0.1, dan tutup port 6379 di firewall."))
        elif sid == "mongodb-info" and re.search(r"version|databases", text, re.I):
            out.append(_f("mongodb-noauth", "MongoDB dapat diakses tanpa autentikasi", "critical", loc, "nmap", cwe="CWE-306",
                          evidence=text[:300], remediation="Aktifkan autentikasi (security.authorization: enabled) dan bind ke 127.0.0.1."))
        elif sid == "memcached-info" and "Process ID" in text:
            out.append(_f("memcached-open", "Memcached terbuka (bisa disalahgunakan untuk amplifikasi DDoS)", "high", loc, "nmap",
                          cwe="CWE-306", evidence=text[:200], remediation="Bind ke 127.0.0.1, matikan UDP (-U 0), tutup port 11211."))
    return out


def nmap_scan(host: str, depth: str, log: Log) -> list[Finding]:
    ports = {"cepat": ["--top-ports", "100"], "standar": ["--top-ports", "1000"], "menyeluruh": ["-p-"]}.get(depth, ["--top-ports", "1000"])
    base = ["nmap", "-Pn", "-sV", "--version-intensity", "5", "-T4", "--host-timeout", "55m", *ports, "-oX", "-"]
    log(f"Nmap: {' '.join(ports)} + deteksi versi + skrip NSE ({NSE_SCRIPTS.count(',') + 1} skrip aman)")
    code, out, err = run_tool(base + ["--script", NSE_SCRIPTS, host], timeout=3600)
    if "<nmaprun" not in out:
        log(f"Nmap dengan NSE gagal ({err.strip()[:160]}), ulangi tanpa skrip")
        code, out, err = run_tool(base + [host], timeout=3600)
    root = ET.fromstring(out)
    res: list[Finding] = []
    opened = []
    for port_el in root.iter("port"):
        state = port_el.find("state")
        if state is None or state.get("state") != "open":
            continue
        port = int(port_el.get("portid"))
        svc = port_el.find("service")
        name = svc.get("name", "?") if svc is not None else "?"
        desc = " ".join(filter(None, [svc.get("product"), svc.get("version"), svc.get("extrainfo")])) if svc is not None else ""
        opened.append(f"{port}/{port_el.get('protocol', 'tcp')} {name} {desc}".strip())
        if port in RISKY:
            title, sev = RISKY[port]
            res.append(_f(f"open-port-{port}", title, sev, f"{host}:{port}", "nmap", evidence=f"{name} {desc}".strip(), cwe="CWE-284",
                          remediation="Tutup port di firewall (mis. `ufw deny`) atau batasi ke IP internal/VPN; bind layanan ke 127.0.0.1."))
        res += _version_findings(f"{host}:{port}", desc, "nmap")
        res += _nse_findings(host, port, desc, port_el.findall("script"), log)
    res.append(_f("open-ports", f"Port terbuka: {len(opened)} layanan", "info", host, "nmap", evidence="\n".join(opened) or "tidak ada",
                  remediation="Pastikan hanya layanan yang diperlukan yang terbuka ke internet."))
    log(f"Nmap: {len(opened)} port terbuka, {len(res)} temuan")
    return res


# ---------------- TLS ----------------
def tls_checks(host: str, port: int, log: Log) -> list[Finding]:
    out = []
    loc = f"{host}:{port}"
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            cert = ss.getpeercert()
            proto = ss.version()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        if days < 14:
            out.append(_f("cert-expiring", f"Sertifikat TLS kedaluwarsa dalam {days} hari", "medium" if days >= 0 else "high", loc,
                          cwe="CWE-298", evidence=f"notAfter {cert['notAfter']}",
                          remediation="Perbarui sertifikat dan pastikan perpanjangan otomatis berjalan (certbot renew --dry-run)."))
        log(f"TLS {loc}: sertifikat valid, {proto}, berlaku {days} hari lagi")
    except ssl.SSLCertVerificationError as e:
        out.append(_f("cert-invalid", "Sertifikat TLS tidak valid", "high", loc, cwe="CWE-295", evidence=str(e)[:200],
                      remediation="Pasang sertifikat dari CA tepercaya (mis. Let's Encrypt) yang cocok dengan nama domain dan rantai lengkap."))
    except (OSError, ssl.SSLError) as e:
        log(f"TLS {loc}: tidak dapat diperiksa ({e})")
        return out
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.set_ciphers("ALL:@SECLEVEL=0")
            c.minimum_version = c.maximum_version = ver
            with socket.create_connection((host, port), timeout=6) as s, c.wrap_socket(s, server_hostname=host):
                out.append(_f(f"tls-{name.replace(' ', '').lower()}", f"Server menerima protokol usang {name}", "medium", loc, cwe="CWE-326",
                              remediation="Izinkan hanya TLS 1.2 dan 1.3.", references="https://ssl-config.mozilla.org/"))
        except (OSError, ssl.SSLError, ValueError):
            continue
    return out


# ---------------- aplikasi ----------------
def app_checks(url: str, log: Log, auth: AuthConfig | None) -> list[Finding]:
    out: list[Finding] = []
    with new_client(auth) as c:
        try:
            r = c.get(url)
        except httpx.HTTPError as e:
            log(f"VA aplikasi: {url} tidak dapat dihubungi ({e})")
            return out
        h = {k.lower(): v for k, v in r.headers.items()}
        for k in ("server", "x-powered-by", "x-aspnet-version"):
            if h.get(k):
                out += [Finding(**{**f.__dict__, "rule_id": f.rule_id + "-app"}) for f in _version_findings(url, f"{h[k]}", "builtin-va")]
        sources = [r.text[:500_000]]
        scripts = [urljoin(str(r.url), s) for s in parse_html(r.text).scripts][:20]
        for s in scripts:
            sources.append(s)
            if urlparse(s).netloc == urlparse(url).netloc:
                try:
                    time.sleep(DELAY)
                    sources.append(c.get(s).text[:4000])  # banner versi biasanya di awal berkas
                except httpx.HTTPError:
                    pass
    blob = "\n".join(sources)
    for name, rx, minv, sev, title, cves in JS_LIBS:
        versions = {next(g for g in m.groups() if g) for m in rx.finditer(blob)}
        bad = sorted(v for v in versions if _ver(v) < minv)
        if bad:
            out.append(_f(f"js-{name}", f"{title} ({name} {', '.join(bad)})", sev, url, evidence=f"Terdeteksi {name} versi {', '.join(bad)}",
                          cwe="CWE-1104", references="\n".join(f"https://nvd.nist.gov/vuln/detail/{c.strip()}" for c in cves.split(",")),
                          description=f"Library frontend dengan kerentanan publik: {cves}.",
                          remediation=f"Perbarui {name} ke versi >= {'.'.join(map(str, minv))} (atau mayor terbaru) dan uji ulang."))
    log(f"VA aplikasi: komponen web & library JS diperiksa, {len(out)} temuan")
    return out


def run(server_host: str, log: Log, options: dict | None = None, secrets: dict | None = None,
        target_url: str = "") -> list[Finding]:
    options, secrets = options or {}, secrets or {}
    host = server_host.strip() or (urlparse(target_url).hostname or "")
    if not host and not target_url:
        log("VA dilewati: host server dan URL aplikasi kosong")
        return []
    depth = options.get("depth", "standar")
    findings: list[Finding] = []

    # --- server ---
    if host:
        if not server_host.strip():
            log(f"VA server: host diambil dari URL aplikasi ({host})")
        if enabled("VA", "nmap", options):
            try:
                findings += nmap_scan(host, depth, log)
            except Exception as e:  # noqa: BLE001
                log(f"nmap gagal ({e}), pakai pemindai bawaan")
                findings += builtin_scan(host, log)
        elif enabled("VA", "builtin", options):
            log("nmap tidak dipakai, pakai pemindai port bawaan")
            findings += builtin_scan(host, log)
        ssh_port = int((secrets.get("ssh") or {}).get("port") or 22)
        if enabled("VA", "ssh-audit", options):
            if _probe(host, ssh_port):
                try:
                    log(f"ssh-audit: algoritma & CVE SSH di {host}:{ssh_port}")
                    findings += extra.ssh_audit_scan(host, ssh_port, log)
                except Exception as e:  # noqa: BLE001
                    log(f"ssh-audit gagal: {e}")
            else:
                log(f"ssh-audit dilewati: port SSH {ssh_port} tertutup")
        if enabled("VA", "testssl", options):
            tls_host, tls_port = (urlparse(target_url).hostname, urlparse(target_url).port or 443)                 if target_url.startswith("https://") else (host, 443)
            if _probe(tls_host, tls_port):
                try:
                    log(f"testssl.sh: audit TLS {tls_host}:{tls_port} (2-6 menit)")
                    findings += extra.testssl_scan(tls_host, tls_port, log)
                except Exception as e:  # noqa: BLE001
                    log(f"testssl.sh gagal: {e}")
        ssh = secrets.get("ssh") or {}
        if ssh.get("username") and enabled("VA", "ssh_audit", options):
            from .hostaudit import audit  # noqa: PLC0415
            try:
                findings += audit(host, ssh, log)
            except Exception as e:  # noqa: BLE001
                log(f"Audit SSH gagal: {e}")
        else:
            log("Audit server terautentikasi (SSH) dilewati: kredensial SSH tidak diisi")

    # --- aplikasi ---
    if target_url:
        u = urlparse(target_url)
        if enabled("VA", "builtin", options):
            if u.scheme == "https":
                findings += tls_checks(u.hostname, u.port or 443, log)
            findings += app_checks(target_url, log, AuthConfig.from_dict(secrets.get("web")))
        if enabled("VA", "nuclei", options):
            from .dast import nuclei_scan  # noqa: PLC0415
            try:
                log("Nuclei: template CVE / EOL / KEV terhadap aplikasi")
                findings += nuclei_scan([target_url], log, "VA", ["-tags", "cve,eol,kev"] if depth != "cepat"
                                        else ["-tags", "kev,eol"], timeout=3000)
            except Exception as e:  # noqa: BLE001
                log(f"nuclei gagal: {e}")
    if host and not target_url and enabled("VA", "builtin", options):
        for p in (443,):
            findings += tls_checks(host, p, log) if _probe(host, p) else []
    return findings
