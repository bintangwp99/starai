"""VA server: Nmap -sV jika terpasang, kalau tidak TCP connect scan + banner grab bawaan."""
from __future__ import annotations

import re
import socket
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from ..models import Finding
from .base import Log, has_tool, run_tool

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 2375, 3000,
             3306, 3389, 5000, 5432, 5601, 5900, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017]

RISKY = {
    21: ("FTP terbuka (kredensial tidak terenkripsi)", "medium"),
    23: ("Telnet terbuka", "high"),
    445: ("SMB terbuka ke jaringan", "high"),
    2375: ("Docker API tanpa TLS terbuka", "critical"),
    3306: ("MySQL dapat diakses dari luar", "high"),
    3389: ("RDP terbuka", "medium"),
    5432: ("PostgreSQL dapat diakses dari luar", "high"),
    5900: ("VNC terbuka", "high"),
    6379: ("Redis dapat diakses dari luar", "critical"),
    9200: ("Elasticsearch dapat diakses dari luar", "critical"),
    11211: ("Memcached dapat diakses dari luar", "high"),
    27017: ("MongoDB dapat diakses dari luar", "critical"),
    1433: ("MSSQL dapat diakses dari luar", "high"),
}

# Versi minimum yang dianggap sudah ditambal (sederhana; Trivy/Nuclei/Nmap NSE memberi hasil lebih lengkap)
MIN_VERSIONS = {
    "openssh": ((9, 8), "high", "OpenSSH versi lama (rentan CVE-2024-6387 regreSSHion dan lainnya)"),
    "apache": ((2, 4, 62), "medium", "Apache httpd versi lama"),
    "nginx": ((1, 26), "low", "nginx versi lama"),
}


def _ver_tuple(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def _version_findings(host: str, port: int, banner: str, tool: str) -> list[Finding]:
    out = []
    low = banner.lower()
    for product, (minv, sev, title) in MIN_VERSIONS.items():
        m = re.search(product + r"[_/ ]?(\d+(?:\.\d+){0,2})", low)
        if m and _ver_tuple(m.group(1)) < minv:
            out.append(Finding("VA", tool, f"outdated-{product}", title, sev, f"{host}:{port}", evidence=banner[:160],
                               cwe="CWE-1104", remediation=f"Perbarui {product} ke versi >= {'.'.join(map(str, minv))}."))
    return out


def _probe(host: str, port: int) -> tuple[int, str] | None:
    try:
        with socket.create_connection((host, port), timeout=1.5) as s:
            s.settimeout(1.5)
            try:
                if port in (80, 8080, 8000, 3000, 5000, 8888, 9000):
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
        server = next((l for l in banner.splitlines() if l.lower().startswith("server:")), first)
        if port in RISKY:
            title, sev = RISKY[port]
            out.append(Finding("VA", "builtin-va", f"open-port-{port}", title, sev, f"{host}:{port}", evidence=first[:160],
                               cwe="CWE-284", remediation="Tutup port di firewall atau batasi ke IP internal."))
        out += _version_findings(host, port, server, "builtin-va")
    log(f"VA bawaan: {len(results)} port terbuka, {len(out)} temuan")
    out.append(Finding("VA", "builtin-va", "open-ports", f"Port terbuka: {', '.join(str(p) for p, _ in results) or 'tidak ada'}",
                       "info", host, remediation="Pastikan hanya layanan yang diperlukan yang terbuka."))
    return out


def nmap_scan(host: str, log: Log) -> list[Finding]:
    code, out, err = run_tool(["nmap", "-sV", "-T3", "--top-ports", "1000", "-oX", "-", host], timeout=1800)
    root = ET.fromstring(out)
    res: list[Finding] = []
    opened = []
    for port_el in root.iter("port"):
        state = port_el.find("state")
        if state is None or state.get("state") != "open":
            continue
        port = int(port_el.get("portid"))
        svc = port_el.find("service")
        desc = " ".join(filter(None, [svc.get("product"), svc.get("version")])) if svc is not None else ""
        opened.append(f"{port}/{svc.get('name') if svc is not None else '?'}")
        if port in RISKY:
            title, sev = RISKY[port]
            res.append(Finding("VA", "nmap", f"open-port-{port}", title, sev, f"{host}:{port}", evidence=desc,
                               cwe="CWE-284", remediation="Tutup port di firewall atau batasi ke IP internal."))
        res += _version_findings(host, port, desc, "nmap")
    res.append(Finding("VA", "nmap", "open-ports", f"Port terbuka: {', '.join(opened) or 'tidak ada'}", "info", host))
    log(f"Nmap: {len(opened)} port terbuka, {len(res)} temuan")
    return res


def run(server_host: str, log: Log) -> list[Finding]:
    host = server_host.strip()
    if not host:
        log("VA dilewati: host server kosong")
        return []
    if has_tool("nmap"):
        try:
            return nmap_scan(host, log)
        except Exception as e:  # noqa: BLE001
            log(f"nmap gagal ({e}), pakai pemindai bawaan")
    else:
        log("nmap tidak terpasang, pakai pemindai port bawaan")
    return builtin_scan(host, log)
