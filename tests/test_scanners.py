"""Uji modul DAST/Pentest/VA terhadap server HTTP lokal yang sengaja rentan, dan audit SSH dengan klien palsu."""
import json
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from starai import kb, runner
from starai.models import Finding
from starai.scanners import dast, hostaudit, pentest, va, web

SESSION = "sesi-rahasia-987"
PASSWORD = "Rahasia123!"


class Vuln(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/7.4.3")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        p = u.path
        if p == "/":
            return self._send(200, '<script src="/app.js"></script><script src="/js/jquery-1.12.4.min.js"></script>'
                                   '<a href="/search?q=hi">s</a><a href="/product?id=1">p</a><a href="/go?next=/x">g</a>'
                                   '<a href="/page?file=a.txt">f</a><a href="/greet?name=bob">h</a>')
        if p == "/app.js":
            return self._send(200, 'fetch("/api/users")', "application/javascript")
        if p == "/js/jquery-1.12.4.min.js":
            return self._send(200, "/*! jQuery v1.12.4 */", "application/javascript")
        if p == "/search":
            return self._send(200, "Hasil " + q.get("q", ""))
        if p == "/product":
            v = q.get("id", "")
            if "'" in v and "AND" not in v:
                return self._send(500, "You have an error in your SQL syntax; check the manual for MySQL server")
            return self._send(200, "Produk tidak ditemukan" if re.search(r"7=8|'7'='8", v) else "Produk kopi " * 20)
        if p == "/go":
            self.send_response(302)
            self.send_header("Location", q.get("next", "/").replace("\r", "").replace("\n", ""))
            self.end_headers()
            return None
        if p == "/page":
            f = q.get("file", "")
            return self._send(200, "root:x:0:0:root:/root:/bin/bash" if ".." in f and "passwd" in f else "isi")
        if p == "/greet":
            n = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), q.get("name", ""))
            return self._send(200, "Halo " + n.replace("<", "&lt;"))
        if p == "/login":
            return self._send(200, '<form method="post" action="/login"><input name="email" type="email">'
                                   '<input name="password" type="password"></form>')
        if p == "/account":
            if SESSION not in (self.headers.get("Cookie") or ""):
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return None
            return self._send(200, '<a href="/admin/panel">admin</a>')
        if p == "/admin/panel":
            return self._send(200, "Panel admin, daftar pesanan " * 20)  # tidak memeriksa login
        if p == "/api/users":
            return self._send(200, json.dumps([{"email": "a@b.c", "phone": "0812"}]), "application/json")
        if p == "/.env":
            return self._send(200, "DB_PASSWORD=bocor", "text/plain")
        return self._send(404, "tidak ada")

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        data = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        if self.path == "/login" and data.get("password") == PASSWORD:
            self.send_response(302)
            self.send_header("Location", "/account")
            self.send_header("Set-Cookie", f"PHPSESSID={SESSION}; Path=/")
            self.end_headers()
            return None
        return self._send(200, '<p>salah</p><form method="post"><input name="password" type="password"></form>')

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def target(monkeypatch_module=None):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Vuln)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for mod in (web, dast, pentest):
        mod.DELAY = 0
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def _login(url):
    return {"web": {"kind": "form", "login_url": url + "login", "username": "tester@contoh.id", "password": PASSWORD}}


def test_pentest_finds_injections_and_access_control(target):
    logs = []
    fs = pentest.run(target, logs.append, {"pentest_level": "aman", "depth": "cepat"}, _login(target))
    rules = {f.rule_id for f in fs}
    for r in ("sqli-error", "sqli-boolean", "xss-reflected", "ssti", "path-traversal", "open-redirect",
              "broken-access-control", "api-pii-unauth"):
        assert r in rules, (r, rules, logs)
    assert any("Login form: HTTP" in m and "berhasil" in m for m in logs)
    assert all(PASSWORD not in (f.evidence + f.steps) for f in fs)
    sqli = next(f for f in fs if f.rule_id == "sqli-error")
    assert sqli.param == "id" and sqli.steps.startswith("curl")


def test_dast_checks_headers_files_and_js(target):
    fs = dast.run(target, lambda m: None, {"depth": "cepat"}, {})
    rules = {f.rule_id for f in fs}
    assert {"missing-content-security-policy", "no-https", "exposed-.env", "banner-x-powered-by"} <= rules, rules


def test_va_app_detects_outdated_components(target):
    fs = va.run("", lambda m: None, {"depth": "cepat"}, {}, target_url=target)
    rules = {f.rule_id for f in fs}
    assert "js-jquery" in rules and "outdated-php-app" in rules, rules


def test_kb_enrich_fills_context():
    f = kb.enrich(Finding("Pentest", "t", "sqli-error", "SQLi", "critical", "http://x", cwe="CWE-89"))
    assert f.owasp.startswith("A03") and f.impact and "cheatsheetseries" in f.references and f.cvss == "9.1"
    g = kb.enrich(Finding("SAST", "trivy", "CVE-2024-1234", "Dependensi rentan (CVE-2024-1234)", "high", "package-lock.json"))
    assert "nvd.nist.gov/vuln/detail/CVE-2024-1234" in g.references


class _FakeStd:
    def __init__(self, text):
        self.text = text

    def read(self, n=-1):
        return self.text.encode()


class _FakeSSH:
    OUT = {
        "os-release": 'ID=ubuntu\nVERSION_ID="20.04"\nPRETTY_NAME="Ubuntu 20.04.6 LTS"',
        "uname": "5.4.0-200-generic",
        "apt list": "openssl/focal-security 1.1.1f-1ubuntu2.24 amd64 [upgradable from: 1.1.1f-1ubuntu2.20]\n"
                    "curl/focal-updates 7.68.0-1ubuntu2.25 amd64 [upgradable from: 7.68.0-1ubuntu2.20]",
        "sshd": "PermitRootLogin yes\nPasswordAuthentication yes",
        "ss -tuln": "tcp LISTEN 0 80 0.0.0.0:3306 0.0.0.0:*",
        "ufw": "ufw=inactive\nfirewalld=inactive",
        "fail2ban": "inactive",
        "awk": "root\ntoor",
    }

    def exec_command(self, cmd, timeout=None):
        for k, v in self.OUT.items():
            if k in cmd:
                return None, _FakeStd(v), None
        return None, _FakeStd(""), None

    def close(self):
        pass


def test_ssh_audit_parses_server_state(monkeypatch):
    monkeypatch.setattr(hostaudit, "_connect", lambda host, ssh, log: _FakeSSH())
    fs = hostaudit.audit("10.0.0.5", {"username": "auditor"}, lambda m: None)
    rules = {f.rule_id for f in fs}
    for r in ("os-eol", "pending-security-updates", "ssh-root-login", "ssh-password-auth", "listen-all-3306",
              "no-firewall", "uid0-accounts"):
        assert r in rules, (r, rules)
    assert next(f for f in fs if f.rule_id == "pending-security-updates").severity == "high"  # openssl


def test_scan_with_credentials_and_project_overview(target):
    from fastapi.testclient import TestClient

    from starai import auth, db
    from starai.main import app

    user = f"u{uuid.uuid4().hex[:8]}"
    db.upsert_user(user, auth.hash_password("rahasia-uji-123"))
    c = TestClient(app)
    assert c.post("/api/login", json={"username": user, "password": "rahasia-uji-123"}).status_code == 200
    project = f"proj-{uuid.uuid4().hex[:6]}"
    bad = c.post("/api/scans", json={"project": project, "target_url": target, "modules": ["Pentest"], "consent": True,
                                     "consent_by": "QA", "web_auth": {"kind": "form", "login_url": "https://lain.example/login",
                                                                      "username": "a", "password": "b"}})
    assert bad.status_code == 400  # URL login harus satu domain dengan target
    ids = []
    for mod in ("DAST", "Pentest"):
        r = c.post("/api/scans", json={"project": project, "target_url": target, "modules": [mod], "consent": True,
                                       "consent_by": "QA", "depth": "cepat", "web_auth": _login(target)["web"]})
        assert r.status_code == 200, r.text
        ids.append(r.json()["id"])
    for sid in ids:
        for _ in range(120):
            s = c.get(f"/api/scans/{sid}").json()
            if s["status"] != "running":
                break
            time.sleep(0.5)
        assert s["status"] == "done", s["log"]
        assert PASSWORD not in s["log"] and PASSWORD not in json.dumps(s)
        assert "Login form" in s["options"]["auth_info"]
    ov = c.get("/api/overview", params={"project": project}).json()
    assert set(ov["modules"]) == {"DAST", "Pentest"} and ov["by_module"]["Pentest"] >= 5
    assert ov["ai_errors"] and "AI tidak aktif" in ov["ai_errors"][0]
    finding = next(f for f in ov["findings"] if f["rule_id"] == "sqli-error")
    assert finding["owasp"].startswith("A03") and finding["references"]
    before = c.get(f"/api/scans/{finding['scan_id']}").json()["summary"]["verified_total"]
    assert c.patch(f"/api/findings/{finding['id']}", json={"status": "false_positive", "note": "uji"}).status_code == 200
    after = c.get(f"/api/scans/{finding['scan_id']}").json()["summary"]["verified_total"]
    assert after == before - 1
    pdf = c.get("/api/report.pdf", params={"project": project})
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and len(pdf.content) > 8000
    assert runner.overview(project)["score"] > 0
