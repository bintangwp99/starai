"""Uji mode autentikasi 'auto' (coba API JSON lalu form) dan deteksi MFA pada aplikasi target."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from starai.scanners.web import AuthConfig, login, new_client


class Handler(BaseHTTPRequestHandler):
    # Disetel per-test: "json" | "form" | "mfa"
    mode = "json"

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json", cookie=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path == "/login":
            return self._send(200, b"<form method=post action=/login><input name=user><input name=pass type=password></form>",
                              ctype="text/html")
        return self._send(404, b"no")

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode()
        if self.mode == "json":
            try:
                data = json.loads(raw)
            except ValueError:
                return self._send(400, b'{"error":"bad"}')
            if data.get("username") == "u" and data.get("password") == "p":
                return self._send(200, json.dumps({"access_token": "tok-" + "x" * 20}).encode())
            return self._send(401, b'{"error":"salah"}')
        if self.mode == "mfa":
            return self._send(200, json.dumps({"status": "mfa_required", "message": "Masukkan kode OTP dari authenticator"}).encode())
        # form
        if "pass=p" in raw and "user=u" in raw:
            return self._send(302, b"", cookie="sess=abc123; Path=/")
        return self._send(200, b"<form><input type=password></form>", ctype="text/html")


@pytest.fixture
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s, f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def test_auto_succeeds_via_json(srv):
    s, base = srv
    Handler.mode = "json"
    auth = AuthConfig(kind="auto", login_url=base + "/login", username="u", password="p")
    with new_client(auth) as c:
        assert login(c, auth, lambda m: None) is True
        assert c.headers["Authorization"].startswith("Bearer tok-")


def test_auto_falls_back_to_form(srv):
    s, base = srv
    Handler.mode = "form"
    auth = AuthConfig(kind="auto", login_url=base + "/login", username="u", password="p")
    with new_client(auth) as c:
        assert login(c, auth, lambda m: None) is True
        assert "sess" in c.cookies


def test_auto_detects_mfa(srv):
    s, base = srv
    Handler.mode = "mfa"
    msgs = []
    auth = AuthConfig(kind="auto", login_url=base + "/login", username="u", password="p")
    with new_client(auth) as c:
        assert login(c, auth, msgs.append) is False
    assert any("MFA" in m for m in msgs)


def test_auto_wrong_credentials_fail(srv):
    s, base = srv
    Handler.mode = "json"
    auth = AuthConfig(kind="auto", login_url=base + "/login", username="u", password="salah")
    with new_client(auth) as c:
        assert login(c, auth, lambda m: None) is False
