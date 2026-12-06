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


class GuessHandler(BaseHTTPRequestHandler):
    """Login API di /api/auth/login (tidak diberi tahu ke scanner), area /app terlindung; /basic pakai HTTP Basic."""

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path == "/api/auth/login":
            return self._send(405, b'{"detail":"Method Not Allowed"}')
        if self.path == "/basic":
            if self.headers.get("Authorization", "").startswith("Basic "):
                return self._send(200, b"<h1>ok</h1>", "text/html")
            return self._send(401, b"auth", "text/plain", {"WWW-Authenticate": 'Basic realm="x"'})
        if self.path == "/app":
            ok = "sid=s1" in self.headers.get("Cookie", "")
            return self._send(200 if ok else 401, b"<h1>dashboard</h1>" if ok else b"login", "text/html")
        return self._send(404, b"no", "text/plain")

    def do_POST(self):  # noqa: N802
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path == "/api/auth/login" and data.get("email") == "a@b.c" and data.get("password") == "p":
            return self._send(200, json.dumps({"data": {"accessToken": "jwt-" + "y" * 30}}).encode())
        return self._send(401, b'{"error":"invalid"}')


@pytest.fixture
def gsrv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), GuessHandler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def test_auto_guesses_login_url(gsrv):
    auth = AuthConfig(kind="auto", username="a@b.c", password="p")
    msgs = []
    with new_client(auth) as c:
        assert login(c, auth, msgs.append, gsrv + "/") is True
        assert c.headers["Authorization"] == "Bearer jwt-" + "y" * 30
    assert any("/api/auth/login" in m for m in msgs)


def test_auto_http_basic(gsrv):
    auth = AuthConfig(kind="auto", username="u", password="p")
    with new_client(auth) as c:
        assert login(c, auth, lambda m: None, gsrv + "/basic") is True
        assert c.get(gsrv + "/basic").status_code == 200


def test_auto_uses_given_cookie_and_token():
    ck = AuthConfig(kind="auto", value="sid=s1; other=2")
    with new_client(ck) as c:
        assert c.headers["Cookie"] == "sid=s1; other=2"
    tk = AuthConfig(kind="auto", value="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc")
    with new_client(tk) as c:
        assert c.headers["Authorization"].startswith("Bearer eyJ")
