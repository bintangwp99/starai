"""Uji mesin IDOR/BOLA terhadap server lokal: endpoint terbuka (rentan), aman (kontrol kepemilikan), dan dapat dienumerasi."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from starai.scanners import idor
from starai.scanners.web import AuthConfig, Page, SiteMap, new_client

OWNER = {1000: "A", 2000: "B"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _user(self):
        cookie = self.headers.get("Cookie", "")
        return {"sess=validA": "A", "sess=validB": "B"}.get(cookie.strip())

    def _obj(self, oid):
        return json.dumps({"id": oid, "owner": OWNER.get(oid, "?"), "total": 123.45, "note": "catatan detail pesanan pelanggan"}).encode()

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        parts = self.path.split("/")
        try:
            oid = int(parts[-1])
        except ValueError:
            return self._send(404, b"not found")
        kind = parts[-2]
        if oid >= 1_000_000:
            return self._send(404, b"not found")
        if kind == "orders":                      # terbuka total: tanpa auth pun objek keluar
            return self._send(200, self._obj(oid))
        if kind == "private":                     # butuh login, tapi tanpa cek kepemilikan (dapat dienumerasi)
            return self._send(200, self._obj(oid)) if self._user() else self._send(401, b"login dulu")
        if kind == "secure":                      # aman: hanya pemilik objek
            u = self._user()
            if u is None:
                return self._send(401, b"login dulu")
            return self._send(200, self._obj(oid)) if OWNER.get(oid) == u else self._send(403, b"akses ditolak")
        return self._send(404, b"not found")


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def _sm(base, *paths):
    sm = SiteMap(base=base)
    for p in paths:
        sm.pages.append(Page(base + p, 200, {}, "", "application/json"))
        sm.param_urls.add(base + p)
    return sm


def test_idor_cross_account_flags_open_not_secure(srv):
    sm = _sm(srv, "/api/orders/1000", "/api/secure/1000")
    a = AuthConfig(kind="cookie", value="sess=validA")
    b = AuthConfig(kind="cookie", value="sess=validB")
    with new_client(a) as ca:
        out = idor.run(srv, sm, ca, a, lambda m: None, b, "aman")
    rules = {f.rule_id for f in out}
    assert "idor-cross-account" in rules
    assert any(f.location.endswith("/api/orders/1000") for f in out)
    assert not any("secure" in f.location for f in out)   # endpoint aman tidak boleh kena


def test_idor_unauth_flags_open(srv):
    sm = _sm(srv, "/api/orders/1000")
    a = AuthConfig(kind="cookie", value="sess=validA")
    with new_client(a) as ca:
        out = idor.run(srv, sm, ca, a, lambda m: None, None, "aman")
    assert any(f.rule_id == "idor-unauth" for f in out)


def test_idor_enumeration_single_account(srv):
    sm = _sm(srv, "/api/private/1000")
    a = AuthConfig(kind="cookie", value="sess=validA")
    with new_client(a) as ca:
        out = idor.run(srv, sm, ca, a, lambda m: None, None, "standar")
    enum = [f for f in out if f.rule_id == "idor-enum"]
    assert enum and enum[0].severity == "medium"


def test_idor_secure_endpoint_clean(srv):
    sm = _sm(srv, "/api/secure/1000")
    a = AuthConfig(kind="cookie", value="sess=validA")
    b = AuthConfig(kind="cookie", value="sess=validB")
    with new_client(a) as ca:
        out = idor.run(srv, sm, ca, a, lambda m: None, b, "standar")
    assert out == []


def test_idor_no_candidates():
    sm = SiteMap(base="http://x")
    sm.pages.append(Page("http://x/about", 200, {}, "", "text/html"))
    a = AuthConfig(kind="cookie", value="sess=validA")
    with new_client(a) as ca:
        assert idor.run("http://x/about", sm, ca, a, lambda m: None, None, "standar") == []
