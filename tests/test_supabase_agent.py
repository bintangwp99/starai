"""Uji modul Supabase (RLS, IDOR, storage, signup) memakai server PostgREST palsu, dan agen AI dengan model palsu."""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from starai.scanners import agent, supabase
from starai.scanners.web import AuthConfig, SiteMap, new_client


def _jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.c2lnbmF0dXJlLXBhbHN1"


ANON = _jwt({"role": "anon", "ref": "abcdefghijklmnopqrst", "iss": "supabase"})
USER_A = _jwt({"sub": "aaaaaaaa-0000-0000-0000-000000000001", "role": "authenticated", "exp": 4102444800,
               "iss": "https://abcdefghijklmnopqrst.supabase.co/auth/v1"})
USER_B = _jwt({"sub": "bbbbbbbb-0000-0000-0000-000000000002", "role": "authenticated", "exp": 4102444800})
ORDERS = [{"id": 1, "user_id": "aaaaaaaa-0000-0000-0000-000000000001", "total": 10},
          {"id": 2, "user_id": "bbbbbbbb-0000-0000-0000-000000000002", "total": 20}]
STAF = [{"id": 1, "nama": "admin", "email": "a@x.id", "password_hash": "x"}]
# pola aplikasi kasir: pemilik = id tabel staf (angka), bukan UUID login
PROFIL = [{"id": 7, "auth_id": "aaaaaaaa-0000-0000-0000-000000000001", "nama": "ibin"},
          {"id": 8, "auth_id": "bbbbbbbb-0000-0000-0000-000000000002", "nama": "gitan"}]
TRANSAKSI = [{"id": 11, "staf_id": 7, "total": 5000}, {"id": 12, "staf_id": 8, "total": 9000}]
PATCHES: list = []


class FakeSupabase(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, data, extra=None):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _who(self):
        tok = self.headers.get("Authorization", "")[7:]
        return {USER_A: "A", USER_B: "B"}.get(tok, "anon")

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        q = parse_qs(u.query)
        who = self._who()
        if u.path == "/auth/v1/settings":
            return self._json(200, {"disable_signup": False, "external": {"email": True}, "mailer_autoconfirm": True})
        if u.path == "/rest/v1/":
            return self._json(200, {"paths": {"/": {}, "/orders": {}, "/staf": {}, "/produk": {}, "/profil_staf": {},
                                              "/transaksi": {}, "/rpc/hapus_semua": {},
                                              "/rpc/cari_produk": {"get": {"parameters": [
                                                  {"in": "query", "name": "kata", "type": "string", "format": "text"}]}}}})
        if u.path == "/rest/v1/rpc/cari_produk":    # SQL dinamis: input digabung ke string query
            kata = q.get("kata", [""])[0]
            if kata.count("'") % 2:
                return self._json(400, {"code": "42601", "message": f"unterminated quoted string at or near \"'{kata}\""})
            return self._json(200, [{"nama": "Kopi"}, {"nama": "Teh"}] if "OR '1'='1" in kata else [])
        if u.path == "/rest/v1/profil_staf":
            if who == "anon":
                return self._json(200, [])
            rows = [r for r in PROFIL if "auth_id" not in q or f"eq.{r['auth_id']}" == q["auth_id"][0]]
            return self._json(200, rows, {"Content-Range": f"0-{len(rows) - 1}/{len(rows)}"})
        if u.path == "/rest/v1/transaksi":         # RLS cuma 'sudah login' -> kasir lain membaca transaksi staf 7
            if who == "anon":
                return self._json(200, [])
            rows = [r for r in TRANSAKSI if "staf_id" not in q or f"eq.{r['staf_id']}" == q["staf_id"][0]]
            return self._json(200, rows, {"Content-Range": f"0-{len(rows) - 1}/{len(rows)}"})
        if u.path == "/rest/v1/staf":              # RLS mati: siapa pun termasuk anon membaca
            return self._json(200, STAF, {"Content-Range": f"0-0/{len(STAF)}"})
        if u.path == "/rest/v1/orders":            # RLS cuma cek 'sudah login' -> IDOR antar-akun
            if who == "anon":
                return self._json(200, [], {"Content-Range": "*/0"})
            rows = ORDERS
            if "user_id" in q:
                rows = [r for r in ORDERS if f"eq.{r['user_id']}" == q["user_id"][0]]
            return self._json(200, rows, {"Content-Range": f"0-{len(rows) - 1}/{len(rows)}"})
        if u.path == "/rest/v1/produk":            # aman: hanya login, kolom pemilik tak ada, data bersama
            return self._json(200, [] if who == "anon" else [{"id": 1, "nama": "Kopi"}], {"Content-Range": "0-0/1"})
        if u.path == "/storage/v1/bucket":
            return self._json(200, [{"id": "bukti", "name": "bukti", "public": False}])
        return self._json(404, {"message": "not found"})

    def do_PATCH(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        u = urlparse(self.path)
        PATCHES.append((self._who(), u.path, body))
        if u.path == "/rest/v1/transaksi" and self._who() != "anon":     # UPDATE tanpa cek pemilik
            rid = int(parse_qs(u.query)["id"][0][3:])
            return self._json(200, [{**r, **body} for r in TRANSAKSI if r["id"] == rid])
        return self._json(200, [])                                     # RLS menyaring: 0 baris

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path.startswith("/storage/v1/object/list/"):
            return self._json(200, [{"name": "transfer-budi.jpg"}])
        if self.path.startswith("/auth/v1/token"):
            if body.get("email") == "a@x.id" and body.get("password") == "rahasia":
                return self._json(200, {"access_token": USER_A, "user": {"factors": []}})
            return self._json(400, {"error_description": "Invalid login credentials"})
        if self.path == "/graphql/v1":
            return self._json(200, {"data": {"__schema": {"queryType": {"fields": [{"name": "ordersCollection"}]}}}})
        return self._json(404, {})


@pytest.fixture
def sb():
    s = ThreadingHTTPServer(("127.0.0.1", 0), FakeSupabase)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield supabase.Project(f"http://127.0.0.1:{s.server_address[1]}", ANON)
    s.shutdown()


def test_discover_from_js_and_token():
    js = f'createClient("https://abcdefghijklmnopqrst.supabase.co", "{ANON}"); supabase.from("orders").select()'
    p = supabase.discover([js], [])
    assert p and p.ref == "abcdefghijklmnopqrst" and p.key == ANON
    p2 = supabase.discover([], [USER_A])          # URL project dari klaim iss token
    assert p2 and p2.ref == "abcdefghijklmnopqrst" and p2.key == ""


def test_rls_idor_storage_signup(sb):
    out = supabase.run(sb, [], USER_A, USER_B, lambda m: None, "standar")
    rules = {(f.rule_id, f.param) for f in out}
    assert ("supabase-rls-anon-read", "staf") in rules
    assert next(f for f in out if f.rule_id == "supabase-rls-anon-read").severity == "critical"   # ada email/password_hash
    assert ("supabase-idor", "user_id") in rules
    assert any(r == "supabase-sensitive-columns" for r, _ in rules)
    assert any(r == "supabase-open-signup" for r, _ in rules)
    assert any(r == "supabase-storage-anon-list" for r, _ in rules)
    assert any(r == "supabase-rpc-exposed" for r, _ in rules)
    assert not any(f.rule_id == "supabase-rls-anon-read" and f.param in ("orders", "produk") for f in out)


def test_idor_numeric_owner_rpc_sqli_and_write(sb):
    PATCHES.clear()
    out = supabase.run(sb, [], USER_A, USER_B, lambda m: None, "standar")
    by = {(f.rule_id, f.param) for f in out}
    assert ("supabase-idor", "staf_id") in by                  # staf_id 7 (profil ibin) dibaca akun gitan
    assert ("supabase-rpc-sqli", "kata") in by
    sqli = next(f for f in out if f.rule_id == "supabase-rpc-sqli")
    assert "42601" in sqli.evidence and "Boolean" in sqli.evidence
    assert any(f.rule_id == "supabase-write-access" and "transaksi" in f.title for f in out)
    for who, path, body in PATCHES:                            # uji tulis hanya memakai nilai yang sama
        if path == "/rest/v1/transaksi":
            assert body == {"staf_id": 7}


def test_safe_level_no_writes_single_account_mixed_rows(sb):
    PATCHES.clear()
    out = supabase.run(sb, [], USER_A, "", lambda m: None, "aman")
    assert not PATCHES
    assert any(f.rule_id == "supabase-cross-user-read" and f.param == "staf_id" for f in out)


def test_rpc_args_from_js():
    assert supabase._rpc_args_js(['sb.rpc("cari", {kata: q, toko_id})'], "cari") == ["kata", "toko_id"]


def test_same_account_twice_warns(sb):
    msgs = []
    out = supabase.run(sb, [], USER_A, USER_A, msgs.append)
    assert any("SAMA" in m for m in msgs)
    assert not any(f.rule_id == "supabase-idor" for f in out)


def test_service_role_leak(sb):
    leak = _jwt({"role": "service_role", "ref": "abcdefghijklmnopqrst"})
    out = supabase.run(sb, [f'const k="{leak}"'], "", "", lambda m: None)
    assert any(f.rule_id == "supabase-service-role-leak" and f.severity == "critical" for f in out)


def test_password_login(sb):
    tok, mfa = supabase.password_login(sb, "a@x.id", "rahasia", lambda m: None)
    assert tok == USER_A and not mfa
    assert supabase.password_login(sb, "a@x.id", "salah", lambda m: None)[0] == ""


# ---------------- agen AI ----------------
class App(BaseHTTPRequestHandler):
    """SPA: login sebenarnya di /svc/v2/session dengan field 'identity' + header x-client-info wajib."""

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200 if self.path in ("/", "/svc/v2/orders?page=1") else 404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<div id=root></div>")

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        ok = (self.path == "/svc/v2/session" and self.headers.get("x-client-info") == "web"
              and body.get("identity") == "kasir@x.id" and body.get("secret") == "pw-uji")
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"session": {"jwt": "tok-" + "z" * 30}} if ok else {"error": "bad"}).encode())


@pytest.fixture
def app():
    s = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def test_agent_finds_login_and_respects_scope(app, monkeypatch):
    seen_prompts = []
    script = iter([
        {"thought": "cari login di JS", "action": "js_search", "args": {"pattern": "session"}},
        {"thought": "host asing harus ditolak", "action": "http_get", "args": {"url": "https://evil.example/x"}},
        {"thought": "coba login sesuai JS", "action": "try_login",
         "args": {"url": "/svc/v2/session", "format": "json", "user_field": "identity", "pass_field": "secret",
                  "headers": {"x-client-info": "web", "Authorization": "jangan-dipakai"}}},
        {"thought": "selesai", "action": "finish", "args": {"summary": "login ok"}},
        {"thought": "endpoint dari JS", "action": "add_urls", "args": {"urls": ["/svc/v2/orders?page=1", "https://evil.example/y"]}},
        {"thought": "cukup", "action": "finish", "args": {"summary": "ok"}},
    ])

    def fake_ask(system, prompt, schema, **kw):
        seen_prompts.append(prompt)
        return next(script)

    monkeypatch.setattr(agent.llm, "ask_json", fake_ask)
    monkeypatch.setattr(agent, "status", lambda: (True, ""))
    auth = AuthConfig(kind="auto", username="kasir@x.id", password="pw-uji")
    sm = SiteMap(base=app)
    sm.js_texts = ['fetch(API+"/svc/v2/session",{method:"POST",headers:{"x-client-info":"web"},body:JSON.stringify({identity,secret})})']
    msgs = []
    with new_client(auth) as c:
        assert agent.assist(app + "/", c, auth, sm, msgs.append, authed=False) is True
        assert c.headers["Authorization"] == "Bearer tok-" + "z" * 30
    assert any("DITOLAK" in json.dumps(p) or "DITOLAK" in p for p in seen_prompts)        # host asing ditolak
    assert app + "/svc/v2/orders?page=1" in sm.param_urls
    assert not any("evil.example/y" in u for u in sm.param_urls)
    assert not any("pw-uji" in p for p in seen_prompts)                                 # password tidak pernah ke AI


def test_agent_inactive_logs_reason(monkeypatch):
    monkeypatch.setattr(agent, "status", lambda: (False, "AI dimatikan"))
    sm = SiteMap(base="http://x")
    msgs = []
    auth = AuthConfig(kind="auto", username="u", password="p")
    with new_client(auth) as c:
        assert agent.assist("http://x/", c, auth, sm, msgs.append, authed=False) is False
    assert any("Agen AI tidak aktif" in m for m in msgs)
