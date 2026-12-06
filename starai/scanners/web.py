"""Klien HTTP bersama untuk DAST/Pentest/VA aplikasi: login dengan kredensial + crawler.

Kredensial hanya hidup di memori selama scan berjalan; tidak pernah disimpan ke database atau log.
"""
from __future__ import annotations

import json
import re
import time
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urljoin, urlparse

import httpx

from .base import Log

UA = "StarAI-Scanner/2.0 (authorized security test)"
DELAY = 0.15                       # jeda antar request agar tidak membebani target
LOGOUT = re.compile(r"(log-?out|sign-?out|keluar|logoff|/exit\b|delete|remove|destroy|hapus)", re.I)
STATIC_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|mp3|webm|pdf|zip|gz|css)(\?|$)", re.I)
API_IN_JS = re.compile(r"""["'`](/(?:api|v\d|graphql|rest|auth|admin|user|users|account)[A-Za-z0-9_\-/.]*)["'`]""")
JS_CHUNK = re.compile(r"""["'`]((?:\.{1,2}/|/)?[\w./-]*?[\w-]+\.js)["'`]""")
MAX_JS = 40
COMMON_SEEDS = ("/login", "/admin", "/dashboard", "/account", "/profile", "/api", "/user", "/search?q=test")
TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token", "idToken", "auth_token", "authToken")
# Kombinasi nama field login yang dicoba mode "auto" (saat field tidak ditentukan manual)
JSON_LOGIN_FIELDS = (("username", "password"), ("email", "password"), ("login", "password"),
                     ("identifier", "password"), ("user", "password"))
# Penanda bahwa server meminta faktor kedua (OTP/TOTP) — login otomatis tidak bisa melewatinya
MFA_MARK = re.compile(r"(one[- ]?time (password|code)|\botp\b|\b2fa\b|two[- ]?factor|\bmfa\b|verification code|"
                      r"kode (verifikasi|otp|keamanan|sekali)|authenticator|\btotp\b|enter.{0,20}code|masukkan kode)", re.I)


# ---------------- kredensial ----------------
@dataclass
class AuthConfig:
    kind: str = "none"            # none | cookie | bearer | header | basic | form | json
    value: str = ""               # cookie string / token / nilai header
    header_name: str = ""
    username: str = ""
    password: str = ""
    login_url: str = ""
    user_field: str = ""
    pass_field: str = ""

    @classmethod
    def from_dict(cls, d: dict | None) -> "AuthConfig":
        d = d or {}
        return cls(**{k: str(d.get(k) or "").strip() for k in cls.__dataclass_fields__})  # type: ignore[arg-type]

    def describe(self) -> str:
        """Deskripsi untuk laporan, tanpa nilai rahasia."""
        if self.kind == "cookie":
            names = [c.split("=", 1)[0].strip() for c in self.value.split(";") if "=" in c]
            return f"Cookie sesi ({', '.join(names)})"
        if self.kind == "bearer":
            return "Bearer token (header Authorization)"
        if self.kind == "header":
            return f"Header kustom {self.header_name}"
        if self.kind == "basic":
            return f"HTTP Basic sebagai '{self.username}'"
        if self.kind == "auto":
            parts = []
            if self.username:
                parts.append(f"login otomatis sebagai '{self.username}'" + (f" lewat {self.login_url}" if self.login_url else ""))
            if self.value:
                parts.append("sesi yang diberikan (" + ("Bearer token" if _looks_token(self.value) else "cookie") + ")")
            return "Autentikasi otomatis: " + (" + ".join(parts) or "-")
        if self.kind in ("form", "json"):
            return f"Login {'form' if self.kind == 'form' else 'API JSON'} sebagai '{self.username}' lewat {self.login_url}"
        return "Tanpa autentikasi"

    def secrets(self) -> list[str]:
        return [s for s in (self.value, self.password) if s and len(s) >= 4]


class _Forms(HTMLParser):
    """Ambil link, form (beserta input), dan script dari HTML."""

    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            self._form["inputs"].append({"name": a["name"], "type": (a.get("type") or "text").lower(), "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def parse_html(text: str) -> _Forms:
    p = _Forms()
    try:
        p.feed(text[:800_000])
    except Exception:  # noqa: BLE001 - HTML rusak tidak boleh menghentikan scan
        pass
    return p


def _looks_token(value: str) -> bool:
    """Bearer/JWT (bukan string cookie 'nama=nilai')."""
    v = value.strip()
    return v.lower().startswith("bearer ") or (v.count(".") == 2 and v.startswith("eyJ")) or "=" not in v


def new_client(auth: AuthConfig | None = None, follow: bool = True) -> httpx.Client:
    headers = {"User-Agent": UA}
    a = auth or AuthConfig()
    if a.kind == "auto" and a.value:
        if _looks_token(a.value):
            headers["Authorization"] = a.value if a.value.lower().startswith("bearer ") else f"Bearer {a.value}"
        else:
            headers["Cookie"] = a.value
    elif a.kind == "bearer" and a.value:
        headers["Authorization"] = a.value if a.value.lower().startswith("bearer ") else f"Bearer {a.value}"
    elif a.kind == "header" and a.header_name and a.value:
        headers[a.header_name] = a.value
    elif a.kind == "cookie" and a.value:
        headers["Cookie"] = a.value
    kw = {}
    if a.kind == "basic" and a.username:
        kw["auth"] = (a.username, a.password)
    return httpx.Client(headers=headers, timeout=12, follow_redirects=follow, verify=True, **kw)


def _find_token(data) -> str:
    if isinstance(data, dict):
        for k in TOKEN_KEYS:
            if isinstance(data.get(k), str) and len(data[k]) > 10:
                return data[k]
        for v in data.values():
            t = _find_token(v)
            if t:
                return t
    return ""


def _json_login(client: httpx.Client, url: str, user: str, pw: str, user_field: str, pass_field: str,
                log: Log) -> tuple[bool, bool]:
    """Coba login API JSON dengan satu/beberapa kombinasi nama field. Mengembalikan (berhasil, terdeteksi_MFA)."""
    combos = [(user_field or "username", pass_field or "password")] if (user_field or pass_field) else list(JSON_LOGIN_FIELDS)
    mfa = False
    for ufk, pfk in combos:
        try:
            r = client.post(url, json={ufk: user, pfk: pw})
        except httpx.HTTPError as e:
            log(f"Login API JSON ({ufk}): gagal menghubungi — {e}")
            continue
        token = ""
        try:
            token = _find_token(r.json())
        except ValueError:
            pass
        if r.status_code < 500 and MFA_MARK.search(r.text[:4000]):
            mfa = True
        if token:
            client.headers["Authorization"] = f"Bearer {token}"
            log(f"Login API JSON: token diterima (field {ufk}/{pfk}, HTTP {r.status_code})")
            return True, mfa
        if r.status_code < 400 and client.cookies:
            log(f"Login API JSON: cookie sesi diterima (field {ufk}/{pfk}, HTTP {r.status_code})")
            return True, mfa
    return False, mfa


def _form_login(client: httpx.Client, auth: AuthConfig, log: Log) -> tuple[bool, bool]:
    """Login form HTML: isi semua input (termasuk CSRF tersembunyi). Mengembalikan (berhasil, terdeteksi_MFA)."""
    try:
        page = client.get(auth.login_url)
    except httpx.HTTPError as e:
        log(f"Login form: gagal membuka halaman login — {e}")
        return False, False
    forms = [f for f in parse_html(page.text).forms if any(i["type"] == "password" for i in f["inputs"])]
    if not forms:
        log("Login form: form dengan input password tidak ditemukan di halaman login")
        return False, False
    f = forms[0]
    data = {i["name"]: i["value"] for i in f["inputs"] if i["type"] not in ("submit", "button", "checkbox", "radio")}
    pw_name = auth.pass_field or next(i["name"] for i in f["inputs"] if i["type"] == "password")
    user_name = auth.user_field or next(
        (i["name"] for i in f["inputs"] if i["type"] in ("text", "email") and re.search(r"user|email|login|name|akun", i["name"], re.I)),
        next((i["name"] for i in f["inputs"] if i["type"] in ("text", "email")), "username"))
    data[user_name], data[pw_name] = auth.username, auth.password
    action = urljoin(str(page.url), f["action"] or str(page.url))
    before = set(client.cookies.keys())
    try:
        r = client.post(action, data=data) if f["method"] == "post" else client.get(action, params=data)
    except httpx.HTTPError as e:
        log(f"Login form: gagal mengirim kredensial — {e}")
        return False, False
    still_login = any(i["type"] == "password" for fm in parse_html(r.text).forms for i in fm["inputs"])
    new_cookie = bool(set(client.cookies.keys()) - before) or bool(client.cookies)
    mfa = bool(r.status_code < 500 and MFA_MARK.search(r.text[:4000]))
    ok = r.status_code < 400 and not still_login and new_cookie
    if ok:
        client.starai_landing = str(r.url)  # halaman setelah login ikut dijelajahi
    log(f"Login form: HTTP {r.status_code}, {'berhasil' if ok else 'mungkin gagal (form login masih tampil atau tidak ada cookie sesi)'}")
    return ok, mfa


def _mfa_note(log: Log):
    log("CATATAN: server tampaknya meminta kode OTP/MFA sebagai langkah kedua. Login otomatis TIDAK bisa melewati MFA. "
        "Solusi: login manual di browser, salin Cookie sesi atau Bearer token dari DevTools, lalu pilih jenis "
        "'Cookie sesi' / 'Bearer token' di StarAI; atau gunakan akun uji tanpa MFA.")


LOGIN_GUESSES = ("/api/auth/login", "/api/login", "/auth/login", "/api/v1/auth/login", "/api/v1/login", "/api/users/login",
                 "/login", "/signin", "/sign-in", "/masuk", "/user/login", "/account/login", "/admin/login", "/wp-login.php")


def _login_auto(client: httpx.Client, auth: AuthConfig, log: Log, target: str) -> bool:
    """Satu mode untuk semua: sesi yang diberikan (cookie/token), HTTP Basic, API JSON, lalu form HTML.
    URL login ditebak dari target bila tidak diisi."""
    if auth.value:
        kind = "Bearer token" if _looks_token(auth.value) else "cookie sesi"
        log(f"Autentikasi otomatis: memakai {kind} yang diberikan"
            + (" (username/password tidak dipakai karena sesi sudah ada; tidak perlu login ulang)" if auth.username else ""))
        return True
    if not (auth.username and auth.password):
        log("Autentikasi otomatis dilewati: isi username + password, atau cookie/token sesi")
        return False
    # 0) Backend Supabase (SPA): login lewat Supabase Auth bila konfigurasi ditemukan di JavaScript aplikasi
    if target:
        from . import supabase  # noqa: PLC0415
        proj = supabase.discover(supabase.collect_texts(client, target), [], log)
        if proj:
            client.starai_sb = proj
            tok, mfa = supabase.password_login(proj, auth.username, auth.password, log)
            if tok:
                client.starai_sb_token = tok
                client.headers["Authorization"] = f"Bearer {tok}"
                log("Autentikasi otomatis: BERHASIL via Supabase Auth")
                return True
    base = f"{urlparse(target or auth.login_url).scheme}://{urlparse(target or auth.login_url).netloc}"
    # 1) HTTP Basic: target membalas 401 + WWW-Authenticate: Basic
    if target:
        try:
            r = client.get(target)
            if r.status_code == 401 and "basic" in r.headers.get("www-authenticate", "").lower():
                client.auth = (auth.username, auth.password)
                if client.get(target).status_code < 400:
                    log("Autentikasi otomatis: BERHASIL via HTTP Basic")
                    return True
                client.auth = None
        except httpx.HTTPError:
            pass
    # 2) URL login: yang diisi pengguna, atau ditebak dari pola umum
    urls = [auth.login_url] if auth.login_url else [base + p for p in LOGIN_GUESSES]
    log(f"Autentikasi otomatis: mencoba login '{auth.username}'" +
        (f" di {auth.login_url}" if auth.login_url else f" (URL login ditebak dari {len(urls)} pola umum)"))
    mfa = False
    for url in urls:
        if not auth.login_url:          # tebakan: lewati yang jelas tidak ada agar tidak memicu lockout
            try:
                probe = client.get(url)
            except httpx.HTTPError:
                continue
            is_form = any(i["type"] == "password" for f in parse_html(probe.text).forms for i in f["inputs"])
            api_like = probe.status_code in (200, 400, 401, 405, 415, 422) and ("json" in probe.headers.get("content-type", "") or probe.status_code == 405)
            if not (is_form or api_like):
                continue
            log(f"Autentikasi otomatis: kandidat URL login {url} ({'form' if is_form else 'API'})")
            cand = AuthConfig(**{**auth.__dict__, "login_url": url})
            if is_form:
                ok, m = _form_login(client, AuthConfig(**{**cand.__dict__, "kind": "form"}), log)
            else:
                ok, m = _json_login(client, url, auth.username, auth.password, auth.user_field, auth.pass_field, log)
            mfa = mfa or m
            if ok:
                log(f"Autentikasi otomatis: BERHASIL via {'form HTML' if is_form else 'API JSON'} ({url})")
                return True
            continue
        ok, m = _json_login(client, url, auth.username, auth.password, auth.user_field, auth.pass_field, log)
        mfa = mfa or m
        if ok:
            log("Autentikasi otomatis: BERHASIL via API JSON")
            return True
        ok, m = _form_login(client, AuthConfig(**{**auth.__dict__, "kind": "form", "login_url": url}), log)
        mfa = mfa or m
        if ok:
            log("Autentikasi otomatis: BERHASIL via form HTML")
            return True
    if mfa:
        _mfa_note(log)
    else:
        log("Autentikasi otomatis: GAGAL (HTTP Basic, API JSON, dan form HTML). Periksa kredensial atau isi URL login. "
            "Scan akan dangkal karena hanya menjangkau area publik.")
    return False


def login(client: httpx.Client, auth: AuthConfig, log: Log, target: str = "") -> bool:
    """Login sesuai jenis. Cookie sesi tersimpan di client; token JSON dipasang sebagai Bearer."""
    if auth.kind == "auto":
        return _login_auto(client, auth, log, target)
    if auth.kind not in ("form", "json"):
        return True
    if not (auth.login_url and auth.username):
        log("Login dilewati: URL login atau username kosong")
        return False

    if auth.kind == "json":
        ok, mfa = _json_login(client, auth.login_url, auth.username, auth.password, auth.user_field, auth.pass_field, log)
        if not ok:
            log("Login API JSON: GAGAL (tidak ada token/cookie). Periksa URL login, nama field, atau kredensial.")
            if mfa:
                _mfa_note(log)
        return ok

    ok, mfa = _form_login(client, auth, log)
    if not ok and mfa:
        _mfa_note(log)
    return ok


# ---------------- crawler ----------------
@dataclass
class Page:
    url: str
    status: int
    headers: dict
    text: str
    ctype: str


@dataclass
class SiteMap:
    base: str
    pages: list[Page] = field(default_factory=list)
    param_urls: set[str] = field(default_factory=set)
    forms: list[dict] = field(default_factory=list)
    scripts: set[str] = field(default_factory=set)
    api_paths: set[str] = field(default_factory=set)
    js_texts: list[str] = field(default_factory=list)
    requests: int = 0


def same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)


def crawl(start: str, client: httpx.Client, log: Log, max_pages: int = 60, max_depth: int = 3) -> SiteMap:
    sm = SiteMap(base=f"{urlparse(start).scheme}://{urlparse(start).netloc}")
    seen: set[str] = set()
    q: deque[tuple[str, int]] = deque([(start, 0)])
    landing = getattr(client, "starai_landing", "")
    if landing:
        q.append((landing, 0))
    for extra in COMMON_SEEDS:
        q.append((urljoin(sm.base, extra), max_depth - 1))
    for extra in ("/robots.txt", "/sitemap.xml"):
        q.append((urljoin(sm.base, extra), max_depth))
    form_keys = set()
    while q and len(sm.pages) < max_pages:
        url, depth = q.popleft()
        url = urldefrag(url)[0]
        key = url.split("?")[0] + "?" + "&".join(sorted(k for k, _ in parse_qsl(urlparse(url).query)))
        if key in seen or not same_origin(url, start) or LOGOUT.search(url) or STATIC_EXT.search(url):
            continue
        seen.add(key)
        time.sleep(DELAY)
        try:
            r = client.get(url)
            sm.requests += 1
        except httpx.HTTPError:
            continue
        ctype = r.headers.get("content-type", "")
        hdrs: dict[str, str] = {}
        for k, v in r.headers.multi_items():
            k = k.lower()
            hdrs[k] = f"{hdrs[k]}\n{v}" if k in hdrs and k == "set-cookie" else v
        page = Page(str(r.url), r.status_code, hdrs, r.text[:600_000] if "text" in ctype or "json" in ctype or "xml" in ctype or "javascript" in ctype else "", ctype)
        sm.pages.append(page)
        if urlparse(url).query and r.status_code < 500:
            sm.param_urls.add(url)
        if urlparse(page.url).query and same_origin(page.url, start):
            sm.param_urls.add(page.url)
        if url.endswith("/robots.txt"):
            for line in page.text.splitlines():
                m = re.match(r"\s*(?:dis)?allow:\s*(/\S*)", line, re.I)
                if m and "*" not in m.group(1):
                    q.append((urljoin(sm.base, m.group(1)), max_depth))
            continue
        if url.endswith("/sitemap.xml"):
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", page.text)[:50]:
                q.append((loc, max_depth))
            continue
        if "html" not in ctype:
            continue
        parsed = parse_html(page.text)
        for s in parsed.scripts:
            full = urljoin(page.url, s)
            if same_origin(full, start):
                sm.scripts.add(urldefrag(full)[0])
        for f in parsed.forms:
            action = urljoin(page.url, f["action"] or page.url)
            k = (action.split("?")[0], f["method"], tuple(sorted(i["name"] for i in f["inputs"])))
            if same_origin(action, start) and k not in form_keys and not LOGOUT.search(action):
                form_keys.add(k)
                sm.forms.append({**f, "action": action, "page": page.url})
        if depth < max_depth:
            for link in parsed.links:
                full = urljoin(page.url, link)
                if full.startswith("http"):
                    q.append((full, depth + 1))
    # endpoint API yang disebut di bundle JavaScript (penting untuk SPA: React/Vue/Angular)
    js_queue, js_seen = deque(list(sm.scripts)), set(sm.scripts)
    while js_queue and len(sm.js_texts) < MAX_JS:
        js = js_queue.popleft()
        try:
            time.sleep(DELAY)
            r = client.get(js)
            sm.requests += 1
        except httpx.HTTPError:
            continue
        sm.js_texts.append(r.text[:4_000_000])
        # chunk yang dimuat dinamis (Vite/Webpack: import("./Admin-abc123.js")) sering berisi konfigurasi API/Supabase
        for chunk in JS_CHUNK.findall(r.text[:4_000_000]):
            full = urldefrag(urljoin(js, chunk))[0]
            if full not in js_seen and same_origin(full, start):
                js_seen.add(full)
                sm.scripts.add(full)
                js_queue.append(full)
        for p in API_IN_JS.findall(r.text[:3_000_000]):
            if len(p) < 80 and not LOGOUT.search(p) and not STATIC_EXT.search(p):
                sm.api_paths.add(p.rstrip("/") or "/")
    # Jelajahi endpoint API tersebut (GET, dengan sesi) agar SPA punya titik uji nyata: id objek, parameter, data
    seen_pages = {p.url for p in sm.pages}
    api_budget = max(20, max_pages // 2)
    for path in sorted(sm.api_paths):
        if api_budget <= 0:
            break
        if re.search(r"[:{]", path):
            continue
        url = urljoin(sm.base, path)
        if url in seen_pages:
            continue
        api_budget -= 1
        time.sleep(DELAY)
        try:
            r = client.get(url, headers={"Accept": "application/json"})
            sm.requests += 1
        except httpx.HTTPError:
            continue
        ctype = r.headers.get("content-type", "")
        sm.pages.append(Page(str(r.url), r.status_code, {k.lower(): v for k, v in r.headers.items()},
                             r.text[:600_000] if "json" in ctype or "text" in ctype else "", ctype))
        seen_pages.add(url)
        # id objek dalam respons JSON -> URL detail (/api/orders/123) untuk uji IDOR
        if "json" in ctype and r.status_code < 400:
            for oid in list(dict.fromkeys(re.findall(r'"(?:id|_id|uuid)"\s*:\s*"?([0-9a-fA-F-]{1,36})"?', r.text[:200_000])))[:2]:
                detail = url.rstrip("/") + "/" + oid
                if detail not in seen_pages:
                    seen_pages.add(detail)
                    try:
                        time.sleep(DELAY)
                        d = client.get(detail, headers={"Accept": "application/json"})
                        sm.requests += 1
                        sm.pages.append(Page(str(d.url), d.status_code, {k.lower(): v for k, v in d.headers.items()},
                                             d.text[:600_000] if "json" in d.headers.get("content-type", "") else "",
                                             d.headers.get("content-type", "")))
                    except httpx.HTTPError:
                        pass
    log(f"Crawler: {len(sm.pages)} halaman, {len(sm.param_urls)} URL berparameter, {len(sm.forms)} form, "
        f"{len(sm.scripts)} skrip, {len(sm.api_paths)} endpoint API dari JavaScript")
    return sm


def redact(text: str, auth: AuthConfig | None) -> str:
    """Pastikan nilai rahasia tidak ikut masuk ke bukti/log."""
    if not auth:
        return text
    for s in auth.secrets():
        text = text.replace(s, "****")
    return text


def json_body(text: str):
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None
