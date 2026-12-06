"""Pengujian backend Supabase (BaaS) yang dipakai aplikasi: RLS, IDOR antar-akun, storage, pendaftaran publik,
kebocoran service_role key, GraphQL.

Banyak SPA (React/Vue + Supabase) menyimpan seluruh data di <ref>.supabase.co, bukan di domain aplikasi.
Keamanan datanya bergantung penuh pada Row Level Security (RLS). Modul ini:
  1. Menemukan URL project + anon key dari kode JavaScript aplikasi atau dari klaim 'iss' token yang diberikan.
  2. Login lewat Supabase Auth (email + password) bila token belum diberikan.
  3. Menguji setiap tabel/view dengan sesi: tanpa login (anon), akun utama, akun kedua. HANYA GET/baca,
     plus POST list objek storage (baca-saja). Tidak ada INSERT/UPDATE/DELETE.
Host Supabase berada di luar domain target, tetapi merupakan backend yang dirujuk kode aplikasi itu sendiri.
"""
from __future__ import annotations

import base64
import json
import re
import time
from urllib.parse import quote, urlparse

import httpx

from ..models import Finding
from .base import Log
from .web import DELAY, UA

SB_URL = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}")
PUBLISHABLE = re.compile(r"sb_publishable_[A-Za-z0-9_-]{16,}")
SECRET_KEY = re.compile(r"sb_secret_[A-Za-z0-9_-]{16,}")
FROM_TABLE = re.compile(r"""\.from\(\s*["'`]([A-Za-z_][\w]*)["'`]\s*\)""")
RPC_CALL = re.compile(r"""\.rpc\(\s*["'`]([A-Za-z_][\w]*)["'`]""")
OWNER_COLS = ("user_id", "owner_id", "owner", "created_by", "author_id", "profile_id", "auth_id", "uid", "akun_id",
              "pengguna_id", "dibuat_oleh", "staf_id", "member_id", "customer_id", "pelanggan_id")
SENSITIVE_COLS = re.compile(r"^(password|passwd|pass|hash|password_hash|token|secret|api_key|apikey|nik|ktp|no_ktp|"
                            r"card|cvv|pin|otp|totp_secret|refresh_token|access_token|private_key)$", re.I)
PII_COLS = re.compile(r"^(email|phone|telepon|no_hp|nohp|whatsapp|wa|alamat|address|tanggal_lahir|dob|rekening|no_rekening)$", re.I)
MAX_TABLES = 80
REFS = ("https://supabase.com/docs/guides/database/postgres/row-level-security\n"
        "https://supabase.com/docs/guides/api/securing-your-api\n"
        "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/")


def jwt_claims(token: str) -> dict:
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:  # noqa: BLE001
        return {}


def _bare(token: str) -> str:
    t = (token or "").strip()
    return t[7:].strip() if t.lower().startswith("bearer ") else t


class Project:
    def __init__(self, url: str, key: str):
        self.url, self.key = url.rstrip("/"), key
        self.ref = urlparse(url).hostname.split(".")[0] if url else ""

    def headers(self, token: str = "") -> dict:
        h = {"apikey": self.key, "User-Agent": UA, "Accept": "application/json"}
        h["Authorization"] = f"Bearer {token or self.key}" if (token or self.key.startswith("eyJ")) else ""
        return {k: v for k, v in h.items() if v}


def discover(texts: list[str], tokens: list[str], log: Log | None = None) -> Project | None:
    """Cari URL project + anon/publishable key dari isi HTML/JS dan dari klaim token pengguna."""
    urls: list[str] = []
    for t in tokens:
        iss = str(jwt_claims(_bare(t)).get("iss", ""))
        m = SB_URL.search(iss)
        if m:
            urls.append(f"https://{m.group(1)}.supabase.co")
    keys: list[str] = []
    for text in texts:
        for m in SB_URL.finditer(text):
            urls.append(f"https://{m.group(1)}.supabase.co")
        for k in JWT_RE.findall(text):
            if jwt_claims(k).get("role") == "anon":
                keys.append(k)
        keys += PUBLISHABLE.findall(text)
    if not urls:
        return None
    url = max(set(urls), key=urls.count)
    ref = urlparse(url).hostname.split(".")[0]
    key = next((k for k in keys if k.startswith("sb_") or jwt_claims(k).get("ref") == ref), keys[0] if keys else "")
    if log:
        log(f"Supabase terdeteksi: project {ref} ({'anon key ditemukan di JavaScript' if key else 'anon key BELUM ditemukan'})")
    return Project(url, key)


def collect_texts(client: httpx.Client, target: str, extra_pages: list[str] | None = None, max_js: int = 25) -> list[str]:
    """Ambil HTML target + bundle JavaScript-nya (untuk menemukan konfigurasi Supabase)."""
    from .web import parse_html  # noqa: PLC0415
    texts = list(extra_pages or [])
    try:
        r = client.get(target)
        texts.append(r.text[:800_000])
        scripts = [httpx.URL(str(r.url)).join(s) for s in parse_html(r.text).scripts]
    except httpx.HTTPError:
        return texts
    for js in scripts[:max_js]:
        try:
            time.sleep(DELAY)
            texts.append(client.get(str(js)).text[:4_000_000])
        except httpx.HTTPError:
            continue
    return texts


def password_login(p: Project, email: str, password: str, log: Log) -> tuple[str, bool]:
    """Login Supabase Auth. Mengembalikan (access_token, perlu_mfa)."""
    if not p.key:
        log("Supabase Auth: anon key tidak ditemukan, login email/password dilewati")
        return "", False
    try:
        r = httpx.post(f"{p.url}/auth/v1/token?grant_type=password", json={"email": email, "password": password},
                       headers={"apikey": p.key, "User-Agent": UA}, timeout=15)
    except httpx.HTTPError as e:
        log(f"Supabase Auth: gagal menghubungi ({e})")
        return "", False
    if r.status_code != 200:
        msg = ""
        try:
            d = r.json()
            msg = d.get("msg") or d.get("error_description") or d.get("message") or ""
        except ValueError:
            pass
        log(f"Supabase Auth: login '{email}' ditolak (HTTP {r.status_code}{', ' + msg if msg else ''})")
        return "", False
    d = r.json()
    token = d.get("access_token", "")
    factors = [f for f in (d.get("user") or {}).get("factors") or [] if f.get("status") == "verified"]
    mfa = bool(factors) and jwt_claims(token).get("aal") != "aal2"
    log(f"Supabase Auth: login '{email}' BERHASIL" + (" (akun punya MFA: token level aal1, tabel yang mewajibkan aal2 "
                                                     "tidak terjangkau; tempel token dari browser agar penuh)" if mfa else ""))
    return token, mfa


class _S:
    """Satu sesi pengujian (anon / akun A / akun B)."""

    def __init__(self, p: Project, name: str, token: str = ""):
        self.p, self.name, self.token = p, name, _bare(token)
        self.sub = str(jwt_claims(self.token).get("sub", "")) if self.token else ""
        self.c = httpx.Client(headers=p.headers(self.token), timeout=15)
        self.requests = 0

    def get(self, path: str, extra: dict | None = None):
        time.sleep(DELAY)
        self.requests += 1
        try:
            return self.c.get(f"{self.p.url}{path}", headers=extra or {})
        except httpx.HTTPError:
            return None

    def rows(self, table: str, query: str = "", limit: int = 5):
        """(status, baris, total) untuk GET /rest/v1/<tabel>."""
        q = f"/rest/v1/{quote(table)}?select=*&limit={limit}" + (f"&{query}" if query else "")
        r = self.get(q, {"Prefer": "count=exact"})
        if r is None:
            return None, [], None
        total = None
        m = re.search(r"/(\d+)$", r.headers.get("content-range", ""))
        if m:
            total = int(m.group(1))
        try:
            data = r.json()
        except ValueError:
            data = []
        return r.status_code, data if isinstance(data, list) else [], total

    def close(self):
        self.c.close()


def _f(rule: str, title: str, sev: str, loc: str, **kw) -> Finding:
    kw.setdefault("references", REFS)
    kw.setdefault("owasp", "A01:2021 Broken Access Control")
    return Finding(kw.pop("module", "Pentest"), "builtin-supabase", rule, title, sev, loc, **kw)


def _tables(s: _S, texts: list[str], log: Log) -> tuple[list[str], list[str]]:
    tables, rpcs = [], []
    r = s.get("/rest/v1/")
    if r is not None and r.status_code == 200:
        try:
            paths = r.json().get("paths", {})
            tables = [p.strip("/") for p in paths if p not in ("/",) and not p.startswith("/rpc/")]
            rpcs = [p[5:] for p in paths if p.startswith("/rpc/")]
            log(f"Supabase: skema OpenAPI terbuka untuk sesi {s.name} -> {len(tables)} tabel/view, {len(rpcs)} fungsi RPC")
        except ValueError:
            pass
    for t in texts:
        tables += FROM_TABLE.findall(t)
        rpcs += RPC_CALL.findall(t)
    return list(dict.fromkeys(tables))[:MAX_TABLES], list(dict.fromkeys(rpcs))


def run(project: Project, texts: list[str], token_a: str, token_b: str, log: Log, level: str = "aman",
        module: str = "Pentest") -> list[Finding]:
    p = project
    out: list[Finding] = []
    loc = p.url
    log(f"Supabase: menguji backend {p.url} (backend yang dirujuk aplikasi; hanya operasi baca)")

    # --- kebocoran kunci rahasia di JavaScript ---
    for text in texts:
        for k in JWT_RE.findall(text):
            if jwt_claims(k).get("role") == "service_role":
                out.append(_f("supabase-service-role-leak", "Kunci service_role Supabase bocor di kode JavaScript", "critical", loc,
                              module=module, cwe="CWE-798", evidence=f"JWT role=service_role (awalan {k[:16]}...) ditemukan di bundle frontend",
                              impact="service_role melewati SEMUA RLS: siapa pun bisa membaca, mengubah, dan menghapus seluruh database.",
                              remediation="Segera rotasi JWT secret / service_role key di dashboard Supabase dan jangan pernah memakai "
                                          "service_role di frontend; pakai anon/publishable key."))
                break
        if SECRET_KEY.search(text):
            out.append(_f("supabase-secret-key-leak", "Secret key Supabase (sb_secret_) bocor di kode JavaScript", "critical", loc,
                          module=module, cwe="CWE-798", evidence="Pola sb_secret_... ditemukan di bundle frontend",
                          remediation="Hapus dari frontend dan rotasi kunci di dashboard Supabase."))
    if not p.key:
        log("Supabase: anon key tidak ditemukan, pengujian tabel memakai token pengguna saja")

    # --- pengaturan Auth: pendaftaran publik ---
    signup_open = False
    try:
        r = httpx.get(f"{p.url}/auth/v1/settings", headers={"apikey": p.key, "User-Agent": UA}, timeout=12)
        st = r.json() if r.status_code == 200 else {}
        signup_open = st.get("disable_signup") is False and (st.get("external") or {}).get("email", False)
        if signup_open:
            out.append(_f("supabase-open-signup", "Pendaftaran akun Supabase terbuka untuk publik", "medium", f"{p.url}/auth/v1/signup",
                          module=module, cwe="CWE-284",
                          evidence=f"/auth/v1/settings: disable_signup=false, email=true, autoconfirm={st.get('mailer_autoconfirm')}",
                          impact="Siapa pun bisa membuat akun dan otomatis mendapat role 'authenticated'. Semua tabel yang policy RLS-nya "
                                 "hanya mengecek 'sudah login' (auth.role() = 'authenticated') jadi terbuka untuk orang asing.",
                          remediation="Bila aplikasi internal (admin/staf), matikan 'Allow new users to sign up' di Authentication > "
                                      "Providers dan buat akun lewat dashboard / fungsi server. Pastikan policy RLS mengecek "
                                      "kepemilikan atau peran (mis. auth.uid() = user_id, atau tabel staf).",
                          steps=f"curl -s '{p.url}/auth/v1/settings' -H 'apikey: <anon key>'"))
        if st.get("mailer_autoconfirm") and signup_open:
            out.append(_f("supabase-autoconfirm", "Email pendaftaran tidak perlu dikonfirmasi (autoconfirm)", "low", f"{p.url}/auth/v1/settings",
                          module=module, cwe="CWE-287", evidence="mailer_autoconfirm=true",
                          remediation="Aktifkan konfirmasi email agar akun palsu tidak langsung aktif."))
    except (httpx.HTTPError, ValueError):
        pass

    anon = _S(p, "tanpa login (anon key)") if p.key else None
    sa = _S(p, "akun utama", token_a) if token_a else None
    sb = _S(p, "akun kedua", token_b) if token_b else None
    if sa and sb and sa.sub and sa.sub == sb.sub:
        log("Supabase PERINGATAN: token akun kedua milik pengguna yang SAMA dengan akun utama; uji IDOR antar-akun tidak bermakna. "
            "Isi token/akun kedua dari pengguna lain.")
        sb.close()
        sb = None
    for s in (sa, sb):
        if s and s.token:
            cl = jwt_claims(s.token)
            exp = cl.get("exp")
            if isinstance(exp, (int, float)) and exp < time.time():
                log(f"Supabase PERINGATAN: token {s.name} sudah KEDALUWARSA. Login ulang di browser lalu salin token baru.")
            else:
                log(f"Supabase: sesi {s.name} = user {s.sub[:8]}... role {cl.get('role')} aal {cl.get('aal', '-')}")
    sessions = [s for s in (anon, sa, sb) if s]
    if not sessions:
        log("Supabase: tidak ada anon key maupun token; dilewati")
        return out

    tables, rpcs = _tables(sa or anon, texts, log)
    if not tables:
        log("Supabase: daftar tabel tidak ditemukan (OpenAPI tertutup, tidak ada .from('...') di JavaScript)")
    readable_auth: list[str] = []
    for t in tables:
        res = {s.name: s.rows(t) for s in sessions}
        url = f"{p.url}/rest/v1/{t}"
        # 1) anon bisa membaca
        if anon:
            st_, rows, total = res[anon.name]
            if st_ == 200 and rows:
                cols = sorted(rows[0].keys()) if isinstance(rows[0], dict) else []
                sens = [c for c in cols if SENSITIVE_COLS.match(c)]
                pii = [c for c in cols if PII_COLS.match(c)]
                out.append(_f("supabase-rls-anon-read", f"Tabel '{t}' dapat dibaca TANPA LOGIN (RLS tidak melindungi)",
                              "critical" if (sens or pii) else "high", url, module=module, cwe="CWE-284", param=t,
                              evidence=f"GET dengan anon key saja -> HTTP 200, {total if total is not None else len(rows)} baris. "
                                       f"Kolom: {', '.join(cols)[:200]}" + (f". Kolom sensitif: {', '.join(sens + pii)}" if sens or pii else ""),
                              impact="Anon key ada di kode frontend (publik). Siapa pun bisa mengunduh seluruh isi tabel ini.",
                              remediation=f"Aktifkan RLS: ALTER TABLE public.{t} ENABLE ROW LEVEL SECURITY; lalu buat policy yang "
                                          "membatasi baris per pengguna/peran. Jangan buat policy 'using (true)' untuk role anon.",
                              steps=f"curl -s '{url}?select=*&limit=5' -H 'apikey: <anon key dari JS>'"))
        # 2) akun login: kolom sensitif yang ikut terkirim
        if sa:
            st_, rows, total = res[sa.name]
            if st_ == 200 and rows and isinstance(rows[0], dict):
                readable_auth.append(t)
                sens = [c for c in rows[0] if SENSITIVE_COLS.match(c)]
                if sens:
                    out.append(_f("supabase-sensitive-columns", f"Tabel '{t}' mengirim kolom rahasia ke klien ({', '.join(sens)})",
                                  "high", url, module=module, cwe="CWE-200", param=", ".join(sens),
                                  evidence=f"GET sebagai akun utama memuat kolom {', '.join(sens)}",
                                  remediation="Pindahkan kolom rahasia ke tabel terpisah tanpa akses klien, atau batasi lewat view / "
                                              "column privileges (REVOKE SELECT (kolom) ON tabel FROM authenticated)."))
        # 3) IDOR antar-akun
        if sa and sb:
            st_a, rows_a, tot_a = res[sa.name]
            st_b, rows_b, tot_b = res[sb.name]
            if st_a == 200 and rows_a and isinstance(rows_a[0], dict):
                own = next((c for c in OWNER_COLS if c in rows_a[0]), "")
                if own and sa.sub:
                    stb, leak, cnt = sb.rows(t, f"{own}=eq.{sa.sub}")
                    if stb == 200 and leak:
                        out.append(_f("supabase-idor", f"IDOR/BOLA: akun lain dapat membaca baris milik pengguna di tabel '{t}'",
                                      "high", url, module=module, cwe="CWE-639", param=own,
                                      evidence=f"Akun kedua (user {sb.sub[:8]}...) membaca {cnt if cnt is not None else len(leak)} baris "
                                               f"dengan {own} = akun utama ({sa.sub[:8]}...)",
                                      impact="Pengguna mana pun dapat membaca data milik pengguna lain.",
                                      remediation=f"Policy RLS SELECT pada {t}: using ({own} = auth.uid()) (sesuaikan untuk peran admin).",
                                      steps=f"curl -s '{url}?{own}=eq.<uuid akun A>' -H 'apikey: <anon>' -H 'Authorization: Bearer <token akun B>'"))
                elif st_b == 200 and tot_a and tot_b and tot_a == tot_b:
                    out.append(_f("supabase-shared-rows", f"Dua akun berbeda melihat semua {tot_a} baris tabel '{t}'", "info", url,
                                  module=module, cwe="CWE-639", param=t,
                                  evidence=f"Akun utama dan akun kedua sama-sama melihat {tot_a} baris (tanpa kolom pemilik yang dikenali).",
                                  description="Bila data ini seharusnya per pengguna/per peran, policy RLS kemungkinan hanya mengecek "
                                              "'sudah login'. Bila memang data bersama (mis. katalog), abaikan.",
                                  remediation="Pastikan policy RLS sesuai peran (mis. kasir tidak membaca tabel khusus admin)."))
    if signup_open and readable_auth:
        out.append(_f("supabase-signup-exposure", "Akun hasil daftar sendiri berpotensi membaca data internal", "high", f"{p.url}/auth/v1/signup",
                      module=module, cwe="CWE-284", param=", ".join(readable_auth[:10]),
                      evidence=f"Pendaftaran terbuka dan {len(readable_auth)} tabel terbaca oleh sesi login: {', '.join(readable_auth[:10])}",
                      description="Bila policy tabel-tabel ini hanya mensyaratkan role 'authenticated', orang asing yang mendaftar "
                                  "sendiri memperoleh akses yang sama. Verifikasi dengan akun baru (di staging).",
                      remediation="Matikan pendaftaran publik untuk aplikasi internal, atau ubah policy agar mengecek peran/kepemilikan."))
    if rpcs and anon:
        out.append(_f("supabase-rpc-exposed", f"{len(rpcs)} fungsi RPC terekspos lewat API", "info", f"{p.url}/rest/v1/rpc/",
                      module=module, cwe="CWE-749", evidence=", ".join(rpcs[:20]),
                      description="Fungsi tidak dipanggil oleh StarAI (bisa mengubah data). Periksa apakah fungsi SECURITY DEFINER "
                                  "mengecek auth.uid()/peran di dalamnya, dan REVOKE EXECUTE dari anon bila tidak perlu.",
                      remediation="REVOKE EXECUTE ON FUNCTION ... FROM anon; cek otorisasi di dalam fungsi SECURITY DEFINER."))

    # --- Storage ---
    for s in [x for x in (anon, sa) if x]:
        r = s.get("/storage/v1/bucket")
        if r is None or r.status_code != 200:
            continue
        try:
            buckets = r.json()
        except ValueError:
            continue
        for b in buckets if isinstance(buckets, list) else []:
            name = b.get("name") or b.get("id")
            try:
                time.sleep(DELAY)
                lr = s.c.post(f"{p.url}/storage/v1/object/list/{quote(str(name))}", json={"prefix": "", "limit": 5})
                objs = lr.json() if lr.status_code == 200 else []
            except (httpx.HTTPError, ValueError):
                objs = []
            if objs and s is anon:
                out.append(_f("supabase-storage-anon-list", f"Isi bucket storage '{name}' dapat dilihat tanpa login", "high" if not b.get("public") else "medium",
                              f"{p.url}/storage/v1/object/list/{name}", module=module, cwe="CWE-284", param=str(name),
                              evidence=f"Daftar objek terbaca dengan anon key: {', '.join(str(o.get('name')) for o in objs[:5])}",
                              remediation="Tambah policy RLS pada storage.objects yang membatasi bucket_id dan pemilik (owner = auth.uid())."))
        if s is anon and isinstance(buckets, list) and buckets:
            out.append(_f("supabase-storage-buckets", "Daftar bucket storage terlihat tanpa login", "low", f"{p.url}/storage/v1/bucket",
                          module=module, cwe="CWE-200", evidence=", ".join(f"{b.get('name')}{' (public)' if b.get('public') else ''}" for b in buckets[:10]),
                          remediation="Batasi policy storage.buckets; bucket 'public' berarti semua file bisa diunduh lewat URL."))
        break

    # --- GraphQL (pg_graphql) ---
    if anon:
        try:
            r = anon.c.post(f"{p.url}/graphql/v1", json={"query": "{__schema{queryType{fields{name}}}}"})
            fields = (((r.json() or {}).get("data") or {}).get("__schema") or {}).get("queryType", {}).get("fields") or []
            if r.status_code == 200 and fields:
                out.append(_f("supabase-graphql-introspection", "GraphQL Supabase (pg_graphql) terbuka untuk introspeksi tanpa login", "low",
                              f"{p.url}/graphql/v1", module=module, cwe="CWE-200",
                              evidence="Query field: " + ", ".join(f.get("name", "") for f in fields[:15]),
                              remediation="Nonaktifkan ekstensi pg_graphql bila tidak dipakai, atau REVOKE USAGE ON SCHEMA graphql FROM anon."))
        except (httpx.HTTPError, ValueError, AttributeError):
            pass

    n = sum(s.requests for s in sessions)
    for s in sessions:
        s.close()
    log(f"Supabase: {len(tables)} tabel diuji dengan {len(sessions)} sesi, {n} request, {len(out)} temuan")
    return out


def _token_of(auth) -> str:
    """Token dari kolom cookie/token bila berupa JWT (bukan string cookie)."""
    v = (getattr(auth, "value", "") or "").strip()
    v = _bare(v)
    if v.count(".") == 2 and v.startswith("eyJ"):
        return v
    m = JWT_RE.search(v)          # cookie Supabase (sb-<ref>-auth-token) berisi JSON/base64 dengan access_token
    return m.group(0) if m else ""


def scan(sm, client: httpx.Client, auth, auth_b, log: Log, level: str = "aman", module: str = "Pentest") -> list[Finding]:
    """Titik masuk dari DAST/Pentest: deteksi Supabase dari hasil crawl, siapkan token kedua akun, jalankan uji."""
    texts = [p.text for p in sm.pages if p.text][:60] + list(getattr(sm, "js_texts", []))
    tok_a = _token_of(auth) or getattr(client, "starai_sb_token", "")
    tok_b = _token_of(auth_b) if auth_b else ""
    proj = getattr(client, "starai_sb", None) or discover(texts, [t for t in (tok_a, tok_b) if t], log)
    if not proj:
        return []
    if not tok_a and auth and auth.username and auth.password:
        tok_a, _ = password_login(proj, auth.username, auth.password, log)
    if auth_b and not tok_b and auth_b.username and auth_b.password:
        tok_b, _ = password_login(proj, auth_b.username, auth_b.password, log)
    if not tok_a and not tok_b:
        log("Supabase: tanpa token pengguna; hanya uji akses anonim (isi token/akun agar IDOR & RLS per peran diuji)")
    return run(proj, texts, tok_a, tok_b, log, level, module)
