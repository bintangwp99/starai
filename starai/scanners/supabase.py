"""Pengujian backend Supabase (BaaS) yang dipakai aplikasi: RLS, IDOR antar-akun, storage, pendaftaran publik,
kebocoran service_role key, GraphQL.

Banyak SPA (React/Vue + Supabase) menyimpan seluruh data di <ref>.supabase.co, bukan di domain aplikasi.
Keamanan datanya bergantung penuh pada Row Level Security (RLS). Modul ini:
  1. Menemukan URL project + anon key dari kode JavaScript aplikasi atau dari klaim 'iss' token yang diberikan.
  2. Login lewat Supabase Auth (email + password) bila token belum diberikan.
  3. Menguji setiap tabel/view dengan sesi: tanpa login (anon), akun utama, akun kedua (GET/baca).
  4. IDOR per pemilik baris (auth uid ATAU id profil seperti staf.id), SQL injection di fungsi RPC (dipanggil lewat GET =
     transaksi read-only). Level 'standar' menambah uji tulis no-op: PATCH dengan nilai kolom yang SAMA (data tidak berubah).
     Tidak ada INSERT/DELETE.
Host Supabase berada di luar domain target, tetapi merupakan backend yang dirujuk kode aplikasi itu sendiri.
"""
from __future__ import annotations

import base64
import json
import re
import time
from urllib.parse import quote, urlencode, urlparse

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
OWNER_RE = re.compile(r"^((.+_)?(user|users|staf|staff|kasir|pegawai|karyawan|owner|member|customer|pelanggan|akun|pengguna|"
                      r"petugas|author|profile|account|admin|operator)(_?id|_uuid)?|created_by|updated_by|dibuat_oleh|uid|auth_id)$", re.I)
PROFILE_TABLE = re.compile(r"(profile|user|staf|staff|pegawai|karyawan|kasir|member|akun|pengguna|petugas|admin|account|operator)", re.I)
AUTH_COLS = ("id", "auth_id", "user_id", "uid", "auth_user_id", "id_auth", "user_uuid", "auth_uid")
UUID_V = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
SQL_ERR_CODES = {"42601", "42P01", "42703", "42P02", "42P10"}
SQL_ERR_MSG = re.compile(r"syntax error|unterminated quoted|at or near|invalid reference to FROM-clause", re.I)
MAX_TABLES = 80
MAX_RPC = 20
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


def _tables(s: _S, texts: list[str], log: Log) -> tuple[list[str], list[str], dict]:
    tables, rpcs, spec = [], [], {}
    r = s.get("/rest/v1/")
    if r is not None and r.status_code == 200:
        try:
            spec = r.json()
            paths = spec.get("paths", {})
            tables = [p.strip("/") for p in paths if p not in ("/",) and not p.startswith("/rpc/")]
            rpcs = [p[5:] for p in paths if p.startswith("/rpc/")]
            log(f"Supabase: skema OpenAPI terbuka untuk sesi {s.name} -> {len(tables)} tabel/view, {len(rpcs)} fungsi RPC")
        except ValueError:
            pass
    for t in texts:
        tables += FROM_TABLE.findall(t)
        rpcs += RPC_CALL.findall(t)
    return list(dict.fromkeys(tables))[:MAX_TABLES], list(dict.fromkeys(rpcs)), spec


def _owner_cols(row: dict, hints: list[str]) -> list[str]:
    cols = [c for c in row if c != "id" and (c in OWNER_COLS or OWNER_RE.match(c))]
    cols += [c for c in hints if c in row and c != "id" and c not in cols]
    return cols[:4]


def _identity(s: _S, samples: dict[str, list]) -> set[str]:
    """Nilai yang mewakili pengguna sesi ini: auth.uid() (sub) + id baris profilnya (mis. staf.id dengan auth_id = sub).
    Banyak aplikasi menyimpan pemilik sebagai id tabel staf/profil (angka), bukan UUID login."""
    ids = {s.sub} if s.sub else set()
    if not s.sub:
        return ids
    probes = 0
    for t, rows in samples.items():
        if not rows or not isinstance(rows[0], dict) or probes >= 15:
            continue
        for c in AUTH_COLS:
            v = rows[0].get(c)
            if c not in rows[0] or (v is not None and not (isinstance(v, str) and UUID_V.match(v))):
                continue
            if c != "id" and not PROFILE_TABLE.search(t):
                continue
            probes += 1
            st, got, total = s.rows(t, f"{c}=eq.{s.sub}", limit=2)
            if st == 200 and len(got) == 1 and isinstance(got[0], dict) and got[0].get("id") is not None:
                ids.add(str(got[0]["id"]))
                break
    return ids


def _ai_owner_hints(samples: dict[str, list], log: Log) -> dict[str, list[str]]:
    """Minta AI menebak kolom pemilik per tabel dari NAMA kolom saja (isi data tidak dikirim)."""
    try:
        from . import agent  # noqa: PLC0415
        from .. import llm  # noqa: PLC0415
        ok, _why = agent.status()
        if not ok:
            return {}
        cols = {t: list(rows[0].keys())[:40] for t, rows in samples.items() if rows and isinstance(rows[0], dict)}
        if not cols:
            return {}
        schema = {"type": "object", "properties": {"owners": {"type": "array", "items": {
            "type": "object", "properties": {"table": {"type": "string"}, "column": {"type": "string"}},
            "required": ["table", "column"]}}}, "required": ["owners"]}
        d = llm.ask_json("Kamu analis keamanan database. Jawab hanya JSON.",
                         "Berikut tabel Supabase dan nama kolomnya (tanpa isi data):\n" + json.dumps(cols, ensure_ascii=False)[:12000] +
                         "\nKolom mana yang menunjuk PEMILIK/PEMBUAT baris (pengguna, staf, kasir, pelanggan, pembuat)? "
                         "Abaikan kolom 'id' baris itu sendiri dan tabel yang memang data bersama (katalog, pengaturan).", schema)
        out: dict[str, list[str]] = {}
        for o in (d or {}).get("owners", [])[:80]:
            t, c = str(o.get("table", "")), str(o.get("column", ""))
            if t in cols and c in cols[t] and c != "id":
                out.setdefault(t, []).append(c)
        if out:
            log(f"Agen AI: kolom pemilik ditebak untuk {len(out)} tabel ({', '.join(f'{t}.{c[0]}' for t, c in list(out.items())[:6])})")
        return out
    except Exception as e:  # noqa: BLE001
        log(f"Agen AI (kolom pemilik) dilewati: {e}")
        return {}


def _noop_patch(s: _S, table: str, row: dict, col: str, url: str, who: str, module: str) -> list[Finding]:
    """Uji tulis tanpa mengubah data: PATCH baris dengan nilai kolom yang SAMA. Bila berhasil -> sesi itu bisa mengubah baris."""
    if "id" not in row or col not in row or row.get("id") is None:
        return []
    time.sleep(DELAY)
    s.requests += 1
    try:
        r = s.c.patch(f"{s.p.url}/rest/v1/{quote(table)}?id=eq.{quote(str(row['id']))}", json={col: row[col]},
                      headers={"Prefer": "return=representation", "Content-Type": "application/json"})
        changed = r.json() if r.status_code == 200 else []
    except (httpx.HTTPError, ValueError):
        return []
    if not (isinstance(changed, list) and changed):
        return []
    return [_f("supabase-write-access", f"{who.capitalize()} dapat MENGUBAH baris di tabel '{table}'", "critical", url, module=module,
               cwe="CWE-639", param=col,
               evidence=f"PATCH {table}?id=eq.{row['id']} dengan {col} = nilai yang sama -> HTTP 200, {len(changed)} baris dikembalikan "
                        f"(data tidak berubah; uji memakai nilai identik)",
               impact="Penyerang dapat mengubah (dan kemungkinan menghapus) data yang bukan miliknya.",
               remediation=f"Tambah policy RLS UPDATE/DELETE pada {table} yang mengecek kepemilikan/peran (using + with check), "
                           "dan REVOKE UPDATE dari anon bila tidak perlu.",
               steps=f"curl -s -X PATCH '{url}?id=eq.{row['id']}' -H 'apikey: <anon>' -H 'Authorization: Bearer <token>' "
                     f"-H 'Content-Type: application/json' -H 'Prefer: return=representation' -d '{{\"{col}\": <nilai sama>}}'")]


def _rpc_args_js(texts: list[str], fn: str) -> list[str]:
    """Nama argumen dari pemanggilan .rpc('fn', {a: x, b}) di JavaScript (bila skema OpenAPI tertutup)."""
    names: list[str] = []
    pat = re.compile(r"""\.rpc\(\s*["'`]""" + re.escape(fn) + r"""["'`]\s*,\s*\{([^{}]{0,400})\}""")
    for t in texts:
        for m in pat.finditer(t):
            for part in m.group(1).split(","):
                k = part.split(":")[0].strip().strip("\"'`")
                if re.fullmatch(r"[A-Za-z_]\w{0,40}", k):
                    names.append(k)
    return list(dict.fromkeys(names))[:6]


def _rpc_sqli(s: _S, spec: dict, rpcs: list[str], log: Log, level: str, module: str,
              texts: list[str] | None = None) -> list[Finding]:
    """SQL injection di fungsi RPC (SQL dinamis: EXECUTE format/concat). Dipanggil lewat GET = transaksi read-only PostgREST,
    jadi fungsi yang menulis data akan gagal, bukan mengubah data."""
    out: list[Finding] = []
    paths = (spec or {}).get("paths", {})
    tested = 0

    def call(fn, params):
        t0 = time.time()
        r = s.get(f"/rest/v1/rpc/{quote(fn)}?{urlencode(params)}")
        dt = time.time() - t0
        if r is None:
            return None, "", "", dt, 0
        try:
            d = r.json()
        except ValueError:
            d = {}
        code = str(d.get("code", "")) if isinstance(d, dict) else ""
        msg = str(d.get("message", "")) if isinstance(d, dict) else ""
        n = len(d) if isinstance(d, list) else 1
        return r.status_code, code, msg, dt, n

    for fn in rpcs[:MAX_RPC]:
        op = (paths.get(f"/rpc/{fn}") or {}).get("get")
        if op:
            params = [x for x in op.get("parameters", []) if x.get("in") == "query" and x.get("name")]
        else:
            params = [{"name": n, "type": "string"} for n in _rpc_args_js(texts or [], fn)]
        if not params:
            continue
        defaults: dict[str, str] = {}
        for x in params:
            typ = f"{x.get('format', '')} {x.get('type', '')}".lower()
            defaults[x["name"]] = ("1" if re.search(r"int|numeric|number|real|double", typ) else "false" if "bool" in typ
                                   else s.sub or "00000000-0000-0000-0000-000000000000" if "uuid" in typ
                                   else "2024-01-01" if "date" in typ or "time" in typ else "test")
        for name in [k for k, v in defaults.items() if v == "test"][:3]:
            tested += 1
            st0, code0, msg0, dt0, _ = call(fn, defaults)
            if st0 is None:
                continue
            st1, code1, msg1, _, _ = call(fn, {**defaults, name: "test'"})
            url = f"{s.p.url}/rest/v1/rpc/{fn}"
            if st1 and (code1 in SQL_ERR_CODES or SQL_ERR_MSG.search(msg1)) and code1 != code0:
                _, _, _, _, n_true = call(fn, {**defaults, name: "test' OR '1'='1"})
                _, _, _, _, n_false = call(fn, {**defaults, name: "test' AND '1'='2"})
                out.append(_f("supabase-rpc-sqli", f"SQL injection pada fungsi RPC '{fn}' (parameter {name})", "critical", url,
                              module=module, cwe="CWE-89", owasp="A03:2021 Injection", param=name,
                              evidence=f"{name}=test -> HTTP {st0}; {name}=test' -> HTTP {st1} kode {code1}: {msg1[:160]}"
                                       + (f". Boolean: OR 1=1 -> {n_true} baris, AND 1=2 -> {n_false} baris" if n_true != n_false else ""),
                              impact="Fungsi membangun SQL dari input pengguna (SQL dinamis). Penyerang dapat membaca/mengubah tabel lain, "
                                     "terlebih bila fungsi SECURITY DEFINER (melewati RLS).",
                              remediation="Jangan gabungkan input ke string SQL. Pakai parameter (EXECUTE ... USING $1) atau format('%L'/'%I'); "
                                          "lebih baik tulis query statis tanpa EXECUTE.",
                              steps=f"curl -s \"{url}?{urlencode({**defaults, name: chr(39)})}\" -H 'apikey: <anon>' -H 'Authorization: Bearer <token>'",
                              references="https://owasp.org/Top10/A03_2021-Injection/\nhttps://supabase.com/docs/guides/database/functions"))
                continue
            if level == "standar" and st0 and st0 < 500:
                _, _, _, dt2, _ = call(fn, {**defaults, name: "test'||(select pg_sleep(4))::text||'"})
                if dt2 > dt0 + 3.5:
                    _, _, _, dt3, _ = call(fn, {**defaults, name: "test'||(select pg_sleep(0))::text||'"})
                    if dt3 < dt0 + 2:
                        out.append(_f("supabase-rpc-sqli", f"SQL injection (time-based) pada fungsi RPC '{fn}' (parameter {name})",
                                      "critical", url, module=module, cwe="CWE-89", owasp="A03:2021 Injection", param=name,
                                      evidence=f"pg_sleep(4) -> {dt2:.1f}s, pg_sleep(0) -> {dt3:.1f}s, normal {dt0:.1f}s",
                                      remediation="Pakai EXECUTE ... USING / format('%L') atau query statis.",
                                      references="https://owasp.org/Top10/A03_2021-Injection/"))
    log(f"Supabase SQLi: {tested} parameter teks pada {min(len(rpcs), MAX_RPC)} fungsi RPC diuji (error-based, boolean"
        f"{', time-based' if level == 'standar' else ''}); {len(out)} temuan")
    return out


def _ownership(p: Project, sa: _S | None, sb: _S | None, samples: dict[str, list], log: Log, level: str,
               module: str) -> list[Finding]:
    out: list[Finding] = []
    if not sa or not samples:
        if not sa:
            log("Supabase IDOR dilewati: butuh token/akun utama")
        return out
    hints = _ai_owner_hints(samples, log)
    id_a = _identity(sa, samples)
    id_b = _identity(sb, samples) if sb else set()
    mine_only = sorted(id_a - id_b)
    log(f"Supabase IDOR: identitas akun utama = {len(id_a)} nilai (auth uid + id profil)"
        + (f", akun kedua = {len(id_b)} nilai" if sb else "; akun kedua kosong -> hanya cek 'melihat baris milik orang lain'"))
    tested = 0
    for t, rows_a in samples.items():
        owners = _owner_cols(rows_a[0], hints.get(t, []))
        if not owners:
            continue
        tested += 1
        url = f"{p.url}/rest/v1/{t}"
        hit = False
        # a) antar-akun: akun kedua meminta baris milik akun utama
        if sb:
            for own in owners:
                for v in mine_only:
                    stb, leak, cnt = sb.rows(t, f"{quote(own)}=eq.{quote(v)}")
                    if stb == 200 and leak and isinstance(leak[0], dict):
                        out.append(_f("supabase-idor", f"IDOR/BOLA: akun lain dapat membaca baris milik pengguna di tabel '{t}'",
                                      "high", url, module=module, cwe="CWE-639", param=own,
                                      evidence=f"Akun kedua (user {sb.sub[:8]}...) membaca {cnt if cnt is not None else len(leak)} baris "
                                               f"dengan {own} = milik akun utama ({v[:12]})",
                                      impact="Pengguna mana pun dapat membaca data milik pengguna lain.",
                                      remediation=f"Policy RLS SELECT pada {t}: using ({own} = <id pengguna dari auth.uid()>) "
                                                  "(sesuaikan untuk peran admin/pemilik toko).",
                                      steps=f"curl -s '{url}?{own}=eq.{v}' -H 'apikey: <anon>' -H 'Authorization: Bearer <token akun B>'"))
                        if level == "standar":
                            out += _noop_patch(sb, t, leak[0], own, url, "akun kedua (pengguna lain)", module)
                        hit = True
                        break
                if hit:
                    break
        if hit:
            continue
        # b) satu sesi melihat campuran baris miliknya sendiri dan milik orang lain
        for s, ids in ((sa, id_a), (sb, id_b)):
            if not s or not ids:
                continue
            st_, rows, _ = s.rows(t, limit=100)
            if st_ != 200:
                continue
            for own in owners:
                vals = {str(r.get(own)) for r in rows if isinstance(r, dict) and r.get(own) is not None}
                others = vals - ids
                if vals & ids and others:
                    out.append(_f("supabase-cross-user-read", f"Akun {s.name.split()[-1]} dapat membaca baris milik pengguna lain di tabel '{t}'",
                                  "medium", url, module=module, cwe="CWE-639", param=own,
                                  evidence=f"Sesi {s.name} (user {s.sub[:8]}...) melihat baris dengan {own} miliknya sendiri dan "
                                           f"{len(others)} nilai {own} lain (contoh: {', '.join(sorted(others)[:3])})",
                                  description="Bila akun ini bukan admin/manajer, ini IDOR: policy RLS tidak membatasi baris per pemilik. "
                                              "Bila akun memang berwenang melihat semua (mis. pemilik toko), abaikan.",
                                  remediation=f"Policy RLS SELECT pada {t} yang membatasi {own} ke pengguna yang login, "
                                              "kecuali untuk peran yang berhak."))
                    hit = True
                    break
            if hit:
                break
    log(f"Supabase IDOR: {tested} tabel berkolom pemilik diuji")
    return out


def run(project: Project, texts: list[str], token_a: str, token_b: str, log: Log, level: str = "aman",
        module: str = "Pentest") -> list[Finding]:
    p = project
    out: list[Finding] = []
    loc = p.url
    log(f"Supabase: menguji backend {p.url} (backend yang dirujuk aplikasi; "
        + ("baca + uji tulis no-op dengan nilai identik)" if level == "standar" else "hanya operasi baca)"))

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

    tables, rpcs, spec = _tables(sa or anon, texts, log)
    if not tables:
        log("Supabase: daftar tabel tidak ditemukan (OpenAPI tertutup, tidak ada .from('...') di JavaScript)")
    readable_auth: list[str] = []
    samples: dict[str, list] = {}
    anon_rows: dict[str, list] = {}
    for t in tables:
        res = {s.name: s.rows(t) for s in sessions}
        if sa and res[sa.name][0] == 200 and res[sa.name][1] and isinstance(res[sa.name][1][0], dict):
            samples[t] = res[sa.name][1]
        url = f"{p.url}/rest/v1/{t}"
        # 1) anon bisa membaca
        if anon:
            st_, rows, total = res[anon.name]
            if st_ == 200 and rows:
                anon_rows[t] = rows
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
        # 3) dua akun melihat seluruh baris yang sama (tanpa kolom pemilik)
        if sa and sb:
            st_a, rows_a, tot_a = res[sa.name]
            st_b, rows_b, tot_b = res[sb.name]
            if (st_a == 200 and rows_a and isinstance(rows_a[0], dict) and not _owner_cols(rows_a[0], [])
                    and st_b == 200 and tot_a and tot_b and tot_a == tot_b):
                out.append(_f("supabase-shared-rows", f"Dua akun berbeda melihat semua {tot_a} baris tabel '{t}'", "info", url,
                              module=module, cwe="CWE-639", param=t,
                              evidence=f"Akun utama dan akun kedua sama-sama melihat {tot_a} baris (tanpa kolom pemilik yang dikenali).",
                              description="Bila data ini seharusnya per pengguna/per peran, policy RLS kemungkinan hanya mengecek "
                                          "'sudah login'. Bila memang data bersama (mis. katalog), abaikan.",
                              remediation="Pastikan policy RLS sesuai peran (mis. kasir tidak membaca tabel khusus admin)."))

    # --- IDOR / BOLA berbasis kepemilikan baris ---
    out += _ownership(p, sa, sb, samples, log, level, module)
    # --- uji tulis anonim tanpa mengubah data (level standar) ---
    if anon and level == "standar":
        for t, rows in list(anon_rows.items())[:15]:
            row = rows[0] if isinstance(rows[0], dict) else {}
            col = next((c for c, v in row.items() if c != "id" and v is not None), "")
            if col:
                out += _noop_patch(anon, t, row, col, f"{p.url}/rest/v1/{t}", "pengguna tanpa login", module)
    # --- SQL injection di fungsi RPC ---
    if rpcs:
        out += _rpc_sqli(sa or anon, spec, rpcs, log, level, module, texts)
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
                      description="StarAI hanya memanggil fungsi lewat GET (transaksi read-only) untuk uji SQL injection. Periksa apakah fungsi SECURITY DEFINER "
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
