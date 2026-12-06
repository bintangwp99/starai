"""Agen AI penguji: bila login gagal atau cakupan scan sedikit, AI membaca kode JavaScript dan respons aplikasi
lalu mencoba cara lain langkah demi langkah (ReAct terbatas).

Batasan keamanan (ditegakkan di kode, bukan diserahkan ke AI):
  * Hanya host target + backend yang dirujuk aplikasi (mis. <ref>.supabase.co). Host lain ditolak.
  * Hanya GET, kecuali percobaan login (POST) yang dibatasi MAX_LOGIN kali agar akun tidak terkunci.
  * Username/password/token TIDAK PERNAH dikirim ke AI; AI memakai placeholder {{username}} / {{password}}
    yang diisi lokal. Nilai rahasia disensor dari observasi.
  * Anggaran langkah dan request dibatasi.
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urljoin, urlparse

import httpx

from .. import llm
from .base import Log
from .web import DELAY, AuthConfig, _find_token, parse_html, redact

MAX_STEPS = 8
MAX_REQUESTS = 40
MAX_LOGIN = 4
SAFE_HEADERS = {"apikey", "x-api-key", "x-requested-with", "x-client-info", "accept", "content-type", "x-csrf-token",
                "x-xsrf-token", "origin", "referer"}

SYSTEM = """Kamu adalah agen penguji keamanan aplikasi web yang bekerja untuk PEMILIK aplikasi (pengujian berizin).
Tujuanmu ditentukan di tiap permintaan (mis. berhasil login dengan kredensial uji, atau menemukan endpoint API yang
belum dijelajahi). Kamu bekerja langkah demi langkah: pilih SATU aksi, lihat hasilnya, lalu putuskan aksi berikutnya.

Aksi yang tersedia (args dalam JSON):
- js_search {"pattern": "<regex atau kata>"}: cari di kode JavaScript aplikasi (mis. "login", "auth", "fetch\\(", "baseURL", "supabase").
- http_get {"url": "<url>", "headers": {..}}: GET ke host yang diizinkan, melihat status, header, dan cuplikan isi.
- try_login {"url": "<url>", "format": "json"|"form", "user_field": "...", "pass_field": "...", "headers": {..},
             "extra": {..}}: kirim kredensial uji. Kredensial diisi otomatis; JANGAN tulis username/password sendiri.
             Maksimal 4 kali per scan, jadi pilih dengan cermat berdasarkan bukti dari JavaScript.
- set_header {"name": "<nama>", "value": "<nilai dari JS/observasi>"}: pasang header tetap untuk sisa scan
             (hanya apikey, x-api-key, x-requested-with, x-client-info, accept, x-csrf-token, origin, referer).
- add_urls {"urls": ["..."]}: tambahkan URL/endpoint API (host diizinkan) agar ikut diuji scanner.
- finish {"summary": "<ringkas>"}: berhenti (tujuan tercapai atau tidak ada cara lain yang masuk akal).

Aturan: jangan menebak acak; gunakan bukti dari JavaScript/respons. Jangan pernah memakai metode yang mengubah data.
Jawab HANYA JSON: {"thought": "<alasan singkat, bahasa Indonesia>", "action": "<nama aksi>", "args": {...}}"""

SCHEMA = {"type": "object", "required": ["thought", "action", "args"],
          "properties": {"thought": {"type": "string"}, "action": {"type": "string"}, "args": {"type": "object"}}}


def status() -> tuple[bool, str]:
    st = llm.status()
    return bool(st.get("active")), st.get("reason", "") or st.get("warning", "")


class Agent:
    def __init__(self, target: str, client: httpx.Client, auth: AuthConfig | None, log: Log, js_texts: list[str],
                 extra_hosts: set[str] | None = None):
        self.target, self.c, self.auth, self.log = target, client, auth or AuthConfig(), log
        self.js = js_texts
        self.hosts = {urlparse(target).hostname} | set(extra_hosts or set())
        self.requests = 0
        self.logins = 0
        self.logged_in = False
        self.urls: list[str] = []
        self.history: list[dict] = []

    # ---------- util ----------
    def _allowed(self, url: str) -> bool:
        try:
            u = urlparse(url)
        except ValueError:
            return False
        return u.scheme in ("http", "https") and u.hostname in self.hosts

    def _clean(self, text: str) -> str:
        return redact(text, self.auth)

    def _fill(self, obj):
        """Isi placeholder kredensial secara lokal."""
        if isinstance(obj, str):
            return obj.replace("{{username}}", self.auth.username).replace("{{password}}", self.auth.password)
        if isinstance(obj, dict):
            return {k: self._fill(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._fill(v) for v in obj]
        return obj

    @staticmethod
    def _hdrs(h) -> dict:
        h = h if isinstance(h, dict) else {}
        return {str(k): str(v) for k, v in h.items() if str(k).lower() in SAFE_HEADERS and "\n" not in str(v)}

    def _resp(self, r: httpx.Response) -> str:
        keep = {k: v for k, v in r.headers.items() if k.lower() in ("content-type", "location", "www-authenticate", "set-cookie",
                                                                    "access-control-allow-origin", "content-range")}
        if "set-cookie" in keep:
            keep["set-cookie"] = re.sub(r"=([^;]{6})[^;]*", r"=\1***", keep["set-cookie"])
        return self._clean(f"HTTP {r.status_code} {json.dumps(keep)}\n{r.text[:1500]}")

    # ---------- aksi ----------
    def a_js_search(self, args) -> str:
        pat = str(args.get("pattern", ""))[:120]
        if not pat:
            return "pattern kosong"
        try:
            rx = re.compile(pat, re.I)
        except re.error:
            rx = re.compile(re.escape(pat), re.I)
        hits = []
        for t in self.js:
            for m in rx.finditer(t):
                hits.append(t[max(0, m.start() - 120):m.end() + 160].replace("\n", " "))
                if len(hits) >= 8:
                    break
            if len(hits) >= 8:
                break
        return self._clean("\n---\n".join(hits)) if hits else "tidak ditemukan"

    def a_http_get(self, args) -> str:
        url = urljoin(self.target, str(args.get("url", "")))
        if not self._allowed(url):
            return f"DITOLAK: host di luar cakupan. Host diizinkan: {', '.join(sorted(self.hosts))}"
        if self.requests >= MAX_REQUESTS:
            return "anggaran request habis"
        self.requests += 1
        time.sleep(DELAY)
        try:
            return self._resp(self.c.get(url, headers=self._hdrs(args.get("headers"))))
        except httpx.HTTPError as e:
            return f"gagal: {e}"

    def a_try_login(self, args) -> str:
        if self.logins >= MAX_LOGIN:
            return "batas percobaan login tercapai (mencegah akun terkunci)"
        if not (self.auth.username and self.auth.password):
            return "tidak ada username/password uji"
        url = urljoin(self.target, str(args.get("url", "")))
        if not self._allowed(url):
            return "DITOLAK: host di luar cakupan"
        self.logins += 1
        self.requests += 1
        uf, pf = str(args.get("user_field") or "email"), str(args.get("pass_field") or "password")
        body = {**(args.get("extra") if isinstance(args.get("extra"), dict) else {}), uf: "{{username}}", pf: "{{password}}"}
        body = self._fill(body)
        hdrs = self._hdrs(args.get("headers"))
        before = set(self.c.cookies.keys())
        try:
            if str(args.get("format", "json")) == "form":
                page = self.c.get(url)
                forms = parse_html(page.text).forms
                if forms:
                    body = {**{i["name"]: i["value"] for i in forms[0]["inputs"] if i["type"] not in ("submit", "button")}, **body}
                r = self.c.post(url, data=body, headers=hdrs)
            else:
                r = self.c.post(url, json=body, headers=hdrs)
        except httpx.HTTPError as e:
            return f"gagal: {e}"
        token = ""
        try:
            token = _find_token(r.json())
        except ValueError:
            pass
        new_cookie = bool(set(self.c.cookies.keys()) - before)
        still_form = any(i["type"] == "password" for f in parse_html(r.text).forms for i in f["inputs"])
        if r.status_code < 400 and (token or (new_cookie and not still_form)):
            if token:
                self.c.headers["Authorization"] = f"Bearer {token}"
                if token.count(".") == 2:
                    self.c.starai_sb_token = token
            for k, v in hdrs.items():
                if k.lower() in ("apikey", "x-api-key"):
                    self.c.headers[k] = v
            self.logged_in = True
            return f"LOGIN BERHASIL: HTTP {r.status_code}, {'token diterima dan dipasang' if token else 'cookie sesi baru'}"
        return "login belum berhasil: " + self._resp(r)

    def a_set_header(self, args) -> str:
        name, value = str(args.get("name", "")), str(args.get("value", ""))
        if name.lower() not in SAFE_HEADERS or not value or "\n" in value or "{{" in value:
            return "DITOLAK: header tidak diizinkan"
        self.c.headers[name] = value
        return f"header {name} dipasang"

    def a_add_urls(self, args) -> str:
        urls = [urljoin(self.target, str(u)) for u in (args.get("urls") or [])][:30]
        ok = [u for u in urls if self._allowed(u)]
        self.urls += ok
        return f"{len(ok)} URL ditambahkan, {len(urls) - len(ok)} ditolak (di luar cakupan)"

    # ---------- loop ----------
    def run(self, goal: str, context: str) -> dict:
        actions = {"js_search": self.a_js_search, "http_get": self.a_http_get, "try_login": self.a_try_login,
                   "set_header": self.a_set_header, "add_urls": self.a_add_urls}
        self.log(f"Agen AI: mulai. Tujuan: {goal}")
        for step in range(1, MAX_STEPS + 1):
            prompt = (f"TUJUAN: {goal}\nTARGET: {self.target}\nHOST DIIZINKAN: {', '.join(sorted(self.hosts))}\n"
                      f"KONTEKS:\n{self._clean(context)[:3500]}\n\nRIWAYAT LANGKAH:\n" +
                      "\n".join(f"#{h['n']} {h['action']} {json.dumps(h['args'], ensure_ascii=False)[:300]}\n=> {h['obs'][:1800]}"
                                for h in self.history[-5:]) +
                      f"\n\nLangkah {step}/{MAX_STEPS}. Status login: {'BERHASIL' if self.logged_in else 'belum'}. "
                      f"Sisa percobaan login: {MAX_LOGIN - self.logins}. Pilih satu aksi.")
            try:
                d = llm.ask_json(SYSTEM, prompt, SCHEMA, log=None)
            except llm.LLMError as e:
                self.log(f"Agen AI: model tidak menjawab ({str(e)[:160]}); agen berhenti")
                break
            action, args = str(d.get("action", "")), d.get("args") if isinstance(d.get("args"), dict) else {}
            self.log(f"Agen AI #{step}: {str(d.get('thought', ''))[:220]} -> {action} "
                     f"{self._clean(json.dumps(args, ensure_ascii=False))[:160]}")
            if action == "finish":
                self.log(f"Agen AI selesai: {str(args.get('summary', ''))[:300]}")
                break
            fn = actions.get(action)
            obs = fn(args) if fn else f"aksi '{action}' tidak dikenal"
            self.history.append({"n": step, "action": action, "args": args, "obs": obs})
            if obs.startswith("LOGIN BERHASIL"):
                self.log(f"Agen AI: {obs}")
            if self.requests >= MAX_REQUESTS:
                self.log("Agen AI: anggaran request habis")
                break
        if self.urls:
            self.log(f"Agen AI: {len(self.urls)} URL baru ditambahkan ke cakupan scan")
        return {"logged_in": self.logged_in, "urls": list(dict.fromkeys(self.urls))}


def assist(target: str, client: httpx.Client, auth: AuthConfig | None, sm, log: Log, authed: bool) -> bool:
    """Dipanggil DAST/Pentest setelah crawl. Mengembalikan status login terbaru. URL temuan agen dimasukkan ke sitemap."""
    active, reason = status()
    need_login = bool(auth and auth.kind != "none" and not authed and auth.username and auth.password)
    thin = len(sm.param_urls) + len(sm.forms) < 5
    if not (need_login or thin):
        return authed
    if not active:
        log(f"Agen AI tidak aktif ({reason or 'AI belum dikonfigurasi'}); usaha lanjutan otomatis dilewati. "
            "Aktifkan AI di menu Sistem & AI agar agen mencoba cara lain saat login gagal / cakupan sedikit.")
        return authed
    hosts = set()
    sbp = getattr(client, "starai_sb", None)
    if sbp is not None:
        hosts.add(urlparse(sbp.url).hostname)
    for t in sm.js_texts:
        for m in re.finditer(r"https://([a-z0-9]{20})\.supabase\.co", t):
            hosts.add(f"{m.group(1)}.supabase.co")
    ag = Agent(target, client, auth, log, sm.js_texts or [p.text for p in sm.pages if p.text], hosts)
    ctx = (f"Hasil crawl: {len(sm.pages)} halaman, {len(sm.param_urls)} URL berparameter, {len(sm.forms)} form, "
           f"{len(sm.scripts)} skrip JS.\nEndpoint API dari JS: {', '.join(sorted(sm.api_paths)[:40]) or '-'}\n"
           f"Halaman: {', '.join(p.url for p in sm.pages[:25])}")
    if need_login:
        res = ag.run("Berhasil LOGIN memakai kredensial uji (username/email yang diberikan). Cari mekanisme login yang "
                     "sebenarnya dari JavaScript (endpoint, format body, header wajib seperti apikey), lalu coba.", ctx)
        authed = res["logged_in"]
        if authed:
            ag.history.clear()
    if thin or authed:
        res = ag.run("Temukan endpoint API dan URL berparameter yang dipakai aplikasi (dari JavaScript) tetapi belum dijelajahi, "
                     "lalu tambahkan dengan add_urls agar bisa diuji (IDOR, injeksi, kontrol akses).", ctx)
    from .web import Page  # noqa: PLC0415
    for u in res.get("urls", []):
        if urlparse(u).query:
            sm.param_urls.add(u)
        sm.pages.append(Page(u, 200, {}, "", ""))
    return authed
