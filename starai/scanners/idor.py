"""Deteksi IDOR / BOLA (Broken Object Level Authorization) - OWASP API1:2023, A01:2021.

Tiga teknik non-destruktif (hanya GET):
  1. Antar-akun (BOLA): minta objek milik akun A memakai sesi akun B. Bila B bisa membacanya -> IDOR (sinyal terkuat).
  2. Tanpa login: minta objek yang sama tanpa sesi apa pun. Bila terbuka -> objek bocor tanpa otorisasi.
  3. Enumerasi ID: ganti id ke nilai tetangga (id-1, id+1, dll.). Bila objek berbeda yang valid muncul -> referensi objek dapat ditebak.

Butuh kredensial akun A (login biasa). Uji antar-akun aktif bila kredensial akun kedua (B) diberikan.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from ..models import Finding
from .web import DELAY, AuthConfig, Log, SiteMap, login, new_client, redact
import time

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Nama parameter/segmen yang khas merujuk objek milik pengguna
ID_NAMES = re.compile(r"^(id|.*_id|.*id|uid|uuid|guid|no|num|number|ref|key|pid|oid|order|invoice|faktur|file|doc|document|"
                      r"account|acct|akun|user|users|member|customer|pelanggan|cart|keranjang|address|alamat|pesanan|transaksi|"
                      r"transaction|ticket|tiket|report|laporan|record|row|item|produk|product)$", re.I)
LOGIN_MARK = re.compile(r"(type=[\"']?password|name=[\"']?password|<form[^>]*login|silakan (login|masuk)|please log ?in|"
                        r"unauthori|unauthenticated|forbidden|akses ditolak|access denied|session expired|sesi (berakhir|habis))", re.I)
MAX_CANDIDATES = 40
MIN_BODY = 40


def _is_id(value: str) -> bool:
    return bool(value) and (value.isdigit() and len(value) <= 15 or bool(UUID_RE.match(value)))


def _candidates(sm: SiteMap, target: str) -> list[dict]:
    """Kumpulkan permintaan GET yang memuat referensi objek (id di query atau di path)."""
    out: list[dict] = []
    seen: set[str] = set()
    urls = set(sm.param_urls) | {p.url for p in sm.pages if p.status < 400}
    if urlparse(target).query:
        urls.add(target)
    for url in urls:
        pu = urlparse(url)
        # id di query string
        params = parse_qsl(pu.query, keep_blank_values=True)
        for i, (k, v) in enumerate(params):
            if (_is_id(v) or ID_NAMES.match(k)) and v:
                key = f"q|{pu.path}|{k}"
                if key not in seen:
                    seen.add(key)
                    out.append({"url": url, "kind": "query", "key": k, "idx": i, "value": v,
                                "numeric": v.isdigit(), "label": f"{pu.path}?{k}={v}"})
        # id di segmen path, mis. /api/orders/1024 atau /users/<uuid>
        segs = pu.path.split("/")
        for i, seg in enumerate(segs):
            if _is_id(seg):
                key = f"p|{'/'.join(segs[:i])}|{i}"
                if key not in seen:
                    seen.add(key)
                    out.append({"url": url, "kind": "path", "idx": i, "value": seg,
                                "numeric": seg.isdigit(), "label": pu.path})
    return out[:MAX_CANDIDATES]


def _replace(url: str, cand: dict, new_value: str) -> str:
    pu = urlparse(url)
    if cand["kind"] == "query":
        params = parse_qsl(pu.query, keep_blank_values=True)
        params = [(k, new_value if j == cand["idx"] else v) for j, (k, v) in enumerate(params)]
        return urlunparse(pu._replace(query=urlencode(params)))
    segs = pu.path.split("/")
    if cand["idx"] < len(segs):
        segs[cand["idx"]] = new_value
    return urlunparse(pu._replace(path="/".join(segs)))


def _get(client: httpx.Client, url: str):
    time.sleep(DELAY)
    try:
        r = client.get(url)
        body = r.text if ("text" in r.headers.get("content-type", "") or "json" in r.headers.get("content-type", "")) else ""
        return r.status_code, body
    except httpx.HTTPError:
        return None, ""


def _is_object(status, body: str) -> bool:
    """Respons yang tampak berisi objek nyata (bukan error, bukan halaman login)."""
    return status == 200 and len(body) >= MIN_BODY and not LOGIN_MARK.search(body[:2000])


def _similar(a: str, b: str) -> bool:
    """Dua body dianggap objek yang sama/serupa: panjang mirip atau kunci JSON teratas sama."""
    if not a or not b:
        return False
    la, lb = len(a), len(b)
    if min(la, lb) / max(la, lb) >= 0.6:
        return True
    ka, kb = set(re.findall(r'"(\w+)"\s*:', a[:4000])), set(re.findall(r'"(\w+)"\s*:', b[:4000]))
    return len(ka) >= 3 and len(ka & kb) / max(len(ka | kb), 1) >= 0.7


def run(target_url: str, sm: SiteMap, client_a: httpx.Client, auth_a: AuthConfig, log: Log,
        auth_b: AuthConfig | None = None, level: str = "aman") -> list[Finding]:
    cands = _candidates(sm, target_url)
    if not cands:
        log("IDOR: tidak ada referensi objek (id di URL/path) ditemukan. Isi kredensial agar area di balik login ikut dijelajahi.")
        return []
    log(f"IDOR: menguji {len(cands)} referensi objek "
        f"(antar-akun {'AKTIF' if auth_b and auth_b.kind != 'none' else 'nonaktif - isi akun kedua'}, tanpa-login, "
        f"{'enumerasi id' if level == 'standar' else 'tanpa enumerasi'})")

    client_b = None
    if auth_b and auth_b.kind != "none":
        client_b = new_client(auth_b)
        if not login(client_b, auth_b, log, target_url) and auth_b.kind in ("form", "json", "auto"):
            log("IDOR: login akun kedua gagal; uji antar-akun dilewati")
            client_b.close()
            client_b = None
    client_anon = new_client(AuthConfig())

    out: list[Finding] = []
    tested = 0
    try:
        for c in cands:
            sa, ba = _get(client_a, c["url"])
            if not _is_object(sa, ba):
                continue                                   # objek A sendiri tidak valid -> lewati
            tested += 1
            # 1) antar-akun (BOLA)
            if client_b is not None:
                sb, bb = _get(client_b, c["url"])
                if _is_object(sb, bb) and _similar(ba, bb):
                    out.append(Finding("Pentest", "builtin-idor", "idor-cross-account",
                                       f"IDOR/BOLA: akun lain dapat membaca objek pengguna ({c['label']})",
                                       "high", c["url"], param=c.get("key", ""), cwe="CWE-639",
                                       owasp="A01:2021 Broken Access Control",
                                       evidence=redact(f"Objek diakses oleh akun A (HTTP {sa}, {len(ba)} byte) juga terbaca oleh akun "
                                                       f"B yang berbeda (HTTP {sb}, {len(bb)} byte) di {c['url']}", auth_a),
                                       impact="Pengguna mana pun bisa membaca (berpotensi mengubah) data milik pengguna lain hanya dengan "
                                              "mengganti id objek. Risiko kebocoran data pelanggan massal.",
                                       remediation="Terapkan otorisasi tingkat objek di sisi server: pastikan objek yang diminta memang milik "
                                                   "pengguna yang sedang login (mis. WHERE owner_id = current_user). Jangan hanya mengandalkan "
                                                   "id yang sulit ditebak.",
                                       references="https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/\n"
                                                  "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html\n"
                                                  "https://cwe.mitre.org/data/definitions/639.html",
                                       steps=redact(f"1. Login akun B. 2. curl -b '<cookie akun B>' '{c['url']}' 3. Objek milik akun A ikut terbaca.", auth_a)))
                    continue
            # 2) tanpa login
            sx, bx = _get(client_anon, c["url"])
            if _is_object(sx, bx) and _similar(ba, bx):
                out.append(Finding("Pentest", "builtin-idor", "idor-unauth",
                                   f"Objek dapat diakses tanpa login ({c['label']})", "high", c["url"],
                                   param=c.get("key", ""), cwe="CWE-639", owasp="A01:2021 Broken Access Control",
                                   evidence=f"Tanpa cookie/token, {c['url']} membalas HTTP {sx} ({len(bx)} byte) berisi objek yang sama "
                                            f"seperti saat login (HTTP {sa}).",
                                   impact="Data objek terekspos ke publik tanpa autentikasi; penyerang dapat mengambilnya secara massal.",
                                   remediation="Wajibkan autentikasi dan cek kepemilikan objek pada endpoint ini.",
                                   references="https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/\n"
                                              "https://cwe.mitre.org/data/definitions/639.html",
                                   steps=f"curl -s '{c['url']}'   # tanpa header autentikasi"))
                continue
            # 3) enumerasi id (hanya numerik, level standar)
            if level == "standar" and c["numeric"]:
                base = int(c["value"])
                _, invalid = _get(client_a, _replace(c["url"], c, str(base + 10_000_017)))   # id yang hampir pasti tidak ada
                hits = []
                for delta in (-1, 1, -2, 2):
                    nid = base + delta
                    if nid < 0:
                        continue
                    sn, bn = _get(client_a, _replace(c["url"], c, str(nid)))
                    # objek valid yang BEDA dari respons "tidak ada" = id tetangga memang ada (dapat dienumerasi)
                    if _is_object(sn, bn) and not _similar(bn, invalid):
                        hits.append(nid)
                if len(hits) >= 2:
                    out.append(Finding("Pentest", "builtin-idor", "idor-enum",
                                       f"Referensi objek dapat ditebak/dienumerasi ({c['label']})", "medium", c["url"],
                                       param=c.get("key", ""), cwe="CWE-639", owasp="A01:2021 Broken Access Control",
                                       evidence=f"Mengganti id {base} menjadi {', '.join(map(str, hits))} mengembalikan objek valid yang berbeda. "
                                                "Perlu verifikasi manual apakah objek itu memang milik akun penguji.",
                                       impact="Id objek berurutan memudahkan penyerang menebak dan mengakses objek lain (dasar serangan IDOR).",
                                       remediation="Gunakan id acak (UUID) dan tetap lakukan pengecekan kepemilikan objek di server. "
                                                   "Untuk memastikan ini IDOR, uji dengan dua akun berbeda (isi akun kedua di form).",
                                       references="https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html\n"
                                                  "https://cwe.mitre.org/data/definitions/639.html",
                                       steps=f"Bandingkan: curl '{c['url']}' vs curl '{_replace(c['url'], c, str(base + 1))}'"))
    finally:
        if client_b is not None:
            client_b.close()
        client_anon.close()
    log(f"IDOR: {tested} objek diperiksa, {len(out)} temuan")
    return out
