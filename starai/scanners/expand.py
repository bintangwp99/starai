"""Pendalaman cakupan setelah crawl, dipakai bersama DAST dan Pentest:
katana (crawler yang mem-parse JavaScript) lalu agen AI (bila login gagal / cakupan sedikit)."""
from __future__ import annotations

from urllib.parse import urlparse

import httpx

from .base import Log
from .catalog import enabled
from .web import AuthConfig, Page, SiteMap, same_origin


def client_headers(client: httpx.Client) -> list[str]:
    out = []
    for name in ("Authorization", "apikey", "x-api-key"):
        if client.headers.get(name):
            out.append(f"{name}: {client.headers[name]}")
    cookies = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
    if client.headers.get("Cookie"):
        cookies = "; ".join(filter(None, [client.headers["Cookie"], cookies]))
    if cookies:
        out.append(f"Cookie: {cookies}")
    return out


def deepen(target: str, client: httpx.Client, auth: AuthConfig | None, sm: SiteMap, log: Log, options: dict,
           module: str, authed: bool) -> bool:
    from . import agent, extra  # noqa: PLC0415
    depth = options.get("depth", "standar")
    if enabled(module, "katana", options) and depth != "cepat":
        try:
            known = {p.url for p in sm.pages}
            added = 0
            for u in extra.katana_crawl(target, log, client_headers(client), depth=3 if depth == "standar" else 5,
                                        max_seconds=240 if depth == "standar" else 480):
                if not same_origin(u, target) or u in known:
                    continue
                known.add(u)
                added += 1
                if urlparse(u).query:
                    sm.param_urls.add(u)
                sm.pages.append(Page(u, 200, {}, "", ""))
            log(f"katana: {added} URL baru masuk cakupan")
        except Exception as e:  # noqa: BLE001
            log(f"katana gagal: {e}")
    try:
        authed = agent.assist(target, client, auth, sm, log, authed)
    except Exception as e:  # noqa: BLE001
        log(f"Agen AI gagal: {e}")
    return authed


def supabase_checks(sm: SiteMap, client: httpx.Client, auth, auth_b, log: Log, options: dict, module: str, level: str):
    if not enabled(module, "supabase", options):
        return []
    from . import supabase  # noqa: PLC0415
    try:
        return supabase.scan(sm, client, auth, auth_b, log, level, module)
    except Exception as e:  # noqa: BLE001
        log(f"Uji Supabase gagal: {e}")
        return []
