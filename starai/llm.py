"""Penyedia LLM yang bisa dipilih lewat .env, dengan rantai model cadangan.

STARAI_AI_PROVIDER = anthropic | openrouter | gemini | qwen | grok | ollama | none   (provider bawaan)
STARAI_AI_MODEL    = satu atau beberapa model, dipisah koma, dicoba berurutan:
    - "nama-model"            -> memakai STARAI_AI_PROVIDER
    - "provider:nama-model"   -> provider lain, mis. "gemini:nama-model-gemini"
    - "auto-free"             -> semua model gratis OpenRouter saat ini (diambil otomatis dari API OpenRouter)
STARAI_AI_BASE_URL = opsional, menimpa base URL provider bawaan

Jika sebuah model kena limit (429), kuota habis, error server, tidak ada, atau jawabannya bukan JSON valid,
model berikutnya dicoba. Model yang kena limit diistirahatkan sementara (cooldown) agar tidak dicoba terus.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time

import httpx

PROVIDERS: dict[str, dict] = {
    "anthropic": {"key": "ANTHROPIC_API_KEY", "default_model": "claude-opus-5-5"},
    "openrouter": {"key": "OPENROUTER_API_KEY", "base": "https://openrouter.ai/api/v1"},
    "gemini": {"key": "GEMINI_API_KEY", "base": "https://generativelanguage.googleapis.com/v1beta/openai"},
    "qwen": {"key": "DASHSCOPE_API_KEY", "base": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"},
    "grok": {"key": "XAI_API_KEY", "base": "https://api.x.ai/v1"},
    "ollama": {"key": None, "base_env": "OLLAMA_BASE_URL", "base": "http://localhost:11434/v1"},
}
TIMEOUT = 180
MAX_ATTEMPTS = 10

# auto-free: model yang diutamakan (urutan = prioritas), lalu sisanya diurutkan dari konteks terbesar
FREE_PREFERRED = [
    "nvidia/nemotron-3-ultra",
    "nvidia/nemotron-3.5-super",
    "google/gemma-4-31b",
    "baidu/ernie-5.5",
    "google/gemma-4-26b",
    "openrouter/free",          # router OpenRouter: memilih model gratis yang tersedia
]
# Bukan model teks, terlalu kecil, atau "stealth" (umumnya mencatat prompt untuk riset vendor)
FREE_EXCLUDE = re.compile(r"(lyria|stealth/|toolcall|liquid/lfm|nano)", re.I)
FREE_CACHE_SECONDS = 6 * 3600

_cooldown: dict[str, float] = {}
_lock = threading.Lock()
_free_cache: tuple[float, list[str]] = (0.0, [])


class LLMError(RuntimeError):
    pass


class _Retryable(LLMError):
    """Gagal di model ini, coba model berikutnya. cooldown = detik model diistirahatkan."""

    def __init__(self, msg: str, cooldown: float = 0):
        super().__init__(msg)
        self.cooldown = cooldown


# ---------------- konfigurasi ----------------
def _env(name: str) -> str:
    """Nilai env tanpa spasi/tanda kutip yang sering ikut tertulis di .env."""
    return os.environ.get(name, "").strip().strip('"').strip("'").strip()


def _provider_cfg(provider: str, model: str) -> dict | None:
    p = PROVIDERS.get(provider)
    if not p:
        return None
    key = _env(p["key"]) if p.get("key") else ""
    if p.get("key") and not key:
        return None
    default_provider = _env("STARAI_AI_PROVIDER").lower()
    base = ((_valid_url(_env("STARAI_AI_BASE_URL")) if provider == default_provider else "")
            or (_valid_url(_env(p["base_env"])) if p.get("base_env") else "")
            or p.get("base", "")).rstrip("/")
    return {"provider": provider, "model": model, "key": key, "base": base}


def _valid_url(value: str) -> str:
    """Base URL override hanya dipakai bila berupa URL http(s) lengkap; nilai lain (komentar, key, kosong) diabaikan."""
    value = value.split()[0] if value.split() else ""
    return value if re.match(r"^https?://[^\s/]+", value) else ""


def base_url_warning() -> str:
    raw = _env("STARAI_AI_BASE_URL")
    if raw and not _valid_url(raw):
        return ("STARAI_AI_BASE_URL di .env bukan URL (harus diawali https://) sehingga diabaikan. "
                "Kosongkan saja baris itu bila memakai OpenRouter.")
    return ""


def _split_entry(entry: str, default_provider: str) -> tuple[str, str]:
    head, sep, rest = entry.partition(":")
    if sep and head.lower() in PROVIDERS:
        return head.lower(), rest
    return default_provider, entry


def _model_entries() -> tuple[str, list[str]]:
    provider = _env("STARAI_AI_PROVIDER").lower()
    if not provider:
        provider = "anthropic" if os.environ.get("ANTHROPIC_API_KEY") else "none"
    raw = _env("STARAI_AI_MODEL")
    if not raw and provider == "anthropic":
        raw = os.environ.get("STARAI_MODEL", "").strip() or PROVIDERS["anthropic"]["default_model"]
    return provider, [e.strip() for e in raw.split(",") if e.strip()]


def free_openrouter_models(transport=None) -> list[str]:
    """Daftar model gratis OpenRouter saat ini (cache 6 jam)."""
    global _free_cache
    with _lock:
        stamp, cached = _free_cache
        if cached and time.time() - stamp < FREE_CACHE_SECONDS:
            return cached
    try:
        with httpx.Client(timeout=30, transport=transport) as c:
            data = c.get("https://openrouter.ai/api/v1/models").json()["data"]
    except Exception:  # noqa: BLE001
        return cached or ["openrouter/free"]
    models = []
    for m in data:
        pr = m.get("pricing") or {}
        if str(pr.get("prompt")) != "0" or str(pr.get("completion")) != "0":
            continue
        arch = m.get("architecture") or {}
        if "text" not in (arch.get("output_modalities") or ["text"]):
            continue
        if FREE_EXCLUDE.search(m["id"]):
            continue
        models.append(m)

    def rank(m):
        mid = m["id"]
        pref = next((i for i, p in enumerate(FREE_PREFERRED) if mid.startswith(p)), len(FREE_PREFERRED))
        return (pref, -(m.get("context_length") or 0))

    ids = [m["id"] for m in sorted(models, key=rank)]
    if "openrouter/free" in ids:  # router umum dijadikan cadangan terakhir
        ids.remove("openrouter/free")
        ids.append("openrouter/free")
    ids = ids or ["openrouter/free"]
    with _lock:
        _free_cache = (time.time(), ids)
    return ids


def chain(expand_free: bool = True) -> list[dict]:
    """Rantai model yang akan dicoba berurutan."""
    if os.environ.get("STARAI_AI", "1") == "0":
        return []
    default_provider, entries = _model_entries()
    if default_provider == "none" and not any(":" in e for e in entries):
        return []
    out: list[dict] = []
    seen = set()
    for entry in entries:
        provider, model = _split_entry(entry, default_provider)
        if model.lower() == "auto-free":
            models = free_openrouter_models() if expand_free else ["auto-free"]
            pairs = [("openrouter", m) for m in models]
        else:
            pairs = [(provider, model)]
        for prov, mod in pairs:
            cfg = _provider_cfg(prov, mod)
            if cfg and (prov, mod) not in seen:
                seen.add((prov, mod))
                out.append(cfg)
    return out


def config() -> dict | None:
    """Model pertama di rantai (None bila AI tidak aktif)."""
    c = chain(expand_free=False)
    return c[0] if c else None


def status() -> dict:
    c = chain(expand_free=False)
    if c:
        names = [f"{x['provider']}:{x['model']}" for x in c]
        out = {"active": True, "provider": c[0]["provider"], "model": ", ".join(names)}
        if base_url_warning():
            out["warning"] = base_url_warning()
        return out
    provider = (os.environ.get("STARAI_AI_PROVIDER", "") or "none").strip().lower()
    if os.environ.get("STARAI_AI", "1") == "0" or provider == "none":
        reason = "AI dimatikan (STARAI_AI_PROVIDER=none)"
    elif provider not in PROVIDERS:
        reason = f"STARAI_AI_PROVIDER '{provider}' tidak dikenal"
    elif PROVIDERS[provider].get("key") and not _env(PROVIDERS[provider]["key"]):
        reason = (f"{PROVIDERS[provider]['key']} kosong di dalam container. Isi di /opt/starai/.env lalu jalankan "
                  "'sudo docker compose up -d' (restart saja tidak membaca ulang .env)")
    else:
        reason = "STARAI_AI_MODEL belum diisi (contoh: auto-free)"
    return {"active": False, "provider": provider, "model": "", "reason": reason}


def diagnose(transport=None, limit: int = 4) -> dict:
    """Uji koneksi ke model-model teratas di rantai (mengabaikan cooldown). Dipakai tombol 'Tes AI'."""
    st = status()
    result: dict = {"status": st, "key": None, "models": [], "warning": base_url_warning()}
    key = _env("OPENROUTER_API_KEY")
    if key:
        try:
            with httpx.Client(timeout=20, transport=transport) as c:
                r = c.get("https://openrouter.ai/api/v1/key", headers={"Authorization": f"Bearer {key}"})
            if r.status_code == 200:
                d = r.json().get("data", {})
                result["key"] = {"ok": True, "label": d.get("label", ""), "free_tier": d.get("is_free_tier"),
                                 "usage": d.get("usage"), "limit": d.get("limit"), "limit_remaining": d.get("limit_remaining")}
            else:
                result["key"] = {"ok": False, "error": f"HTTP {r.status_code}: OpenRouter menolak API key (cek nilai OPENROUTER_API_KEY)"}
        except httpx.HTTPError as e:
            result["key"] = {"ok": False, "error": f"Tidak bisa menghubungi openrouter.ai dari server: {e}"}
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}, "pesan": {"type": "string"}},
              "required": ["ok", "pesan"], "additionalProperties": False}
    for cfg in chain()[:limit]:
        name = f"{cfg['provider']}:{cfg['model']}"
        t0 = time.time()
        try:
            data = _call(cfg, "Anda asisten uji koneksi.", 'Balas JSON {"ok": true, "pesan": "siap"}.', schema, transport)
            result["models"].append({"model": name, "ok": True, "seconds": round(time.time() - t0, 1), "reply": str(data.get("pesan"))[:60]})
            with _lock:
                _cooldown.pop(name, None)
        except Exception as e:  # noqa: BLE001
            result["models"].append({"model": name, "ok": False, "seconds": round(time.time() - t0, 1), "error": str(e)[:300]})
    with _lock:
        now = time.time()
        result["cooldown"] = {k: round(v - now) for k, v in _cooldown.items() if v > now}
    return result


# ---------------- pemanggilan ----------------
def extract_json(text: str) -> dict:
    """Ambil objek JSON dari jawaban model (toleran terhadap ```json ... ```, <think>, dan teks pengantar)."""
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if m:
        text = m.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise LLMError("jawaban model tidak berisi JSON")
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError as e:
        raise LLMError(f"JSON dari model tidak valid: {e}") from e


def _check_required(data: dict, schema: dict) -> dict:
    if not isinstance(data, dict):
        raise LLMError("jawaban model bukan objek JSON")
    missing = [k for k in schema.get("required", []) if k not in data]
    if missing:
        raise LLMError(f"jawaban model tidak lengkap, kurang: {', '.join(missing)}")
    return data


def _retry_after(r: httpx.Response, default: float) -> float:
    try:
        return max(float(r.headers.get("retry-after", "")), 5)
    except ValueError:
        return default


def _ask_anthropic(cfg: dict, system: str, prompt: str, schema: dict) -> dict:
    import anthropic

    client = anthropic.Anthropic(api_key=cfg["key"])
    try:
        resp = client.beta.messages.create(
            model=cfg["model"],
            max_tokens=16000,
            system=system,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            output_config={"effort": "high", "format": {"type": "json_schema", "schema": schema}},
            messages=[{"role": "user", "content": prompt}],
        )
    except anthropic.RateLimitError as e:
        raise _Retryable(f"anthropic limit: {e}", 60) from e
    except anthropic.NotFoundError as e:
        raise _Retryable(f"model anthropic tidak ada: {e}", 6 * 3600) from e
    except (anthropic.InternalServerError, anthropic.APIConnectionError) as e:
        raise _Retryable(f"anthropic error: {e}", 30) from e
    except anthropic.APIStatusError as e:
        raise _Retryable(f"anthropic HTTP {e.status_code}: {e}", 300) from e
    if resp.stop_reason == "refusal":
        raise _Retryable("model menolak permintaan", 0)
    if resp.stop_reason == "max_tokens":
        raise _Retryable("jawaban terpotong (max_tokens)", 0)
    return json.loads(next(b.text for b in resp.content if b.type == "text"))


def _ask_openai_compatible(cfg: dict, system: str, prompt: str, schema: dict, transport=None) -> dict:
    headers = {"Content-Type": "application/json"}
    if cfg["key"]:
        headers["Authorization"] = f"Bearer {cfg['key']}"
    if cfg["provider"] == "openrouter":
        headers["X-Title"] = "StarAI"
    user = (f"{prompt}\n\nBalas HANYA dengan satu objek JSON valid (tanpa teks lain) yang mengikuti JSON Schema ini:\n"
            f"{json.dumps(schema, ensure_ascii=False)}")
    body = {
        "model": cfg["model"],
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "max_tokens": 8000,
        "response_format": {"type": "json_object"},
    }
    url = f"{cfg['base']}/chat/completions"
    try:
        with httpx.Client(timeout=TIMEOUT, transport=transport) as client:
            r = client.post(url, headers=headers, json=body)
            if r.status_code == 400 and "response_format" in r.text:
                body.pop("response_format")  # model tidak mendukung mode JSON; andalkan instruksi prompt
                r = client.post(url, headers=headers, json=body)
    except httpx.TimeoutException as e:
        raise _Retryable(f"timeout ({TIMEOUT} dtk)", 60) from e
    except httpx.HTTPError as e:
        raise _Retryable(f"koneksi gagal: {e}", 30) from e

    name = f"{cfg['provider']}:{cfg['model']}"
    if r.status_code == 429:
        daily = re.search(r"per[- ]day|daily|quota|free-models-per-day", r.text, re.I)
        raise _Retryable(f"{name} kena limit (429){' harian' if daily else ''}", 3600 if daily else _retry_after(r, 60))
    if r.status_code == 401:
        raise _Retryable(f"API key {cfg['provider']} ditolak (401)", 3600)
    if r.status_code == 402:
        raise _Retryable(f"{name}: kredit/kuota habis (402)", 3600)
    if r.status_code == 404 and re.search(r"data policy|privacy|training", r.text, re.I):
        raise _Retryable(f"{name}: diblokir pengaturan privasi OpenRouter. Buka https://openrouter.ai/settings/privacy lalu "
                         "izinkan endpoint gratis (free endpoints / model training)", 1800)
    if r.status_code == 404:
        raise _Retryable(f"{name}: model tidak ditemukan (404)", 6 * 3600)
    if r.status_code >= 500 or r.status_code in (408, 409, 425):
        raise _Retryable(f"{name}: server error {r.status_code}", 60)
    if r.status_code >= 400:
        raise _Retryable(f"{name}: HTTP {r.status_code} {r.text[:200]}", 600 if r.status_code != 403 else 1800)

    try:
        data = r.json()
    except ValueError as e:
        raise _Retryable(f"{name}: jawaban bukan JSON HTTP", 60) from e
    if "error" in data and not data.get("choices"):
        # OpenRouter bisa mengembalikan 200 berisi error dari provider hulu
        err = data["error"]
        code = err.get("code") if isinstance(err, dict) else None
        msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
        raw = (err.get("metadata") or {}).get("raw", "") if isinstance(err, dict) else ""
        raise _Retryable(f"{name}: {msg[:160]}{(' - ' + str(raw)[:120]) if raw else ''}", 3600 if code == 429 else 60)
    try:
        choice = data["choices"][0]
        content = choice["message"].get("content") or ""
    except (KeyError, IndexError, TypeError, AttributeError) as e:
        raise _Retryable(f"{name}: format jawaban tidak dikenal", 60) from e
    if choice.get("finish_reason") == "length":
        raise _Retryable(f"{name}: jawaban terpotong (batas token)", 0)
    if not content.strip():
        raise _Retryable(f"{name}: jawaban kosong", 300)
    return extract_json(content)


def _call(cfg: dict, system: str, prompt: str, schema: dict, transport=None) -> dict:
    if cfg["provider"] == "anthropic":
        data = _ask_anthropic(cfg, system, prompt, schema)
    else:
        data = _ask_openai_compatible(cfg, system, prompt, schema, transport)
    return _check_required(data, schema)


def ask_json(system: str, prompt: str, schema: dict, cfg: dict | None = None, transport=None,
             log=None, used: list | None = None) -> dict:
    """Coba model di rantai satu per satu sampai ada jawaban JSON yang valid."""
    candidates = [cfg] if cfg else chain()
    if not candidates:
        raise LLMError("AI belum dikonfigurasi")
    errors = []
    attempts = 0
    now = time.time()
    available = [c for c in candidates if _cooldown.get(f"{c['provider']}:{c['model']}", 0) <= now]
    if not available:  # semua sedang cooldown: coba yang paling cepat selesai istirahatnya
        available = sorted(candidates, key=lambda c: _cooldown.get(f"{c['provider']}:{c['model']}", 0))[:1]
    for c in available:
        if attempts >= MAX_ATTEMPTS:
            break
        attempts += 1
        name = f"{c['provider']}:{c['model']}"
        try:
            data = _call(c, system, prompt, schema, transport)
            if used is not None and name not in used:
                used.append(name)
            return data
        except LLMError as e:
            cool = getattr(e, "cooldown", 0)
            if cool:
                with _lock:
                    _cooldown[name] = time.time() + cool
            errors.append(f"{name}: {e}")
            if log:
                log(f"Model {name} gagal ({e}), coba model berikutnya" if len(available) > 1 else f"Model {name} gagal ({e})")
    raise LLMError("semua model gagal: " + " | ".join(errors[-3:]))
