"""Penyedia LLM yang bisa dipilih lewat .env.

STARAI_AI_PROVIDER = anthropic | openrouter | gemini | qwen | grok | ollama | none
STARAI_AI_MODEL    = nama model di provider tsb (wajib kecuali anthropic)
STARAI_AI_BASE_URL = opsional, menimpa base URL bawaan (mis. Qwen region lain, Ollama di host lain)

Anthropic memakai SDK resmi. Provider lain memakai endpoint kompatibel OpenAI (/chat/completions).
"""
from __future__ import annotations

import json
import os
import re

import httpx

PROVIDERS: dict[str, dict] = {
    "anthropic": {"key": "ANTHROPIC_API_KEY", "default_model": "claude-opus-5-5"},
    "openrouter": {"key": "OPENROUTER_API_KEY", "base": "https://openrouter.ai/api/v1"},
    "gemini": {"key": "GEMINI_API_KEY", "base": "https://generativelanguage.googleapis.com/v1beta/openai"},
    "qwen": {"key": "DASHSCOPE_API_KEY", "base": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"},
    "grok": {"key": "XAI_API_KEY", "base": "https://api.x.ai/v1"},
    "ollama": {"key": None, "base_env": "OLLAMA_BASE_URL", "base": "http://localhost:11434/v1"},
}
TIMEOUT = 300


class LLMError(RuntimeError):
    pass


def config() -> dict | None:
    """Konfigurasi aktif, atau None bila AI dimatikan / belum lengkap."""
    if os.environ.get("STARAI_AI", "1") == "0":
        return None
    provider = os.environ.get("STARAI_AI_PROVIDER", "").strip().lower()
    if not provider:
        # Kompatibel dengan versi lama: ada ANTHROPIC_API_KEY berarti anthropic
        provider = "anthropic" if os.environ.get("ANTHROPIC_API_KEY") else "none"
    if provider == "none" or provider not in PROVIDERS:
        return None
    p = PROVIDERS[provider]
    key = os.environ.get(p["key"], "").strip() if p.get("key") else ""
    if p.get("key") and not key:
        return None
    model = os.environ.get("STARAI_AI_MODEL", "").strip()
    if not model and provider == "anthropic":
        model = os.environ.get("STARAI_MODEL", "").strip() or p["default_model"]
    if not model:
        return None
    base = (os.environ.get("STARAI_AI_BASE_URL", "").strip()
            or (os.environ.get(p["base_env"], "").strip() if p.get("base_env") else "")
            or p.get("base", "")).rstrip("/")
    return {"provider": provider, "model": model, "key": key, "base": base}


def status() -> dict:
    """Untuk UI: provider apa yang aktif dan apa yang kurang."""
    cfg = config()
    if cfg:
        return {"active": True, "provider": cfg["provider"], "model": cfg["model"]}
    provider = os.environ.get("STARAI_AI_PROVIDER", "none") or "none"
    reason = "AI dimatikan" if provider == "none" else "API key atau STARAI_AI_MODEL belum diisi"
    return {"active": False, "provider": provider, "model": "", "reason": reason}


def extract_json(text: str) -> dict:
    """Ambil objek JSON dari jawaban model (toleran terhadap ```json ... ``` dan teks pengantar)."""
    text = text.strip()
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
    missing = [k for k in schema.get("required", []) if k not in data]
    if missing:
        raise LLMError(f"jawaban model tidak lengkap, kurang: {', '.join(missing)}")
    return data


def _ask_anthropic(cfg: dict, system: str, prompt: str, schema: dict) -> dict:
    import anthropic

    client = anthropic.Anthropic(api_key=cfg["key"])
    resp = client.beta.messages.create(
        model=cfg["model"],
        max_tokens=16000,
        system=system,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": schema}},
        messages=[{"role": "user", "content": prompt}],
    )
    if resp.stop_reason == "refusal":
        raise LLMError("model menolak permintaan")
    if resp.stop_reason == "max_tokens":
        raise LLMError("jawaban terpotong (max_tokens)")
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
    with httpx.Client(timeout=TIMEOUT, transport=transport) as client:
        r = client.post(f"{cfg['base']}/chat/completions", headers=headers, json=body)
        if r.status_code == 400 and "response_format" in r.text:
            body.pop("response_format")  # model tidak mendukung mode JSON; andalkan instruksi prompt
            r = client.post(f"{cfg['base']}/chat/completions", headers=headers, json=body)
    if r.status_code >= 400:
        raise LLMError(f"{cfg['provider']} HTTP {r.status_code}: {r.text[:300]}")
    data = r.json()
    try:
        choice = data["choices"][0]
        content = choice["message"]["content"] or ""
    except (KeyError, IndexError, TypeError) as e:
        raise LLMError(f"format jawaban {cfg['provider']} tidak dikenal: {str(data)[:300]}") from e
    if choice.get("finish_reason") == "length":
        raise LLMError("jawaban terpotong (batas token)")
    return extract_json(content)


def ask_json(system: str, prompt: str, schema: dict, cfg: dict | None = None, transport=None) -> dict:
    cfg = cfg or config()
    if not cfg:
        raise LLMError("AI belum dikonfigurasi")
    if cfg["provider"] == "anthropic":
        return _check_required(_ask_anthropic(cfg, system, prompt, schema), schema)
    return _check_required(_ask_openai_compatible(cfg, system, prompt, schema, transport), schema)
