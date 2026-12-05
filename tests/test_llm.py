import json

import httpx
import pytest

from starai import llm, triage
from starai.models import Finding

SCHEMA = {"type": "object", "properties": {"a": {"type": "integer"}}, "required": ["a"]}


@pytest.fixture
def clean_env(monkeypatch):
    for k in ("STARAI_AI", "STARAI_AI_PROVIDER", "STARAI_AI_MODEL", "STARAI_AI_BASE_URL", "STARAI_MODEL",
              "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "GEMINI_API_KEY", "DASHSCOPE_API_KEY", "XAI_API_KEY", "OLLAMA_BASE_URL"):
        monkeypatch.delenv(k, raising=False)
    return monkeypatch


def test_config_requires_key_and_model(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    assert llm.config() is None
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    assert llm.config() is None  # model belum diisi
    clean_env.setenv("STARAI_AI_MODEL", "vendor/model-x")
    cfg = llm.config()
    assert cfg["base"] == "https://openrouter.ai/api/v1" and cfg["model"] == "vendor/model-x"


def test_ollama_needs_no_key_and_base_override(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "ollama")
    clean_env.setenv("STARAI_AI_MODEL", "qwen2.5")
    clean_env.setenv("OLLAMA_BASE_URL", "http://ollama:11434/v1/")
    assert llm.config()["base"] == "http://ollama:11434/v1"


def test_anthropic_default_model(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "anthropic")
    clean_env.setenv("ANTHROPIC_API_KEY", "k")
    assert llm.config()["model"] == "claude-opus-5-5"


def test_disabled(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("STARAI_AI_MODEL", "m")
    clean_env.setenv("STARAI_AI", "0")
    assert llm.config() is None


def test_extract_json_variants():
    assert llm.extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert llm.extract_json('Berikut hasilnya: {"a": 2} semoga membantu') == {"a": 2}
    with pytest.raises(llm.LLMError):
        llm.extract_json("tidak ada json")


def _cfg():
    return {"provider": "openrouter", "model": "m", "key": "k", "base": "https://example.test/v1"}


def test_openai_compatible_call_and_retry_without_response_format():
    calls = []

    def handler(request: httpx.Request):
        body = json.loads(request.content)
        calls.append(body)
        assert request.headers["authorization"] == "Bearer k"
        if "response_format" in body:
            return httpx.Response(400, text='{"error":"response_format not supported"}')
        return httpx.Response(200, json={"choices": [{"message": {"content": '```json\n{"a": 5}\n```'}, "finish_reason": "stop"}]})

    out = llm.ask_json("sys", "halo", SCHEMA, _cfg(), transport=httpx.MockTransport(handler))
    assert out == {"a": 5} and len(calls) == 2


def test_missing_required_key_raises():
    t = httpx.MockTransport(lambda r: httpx.Response(200, json={"choices": [{"message": {"content": '{"b": 1}'}}]}))
    with pytest.raises(llm.LLMError):
        llm.ask_json("sys", "x", SCHEMA, _cfg(), transport=t)


def test_triage_falls_back_to_heuristic_on_llm_error(clean_env, monkeypatch):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("STARAI_AI_MODEL", "m")

    def boom(*a, **k):
        raise llm.LLMError("gagal")

    monkeypatch.setattr(llm, "ask_json", boom)
    fs = [Finding("SAST", "t", "r", "judul", "high", "app/x.py:1")]
    assert triage.triage(fs, lambda m: None) == []
    assert fs[0].status == "verified"


def _ok(content='{"a": 1}'):
    return httpx.Response(200, json={"choices": [{"message": {"content": content}, "finish_reason": "stop"}]})


def test_chain_parses_providers_and_multiple_models(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("GEMINI_API_KEY", "g")
    clean_env.setenv("STARAI_AI_MODEL", "vendor/a:free, gemini:model-g, vendor/b, qwen:tanpa-key")
    names = [(c["provider"], c["model"]) for c in llm.chain()]
    # qwen dilewati karena DASHSCOPE_API_KEY kosong; ":free" bukan prefix provider
    assert names == [("openrouter", "vendor/a:free"), ("gemini", "model-g"), ("openrouter", "vendor/b")]


def test_falls_back_on_rate_limit_and_sets_cooldown(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("STARAI_AI_MODEL", "m/limit-satu,m/bagus")
    llm._cooldown.clear()
    seen = []

    def handler(request):
        model = json.loads(request.content)["model"]
        seen.append(model)
        if model == "m/limit-satu":
            return httpx.Response(429, headers={"retry-after": "120"}, text="rate limited")
        return _ok('{"a": 7}')

    used = []
    out = llm.ask_json("s", "p", SCHEMA, transport=httpx.MockTransport(handler), used=used)
    assert out == {"a": 7} and used == ["openrouter:m/bagus"]
    assert llm._cooldown["openrouter:m/limit-satu"] > 0
    # panggilan berikutnya langsung melewati model yang sedang cooldown
    seen.clear()
    llm.ask_json("s", "p", SCHEMA, transport=httpx.MockTransport(handler))
    assert seen == ["m/bagus"]
    llm._cooldown.clear()


def test_falls_back_on_invalid_json_and_upstream_error(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("STARAI_AI_MODEL", "m/ngawur,m/error,m/ok")
    llm._cooldown.clear()

    def handler(request):
        model = json.loads(request.content)["model"]
        if model == "m/ngawur":
            return _ok("maaf saya tidak bisa")
        if model == "m/error":
            return httpx.Response(200, json={"error": {"code": 502, "message": "upstream down"}})
        return _ok('<think>hmm</think>{"a": 3}')

    assert llm.ask_json("s", "p", SCHEMA, transport=httpx.MockTransport(handler)) == {"a": 3}
    llm._cooldown.clear()


def test_all_models_fail_raises(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("STARAI_AI_MODEL", "m/x,m/y")
    llm._cooldown.clear()
    t = httpx.MockTransport(lambda r: httpx.Response(503, text="down"))
    with pytest.raises(llm.LLMError, match="semua model gagal"):
        llm.ask_json("s", "p", SCHEMA, transport=t)
    llm._cooldown.clear()


def test_auto_free_lists_only_free_text_models(monkeypatch):
    monkeypatch.setattr(llm, "_free_cache", (0.0, []))
    catalog = {"data": [
        {"id": "openrouter/free", "pricing": {"prompt": "0", "completion": "0"}, "context_length": 200000},
        {"id": "vendor/besar:free", "pricing": {"prompt": "0", "completion": "0"}, "context_length": 500000},
        {"id": "nvidia/nemotron-3-ultra-x:free", "pricing": {"prompt": "0", "completion": "0"}, "context_length": 100},
        {"id": "vendor/berbayar", "pricing": {"prompt": "0.000001", "completion": "0.000002"}, "context_length": 900000},
        {"id": "google/lyria-x", "pricing": {"prompt": "0", "completion": "0"}, "context_length": 900000},
        {"id": "stealth/rahasia", "pricing": {"prompt": "0", "completion": "0"}, "context_length": 900000},
        {"id": "vendor/gambar:free", "pricing": {"prompt": "0", "completion": "0"},
         "architecture": {"output_modalities": ["image"]}},
    ]}
    t = httpx.MockTransport(lambda r: httpx.Response(200, json=catalog))
    ids = llm.free_openrouter_models(transport=t)
    assert ids == ["nvidia/nemotron-3-ultra-x:free", "vendor/besar:free", "openrouter/free"]


def test_status_explains_missing_key_and_strips_quotes(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("STARAI_AI_MODEL", "auto-free")
    st = llm.status()
    assert not st["active"] and "OPENROUTER_API_KEY" in st["reason"] and "up -d" in st["reason"]
    clean_env.setenv("OPENROUTER_API_KEY", '"sk-or-uji"')
    clean_env.setenv("STARAI_AI_MODEL", '"m/satu"')
    cfg = llm.config()
    assert cfg["key"] == "sk-or-uji" and cfg["model"] == "m/satu"


def test_privacy_404_gives_actionable_message(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("STARAI_AI_MODEL", "m/free")
    llm._cooldown.clear()
    t = httpx.MockTransport(lambda r: httpx.Response(404, json={"error": {"message": "No endpoints found matching your data policy"}}))
    with pytest.raises(llm.LLMError) as e:
        llm.ask_json("s", "p", SCHEMA, transport=t)
    assert "settings/privacy" in str(e.value)
    llm._cooldown.clear()


def test_diagnose_reports_key_and_models(clean_env):
    clean_env.setenv("STARAI_AI_PROVIDER", "openrouter")
    clean_env.setenv("OPENROUTER_API_KEY", "k")
    clean_env.setenv("STARAI_AI_MODEL", "m/rusak,m/bagus")

    def handler(request):
        if request.url.path.endswith("/key"):
            return httpx.Response(200, json={"data": {"label": "x", "is_free_tier": True, "limit_remaining": None}})
        model = json.loads(request.content)["model"]
        if model == "m/rusak":
            return httpx.Response(429, text="free-models-per-day")
        return _ok('{"ok": true, "pesan": "siap"}')

    r = llm.diagnose(transport=httpx.MockTransport(handler))
    assert r["key"]["ok"] and r["key"]["free_tier"]
    assert [m["ok"] for m in r["models"]] == [False, True]
    assert "limit" in r["models"][0]["error"]
    llm._cooldown.clear()
