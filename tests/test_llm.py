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
    assert triage.triage(fs, lambda m: None) is False
    assert fs[0].status == "verified"
