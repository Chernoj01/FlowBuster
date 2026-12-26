"""Unit tests for the LLM client layer.

No network: every test wires the client with an httpx.MockTransport that both
captures the outgoing request (so we can assert the exact shape sent to Ollama /
Anthropic) and returns a canned response (so we can assert parsing). A live
smoke test against a real Ollama is a separate, opt-in script.
"""

import json

import httpx
import pytest

from flowbuster.llm import AnthropicClient, LLMError, OllamaClient


def mock_client(handler):
    """Build an httpx.Client backed by a MockTransport calling `handler`."""
    return httpx.Client(transport=httpx.MockTransport(handler))


# ---- Ollama ---------------------------------------------------------------

def test_ollama_sends_openai_shape_and_parses_content():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": "[]"}}]
        })

    client = OllamaClient(model="qwen2.5-coder:7b", http_client=mock_client(handler))
    out = client.complete("SYS", "USER")

    assert out == "[]"
    assert seen["url"].endswith("/v1/chat/completions")
    assert seen["body"]["model"] == "qwen2.5-coder:7b"
    assert seen["body"]["stream"] is False
    assert seen["body"]["response_format"] == {"type": "json_object"}
    roles = [(m["role"], m["content"]) for m in seen["body"]["messages"]]
    assert roles == [("system", "SYS"), ("user", "USER")]


def test_ollama_non_200_raises():
    client = OllamaClient(http_client=mock_client(lambda r: httpx.Response(500, text="boom")))
    with pytest.raises(LLMError, match="HTTP 500"):
        client.complete("s", "u")


def test_ollama_empty_completion_raises():
    def handler(r):
        return httpx.Response(200, json={"choices": [{"message": {"content": "   "}}]})
    client = OllamaClient(http_client=mock_client(handler))
    with pytest.raises(LLMError, match="empty"):
        client.complete("s", "u")


def test_ollama_connection_error_is_wrapped():
    def handler(r):
        raise httpx.ConnectError("refused", request=r)
    client = OllamaClient(http_client=mock_client(handler))
    with pytest.raises(LLMError, match="Could not reach Ollama"):
        client.complete("s", "u")


def test_ollama_name():
    assert OllamaClient(http_client=mock_client(lambda r: httpx.Response(200))).name == "ollama:qwen2.5-coder:7b"


# ---- Anthropic ------------------------------------------------------------

def test_anthropic_sends_messages_shape_and_joins_text_blocks():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = request.headers
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "stop_reason": "end_turn",
            "content": [
                {"type": "text", "text": "hello "},
                {"type": "thinking", "thinking": "ignored"},
                {"type": "text", "text": "world"},
            ],
        })

    client = AnthropicClient(model="claude-opus-5-6", api_key="sk-test",
                             http_client=mock_client(handler))
    out = client.complete("SYS", "USER")

    assert out == "hello world"   # only text blocks, joined in order
    assert seen["url"].endswith("/v1/messages")
    assert seen["headers"]["x-api-key"] == "sk-test"
    assert seen["headers"]["anthropic-version"] == "2023-06-01"
    assert seen["body"]["system"] == "SYS"
    assert seen["body"]["messages"] == [{"role": "user", "content": "USER"}]
    assert seen["body"]["model"] == "claude-opus-5-6"
    assert "max_tokens" in seen["body"]


def test_anthropic_refusal_raises():
    def handler(r):
        return httpx.Response(200, json={
            "stop_reason": "refusal",
            "stop_details": {"type": "refusal", "category": "cyber", "explanation": "nope"},
            "content": [],
        })
    client = AnthropicClient(api_key="sk-test", http_client=mock_client(handler))
    with pytest.raises(LLMError, match="refused"):
        client.complete("s", "u")


def test_anthropic_missing_key_raises(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    client = AnthropicClient(http_client=mock_client(lambda r: httpx.Response(200)))
    with pytest.raises(LLMError, match="No Anthropic API key"):
        client.complete("s", "u")


def test_anthropic_error_does_not_leak_key():
    def handler(r):
        return httpx.Response(401, text="unauthorized")
    client = AnthropicClient(api_key="sk-secret-value", http_client=mock_client(handler))
    with pytest.raises(LLMError) as ei:
        client.complete("s", "u")
    assert "sk-secret-value" not in str(ei.value)


def test_anthropic_reads_key_from_env(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-from-env")
    seen = {}

    def handler(request):
        seen["key"] = request.headers.get("x-api-key")
        return httpx.Response(200, json={"stop_reason": "end_turn",
                                         "content": [{"type": "text", "text": "ok"}]})

    client = AnthropicClient(http_client=mock_client(handler))
    assert client.complete("s", "u") == "ok"
    assert seen["key"] == "sk-from-env"
