"""Provider-agnostic LLM client layer (Phase 2, step 1 of 2).

This module is *only* the transport to a language model. It does not know what
FlowBuster asks the model or what the answer means — that is the planner's job
(built next). Keeping the two apart is the whole point: the planner depends on
the small :class:`LLMClient` interface, never on a specific provider.

    planner ──▶ LLMClient.complete(system, user) ──▶ str   (raw model text)
                   ▲                 ▲
          OllamaClient (default)   AnthropicClient (alternative)

Design decisions (interview-defence)
------------------------------------
* **One method, `complete(system, user) -> str`.** The planner sends a system
  prompt + a user prompt and gets back raw text (expected to be JSON). Parsing
  and validation live in the planner, so a flaky model can never reach the
  executor without passing a schema check.
* **Both clients use raw httpx, behind one interface.** The default provider is
  a *local* Ollama over its OpenAI-compatible endpoint, so there is no Anthropic
  SDK in the default path and no extra dependency. AnthropicClient is the
  drop-in alternative; swapping providers changes one constructor call.
* **No secrets in code.** AnthropicClient reads the API key from the environment
  (``ANTHROPIC_API_KEY``) unless one is passed explicitly.
* **Fail loud, fail typed.** Every transport/parse problem raises
  :class:`LLMError`, so the planner can decide whether to fall back to the
  rule-based engine rather than crash a run.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Any, Optional

import httpx


class LLMError(RuntimeError):
    """Any failure talking to a model: connection, bad status, refusal, or an
    empty/unparseable response. The planner catches this to fall back safely."""


class LLMClient(ABC):
    """The seam. A planner depends on this and nothing more."""

    @abstractmethod
    def complete(self, system: str, user: str) -> str:
        """Send a system + user prompt; return the model's raw text reply."""

    # Human label for reports ("ollama:qwen2.5-coder:7b", "anthropic:claude-...").
    @property
    @abstractmethod
    def name(self) -> str:
        ...


# ---------------------------------------------------------------------------
# Ollama — the default, local, OpenAI-compatible provider
# ---------------------------------------------------------------------------

class OllamaClient(LLMClient):
    """Talk to a local Ollama via its OpenAI-compatible chat endpoint.

    Ollama exposes ``POST {base_url}/v1/chat/completions`` with the same request
    and response shape as OpenAI's Chat Completions API, which is why a plain
    httpx POST is all we need. Default model is ``qwen2.5-coder:7b``.

    Parameters
    ----------
    model:
        Ollama model tag, e.g. ``qwen2.5-coder:7b`` (must be pulled locally).
    base_url:
        Where Ollama listens; default ``http://localhost:11434``.
    temperature:
        0.0 by default — we want the most deterministic proposals we can get.
    request_json:
        When True, ask the endpoint for a JSON object response
        (``response_format={"type": "json_object"}``). The planner still
        validates, so this is an optimisation, not a guarantee.
    http_client:
        Inject an ``httpx.Client`` (used by tests via a MockTransport). If
        None, one is created with a generous timeout — local models are slow.
    """

    def __init__(
        self,
        model: str = "qwen2.5-coder:7b",
        base_url: str = "http://localhost:11434",
        *,
        temperature: float = 0.0,
        request_json: bool = True,
        timeout: float = 120.0,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.temperature = temperature
        self.request_json = request_json
        self._client = http_client or httpx.Client(timeout=timeout)
        self._owns_client = http_client is None

    @property
    def name(self) -> str:
        return f"ollama:{self.model}"

    def complete(self, system: str, user: str) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": self.temperature,
            "stream": False,
        }
        if self.request_json:
            body["response_format"] = {"type": "json_object"}

        try:
            resp = self._client.post(f"{self.base_url}/v1/chat/completions", json=body)
        except httpx.RequestError as exc:
            raise LLMError(
                f"Could not reach Ollama at {self.base_url} "
                f"(is it running, and is '{self.model}' pulled?): {exc}"
            ) from exc

        if resp.status_code != 200:
            raise LLMError(f"Ollama returned HTTP {resp.status_code}: {resp.text[:300]}")

        try:
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected Ollama response shape: {exc}") from exc

        if not content or not content.strip():
            raise LLMError("Ollama returned an empty completion.")
        return content

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


# ---------------------------------------------------------------------------
# Anthropic — the alternative provider (Messages API, raw httpx)
# ---------------------------------------------------------------------------

class AnthropicClient(LLMClient):
    """Talk to the Anthropic Messages API directly over httpx.

    Request shape (``POST /v1/messages``): headers ``x-api-key`` and
    ``anthropic-version``; body ``{model, max_tokens, system, messages}`` with a
    single user message. The reply's ``content`` is a list of blocks; we join
    the text of every ``type == "text"`` block.

    ``stop_reason == "refusal"`` is handled explicitly — a safety decline comes
    back as HTTP 200, so we must check it rather than assume a body is present.

    The default model is ``claude-opus-5-6``. The API key is read from
    ``ANTHROPIC_API_KEY`` unless passed in; it is never logged.
    """

    API_VERSION = "2023-06-01"

    def __init__(
        self,
        model: str = "claude-opus-5-6",
        *,
        api_key: Optional[str] = None,
        base_url: str = "https://api.anthropic.com",
        max_tokens: int = 2048,
        timeout: float = 120.0,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.max_tokens = max_tokens
        self._api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        self._client = http_client or httpx.Client(timeout=timeout)
        self._owns_client = http_client is None

    @property
    def name(self) -> str:
        return f"anthropic:{self.model}"

    def complete(self, system: str, user: str) -> str:
        if not self._api_key:
            raise LLMError(
                "No Anthropic API key. Set ANTHROPIC_API_KEY or pass api_key=..."
            )
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": self.API_VERSION,
            "content-type": "application/json",
        }
        body = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }

        try:
            resp = self._client.post(
                f"{self.base_url}/v1/messages", headers=headers, json=body
            )
        except httpx.RequestError as exc:
            raise LLMError(f"Could not reach the Anthropic API: {exc}") from exc

        if resp.status_code != 200:
            # Deliberately do not echo headers (they carry the key).
            raise LLMError(f"Anthropic API returned HTTP {resp.status_code}: {resp.text[:300]}")

        try:
            data = resp.json()
        except ValueError as exc:
            raise LLMError(f"Anthropic API returned non-JSON: {exc}") from exc

        if data.get("stop_reason") == "refusal":
            detail = (data.get("stop_details") or {}).get("explanation", "")
            raise LLMError(f"Anthropic API refused the request. {detail}".strip())

        text = "".join(
            block.get("text", "")
            for block in data.get("content", [])
            if isinstance(block, dict) and block.get("type") == "text"
        )
        if not text.strip():
            raise LLMError("Anthropic API returned no text content.")
        return text

    def close(self) -> None:
        if self._owns_client:
            self._client.close()
