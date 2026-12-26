"""LLM planner (Phase 2, step 2 of 2): the model *proposes*, the engine *executes*.

This is the bridge between the provider-agnostic :class:`LLMClient` and the
existing rule-based mutation engine. The crucial boundary:

    the LLM only suggests *what* to try (as JSON);
    FlowBuster's own validated Mutation objects decide *how* it runs.

The model never touches httpx, never replays anything, and never sees a value we
haven't deliberately shown it. Its output is parsed, each proposal is validated
against the real flow, and only then is it turned into the same
:class:`Mutation` objects the rule-based strategy produces. Anything malformed
is rejected and recorded — a bad suggestion can slow nothing down and can never
reach the replayer.

Why this shape (interview-defence)
----------------------------------
* **LLMPlanner is a MutationStrategy.** It implements the very interface we
  designed in v0.1, so it drops in beside ``RuleBasedStrategy`` with no change
  to the replayer, analyzer, report or CLI. This is the payoff of making
  mutations data.
* **Trust boundary = validation.** Model output is untrusted. Every proposal is
  checked (known kind, in-range indices, resolvable shape) before it becomes a
  Mutation. Rejections are collected in ``last_errors`` for the report.
* **Secret-aware prompting.** The flow summary sent to the model redacts
  credential-like fields (password, token, secret, ...). The default provider
  is local Ollama, but AnthropicClient egresses to a third party — so we never
  hand either one the login password just to get a mutation idea.
* **Graceful degradation.** If the model is unreachable or returns garbage,
  ``propose`` returns ``[]`` and records why, so a caller can fall back to the
  rule-based strategy instead of failing the run.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from .flow import Flow
from .llm import LLMClient, LLMError
from .mutations import Mutation, MutationKind, MutationStrategy

# Field-name substrings whose *values* must never be sent to the model.
_SECRET_FIELDS = (
    "password", "passwd", "pass", "secret", "token", "authorization",
    "auth", "apikey", "api_key", "key", "ssn", "card", "cvv", "pin",
)
_REDACTED = "<redacted>"


SYSTEM_PROMPT = """\
You are a security-testing assistant for AUTHORIZED business-logic testing of a \
web application the user owns or is permitted to test (e.g. OWASP Juice Shop).

Given a captured HTTP flow, propose test variations that check whether the \
SERVER re-enforces its own rules (authentication, step ordering, pricing, \
quantity, object ownership). You only PROPOSE; a separate engine executes.

Return ONLY a JSON array (no prose, no code fences). Each element:
  {"kind": "skip",    "index": <int>, "description": "..."}
  {"kind": "reorder", "order": [<int>, ...], "description": "..."}
  {"kind": "replay",  "index": <int>, "times": <int>, "description": "..."}
  {"kind": "tamper",  "index": <int>, "path": "<dotted.json.path>", \
"new_value": <value>, "description": "..."}

Rules:
- Use only step indices that exist in the flow.
- For "reorder", "order" must be a permutation of all existing indices.
- For "tamper", "path" must address a field shown in that step's body.
- Prefer high-signal business-logic probes (price=0, negative quantity, \
another user's id, skipping an authorization step, reusing a one-time action).
Output at most {max_proposals} proposals."""


def _redact(obj: Any) -> Any:
    """Return a copy of a decoded-JSON body with secret-like values masked."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and any(s in k.lower() for s in _SECRET_FIELDS):
                out[k] = _REDACTED
            else:
                out[k] = _redact(v)
        return out
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


def summarize_flow(flow: Flow) -> str:
    """Build the JSON flow description shown to the model (secrets redacted).

    Bodies are parsed when they are JSON so the model sees field names/types and
    can target them; non-JSON bodies are described by length only.
    """
    steps = []
    for s in flow.steps:
        entry: dict[str, Any] = {"index": s.index, "method": s.method, "url": s.url}
        if s.body:
            try:
                entry["body"] = _redact(json.loads(s.body))
            except (json.JSONDecodeError, TypeError):
                entry["body_note"] = f"<non-json body, {len(s.body)} bytes>"
        steps.append(entry)
    summary = {
        "base_url": flow.base_url,
        "authenticated": flow.token is not None,
        "steps": steps,
    }
    return json.dumps(summary, indent=2)


def _extract_json_array(text: str) -> list:
    """Pull the first JSON array out of a model reply, tolerating code fences
    and surrounding prose. Raises ValueError if none parses."""
    # Fast path: the whole reply is the array.
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return parsed
    except ValueError:
        pass
    # Scan for the first balanced [ ... ].
    start = text.find("[")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        candidate = text[start:i + 1]
                        try:
                            parsed = json.loads(candidate)
                            if isinstance(parsed, list):
                                return parsed
                        except ValueError:
                            break  # try next '['
        start = text.find("[", start + 1)
    raise ValueError("no JSON array found in model reply")


class LLMPlanner(MutationStrategy):
    """A MutationStrategy whose proposals come from an LLM.

    Drop-in alongside RuleBasedStrategy. After ``propose`` you can read
    ``last_raw`` (the model's unparsed reply) and ``last_errors`` (rejected
    proposals, with reasons) for the report.
    """

    def __init__(self, client: LLMClient, max_proposals: int = 40) -> None:
        self.client = client
        self.max_proposals = max_proposals
        self.last_raw: str = ""
        self.last_errors: list[str] = []

    def propose(self, flow: Flow) -> list[Mutation]:
        self.last_raw = ""
        self.last_errors = []

        system = SYSTEM_PROMPT.replace("{max_proposals}", str(self.max_proposals))
        user = (
            "Here is the captured flow (secrets redacted). Propose test "
            "variations as a JSON array only:\n\n" + summarize_flow(flow)
        )
        try:
            self.last_raw = self.client.complete(system, user)
        except LLMError as exc:
            self.last_errors.append(f"LLM call failed: {exc}")
            return []

        try:
            proposals = _extract_json_array(self.last_raw)
        except ValueError as exc:
            self.last_errors.append(f"Could not parse model output: {exc}")
            return []

        valid_indices = {s.index for s in flow.steps}
        mutations: list[Mutation] = []
        for i, raw in enumerate(proposals[: self.max_proposals]):
            try:
                mutations.append(self._to_mutation(raw, valid_indices))
            except ValueError as exc:
                self.last_errors.append(f"proposal #{i}: {exc}")
        return mutations

    # ---- validation + mapping -------------------------------------------
    def _to_mutation(self, raw: Any, valid_indices: set[int]) -> Mutation:
        if not isinstance(raw, dict):
            raise ValueError("not a JSON object")
        kind_str = raw.get("kind")
        try:
            kind = MutationKind(kind_str)
        except ValueError:
            raise ValueError(f"unknown kind {kind_str!r}")

        desc = str(raw.get("description") or f"LLM-proposed {kind.value}")
        desc = f"[LLM] {desc}"

        if kind is MutationKind.SKIP:
            idx = self._check_index(raw.get("index"), valid_indices)
            return Mutation(kind, desc, {"index": idx},
                            expected="Steps depending on this one should fail (4xx).")

        if kind is MutationKind.REPLAY:
            idx = self._check_index(raw.get("index"), valid_indices)
            times = raw.get("times", 1)
            if not isinstance(times, int) or isinstance(times, bool) or times < 1:
                raise ValueError("'times' must be a positive integer")
            return Mutation(kind, desc, {"index": idx, "times": times},
                            expected="Single-use / non-idempotent actions should reject the repeat.")

        if kind is MutationKind.REORDER:
            order = raw.get("order")
            if (not isinstance(order, list)
                    or any(not isinstance(x, int) or isinstance(x, bool) for x in order)):
                raise ValueError("'order' must be a list of integers")
            if sorted(order) != sorted(valid_indices):
                raise ValueError("'order' must be a permutation of all step indices")
            return Mutation(kind, desc, {"order": list(order)},
                            expected="Server should enforce step ordering and reject the out-of-order request.")

        # TAMPER
        idx = self._check_index(raw.get("index"), valid_indices)
        path = raw.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError("'path' must be a non-empty string")
        if "new_value" not in raw:
            raise ValueError("missing 'new_value'")
        new_value = raw["new_value"]
        if not isinstance(new_value, (int, float, str, bool, type(None))):
            raise ValueError("'new_value' must be a JSON scalar")
        return Mutation(kind, desc, {"index": idx, "path": path, "new_value": new_value},
                        expected="Server should re-validate this value and reject the tampered request.")

    @staticmethod
    def _check_index(value: Any, valid_indices: set[int]) -> int:
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"'index' must be an integer, got {value!r}")
        if value not in valid_indices:
            raise ValueError(f"index {value} is not a step in the flow")
        return value
