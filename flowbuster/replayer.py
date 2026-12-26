"""Replay a (possibly mutated) Flow against the live target and capture results.

This is the first module that touches the network. It walks a flow's steps in
order with httpx and records, per step, the status code and response body — the
raw material the analyzer diffs against the baseline.

The one subtle job: live token rebinding
-----------------------------------------
The parser redacted the captured (stale) token and left a placeholder, recording
a :class:`TokenBinding` that says *where the token is born* (a step's response,
at a JSON path) and *which steps consume it* (in a header). At replay time we:

  1. run the source step and read a FRESH token out of its real response;
  2. inject that live token into each consumer step's header as we reach it.

So every run authenticates with a token the server just issued — never a stale
one. Because binding is keyed by the stable step ``index``, this still works
after a mutation reorders or drops steps: if a consumer runs *before* the source
(a reorder probe), there is no token yet, so we send it unauthenticated and let
the server's response tell us whether it should have refused.

Other fidelity choices (interview-defence)
------------------------------------------
* **Cookies via the client jar.** We strip the captured ``Cookie`` header and
  let one ``httpx.Client`` carry cookies across the flow from ``Set-Cookie``
  responses — that mirrors a real session (CSRF/session cookies) without
  replaying stale ones.
* **Auto-managed headers stripped.** ``content-length``/``host``/``connection``/
  ``transfer-encoding`` are removed so httpx recomputes them — essential after a
  TAMPER changes the body length.
* **One step's failure doesn't abort the run.** A network error on a step is
  recorded and the flow continues, so the analyzer still sees the rest.
* **Bodies are capped** (default 200 KB) to bound memory, with a truncation flag.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx

from .flow import Flow

# Headers httpx must own; replaying captured values breaks correctness.
_AUTO_HEADERS = {"content-length", "host", "connection", "transfer-encoding",
                 "cookie", "accept-encoding"}


@dataclass
class StepResult:
    index: int
    name: str
    method: str
    url: str
    status: Optional[int] = None
    body: str = ""
    body_truncated: bool = False
    elapsed_ms: float = 0.0
    authenticated: bool = False          # was a live token injected into this step?
    request_body: Optional[str] = None   # the body actually sent (for reproduction)
    error: Optional[str] = None          # transport failure, if any

    @property
    def ok_sent(self) -> bool:
        return self.error is None


@dataclass
class RunResult:
    label: str
    base_url: str
    results: list[StepResult] = field(default_factory=list)
    token_obtained: bool = False         # did we capture a live token this run?
    meta: dict[str, Any] = field(default_factory=dict)

    def by_index(self, index: int) -> Optional[StepResult]:
        for r in self.results:
            if r.index == index:
                return r
        return None


def _dig(obj: Any, path: list[str]) -> Any:
    """Follow a dotted path into decoded JSON; None if any hop misses."""
    cur = obj
    for key in path:
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        elif isinstance(cur, list) and key.isdigit() and int(key) < len(cur):
            cur = cur[int(key)]
        else:
            return None
    return cur


class Replayer:
    """Replays a Flow and returns a RunResult.

    Parameters
    ----------
    timeout, verify:
        Passed to the httpx client (verify=False allows self-signed test TLS).
    max_body_chars:
        Response bodies longer than this are truncated (flagged per step).
    http_client:
        Inject an ``httpx.Client`` (tests pass a MockTransport-backed one). If
        None, a client with a cookie jar and redirect-following is created and
        closed at the end of ``run``.
    """

    def __init__(
        self,
        *,
        timeout: float = 30.0,
        verify: bool = True,
        max_body_chars: int = 200_000,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.timeout = timeout
        self.verify = verify
        self.max_body_chars = max_body_chars
        self._injected_client = http_client

    def run(self, flow: Flow) -> RunResult:
        client = self._injected_client or httpx.Client(
            timeout=self.timeout, verify=self.verify, follow_redirects=True
        )
        owns_client = self._injected_client is None
        run = RunResult(label=flow.label, base_url=flow.base_url,
                        meta=dict(flow.meta))
        live_token: Optional[str] = None
        token = flow.token

        try:
            for step in flow.steps:
                headers, authed = self._prepare_headers(step, flow, live_token)
                sr = self._send(client, step, headers)
                sr.authenticated = authed
                run.results.append(sr)

                # If this step is the token source and it succeeded, grab a
                # fresh token for the steps that follow.
                if (token and step.index == token.source_index
                        and sr.status == 200 and not sr.error):
                    extracted = self._extract_token(sr.body, token.json_path)
                    if extracted:
                        live_token = extracted
                        run.token_obtained = True
        finally:
            if owns_client:
                client.close()
        return run

    # ---- helpers ---------------------------------------------------------
    def _prepare_headers(self, step, flow: Flow, live_token: Optional[str]):
        """Copy the step's headers, strip auto-managed ones, and rebind the
        token. Returns (headers, authenticated)."""
        token = flow.token
        headers = {k: v for k, v in step.headers.items()
                   if k.lower() not in _AUTO_HEADERS}
        authed = False

        if token and step.index in token.consumer_indices:
            ph = token.placeholder
            if live_token:
                replaced = False
                for k, v in list(headers.items()):
                    if ph in v:
                        headers[k] = v.replace(ph, live_token)
                        replaced = True
                if not replaced:
                    headers[token.header_name] = f"{token.scheme}{live_token}"
                authed = True
            else:
                # No live token yet (e.g. source step reordered later/skipped):
                # drop any placeholder header so we never send a bogus credential.
                for k, v in list(headers.items()):
                    if ph in v:
                        del headers[k]
        return headers, authed

    def _send(self, client: httpx.Client, step, headers: dict[str, str]) -> StepResult:
        sr = StepResult(index=step.index, name=step.name,
                        method=step.method, url=step.url,
                        request_body=step.body)
        start = time.perf_counter()
        try:
            resp = client.request(
                step.method, step.url, headers=headers,
                content=step.body.encode("utf-8") if step.body is not None else None,
            )
            sr.elapsed_ms = (time.perf_counter() - start) * 1000
            sr.status = resp.status_code
            text = resp.text or ""
            if len(text) > self.max_body_chars:
                sr.body = text[: self.max_body_chars]
                sr.body_truncated = True
            else:
                sr.body = text
        except httpx.RequestError as exc:
            sr.elapsed_ms = (time.perf_counter() - start) * 1000
            sr.error = f"{type(exc).__name__}: {exc}"
        return sr

    @staticmethod
    def _extract_token(body: str, json_path: str) -> Optional[str]:
        try:
            decoded = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return None
        value = _dig(decoded, json_path.split("."))
        return value if isinstance(value, str) and value else None
