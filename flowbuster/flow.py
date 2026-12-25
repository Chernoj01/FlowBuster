"""Core data model: a Flow is an ordered sequence of Steps.

Everything else in FlowBuster is built around these two dataclasses:

    HAR file ──har_parser──▶ Flow ──mutations──▶ Flow' ──replayer──▶ results
                                            │
                                            └─ analyzer compares results vs baseline

Design notes for interview defence
----------------------------------
* `Step` is a plain, immutable-ish record of one HTTP request. It deliberately
  knows nothing about httpx or HAR — it is a neutral in-memory representation,
  so the parser, the mutators and the replayer can all be swapped independently.
* A `Flow` carries an ordered list of steps plus a small amount of metadata.
  Mutators never edit a Flow in place; they return a *new* Flow (see
  `Flow.copy`). That keeps the baseline run pristine and makes every mutated
  run reproducible — important when you later want to explain *why* a finding
  fired.
* Token propagation (the auth/session token captured from one response and
  injected into later requests) is handled by the parser/replayer, not stored
  on the Step, so a Step stays a faithful record of what the browser sent.
"""

from __future__ import annotations

import copy as _copy
from dataclasses import dataclass, field, replace
from typing import Any, Optional


@dataclass
class Step:
    """One HTTP request captured from the HAR, plus where it sat in the flow.

    Attributes
    ----------
    index:
        0-based position in the original captured flow. Preserved across
        mutations so a reordered/omitted step can still be traced back to the
        request the browser actually sent.
    method:
        HTTP verb, upper-case (GET, POST, ...).
    url:
        Absolute request URL, including query string.
    headers:
        Request headers as an ordered dict. Header *names* keep their original
        casing for fidelity; lookups elsewhere are case-insensitive.
    body:
        Raw request body as text, or ``None`` for bodies-less requests. We keep
        it as text (not parsed) so the Step stays a faithful record; mutators
        that need to edit JSON parse it on demand and re-serialise.
    mime_type:
        Content-Type of the request body, if the HAR recorded one. Lets a
        mutator know whether `body` is JSON, form-encoded, etc.
    name:
        Human-friendly label for reports, e.g. "POST /rest/basket/6/checkout".
    """

    index: int
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    mime_type: Optional[str] = None
    name: str = ""

    def __post_init__(self) -> None:
        self.method = self.method.upper()
        if not self.name:
            # Compact label: "POST /rest/basket/6/checkout"
            path = self.url.split("://", 1)[-1]
            path = path[path.find("/"):] if "/" in path else path
            path = path.split("?", 1)[0]
            self.name = f"{self.method} {path}"

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """Case-insensitive header lookup."""
        lower = name.lower()
        for k, v in self.headers.items():
            if k.lower() == lower:
                return v
        return default

    def copy(self) -> "Step":
        """Deep-ish copy so a mutator can edit headers/body without touching
        the original. Dataclass `replace` + fresh dict/str is enough because
        all fields are immutable or shallow containers of str."""
        return replace(self, headers=dict(self.headers))


@dataclass
class TokenBinding:
    """Describes a session/auth token that flows between steps.

    The parser discovers, from the captured HAR, that some step's *response*
    contained a token which later steps sent back in a request header. Rather
    than replay the captured (likely-expired) token, the replayer uses this
    binding to re-capture a *live* token from the source step's real response
    and inject it into every consuming step.

    Attributes
    ----------
    source_index:
        Index of the step whose response first produced the token.
    json_path:
        Dotted path into the source response JSON, e.g. "authentication.token".
    header_name:
        Request header the token is carried in, e.g. "Authorization".
    scheme:
        Prefix on the header value, e.g. "Bearer " (empty if none).
    consumer_indices:
        Steps that sent the token (where we inject the live value at replay).
    placeholder:
        Marker string left in the stored request headers in place of the
        captured token, so nothing stale leaks into a replay.
    """

    source_index: int
    json_path: str
    header_name: str = "Authorization"
    scheme: str = "Bearer "
    consumer_indices: list[int] = field(default_factory=list)
    placeholder: str = "{{FLOWBUSTER_TOKEN}}"


@dataclass
class Flow:
    """An ordered sequence of Steps, plus metadata about the capture.

    Attributes
    ----------
    steps:
        The requests, in the order they should be replayed.
    base_url:
        Scheme+host of the target (derived from the first step). Handy for
        reports and for sanity-checking that every step targets one app.
    label:
        Human name for the flow, e.g. "juice-shop checkout".
    token:
        The discovered session-token binding, or ``None`` if the flow is
        unauthenticated / no token was detected.
    meta:
        Free-form bag for provenance (source HAR path, capture date, ...).
    """

    steps: list[Step] = field(default_factory=list)
    base_url: str = ""
    label: str = ""
    token: Optional[TokenBinding] = None
    meta: dict[str, Any] = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.steps)

    def __iter__(self):
        return iter(self.steps)

    def copy(self) -> "Flow":
        """Return an independent copy. Mutators build on this so the baseline
        flow is never disturbed."""
        return Flow(
            steps=[s.copy() for s in self.steps],
            base_url=self.base_url,
            label=self.label,
            token=_copy.deepcopy(self.token),
            meta=_copy.deepcopy(self.meta),
        )

    def describe(self) -> str:
        lines = [f"Flow: {self.label or '(unnamed)'}  base={self.base_url}  steps={len(self)}"]
        for s in self.steps:
            body_note = ""
            if s.body:
                preview = s.body.replace("\n", " ")[:60]
                body_note = f"  body={preview!r}"
            lines.append(f"  [{s.index}] {s.name}{body_note}")
        return "\n".join(lines)
