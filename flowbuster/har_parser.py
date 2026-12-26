"""Parse a browser-exported HAR file into a :class:`~flowbuster.flow.Flow`.

What a HAR is
-------------
HAR ("HTTP Archive") is a JSON format every browser's DevTools can export. The
shape we care about::

    { "log": { "entries": [
        { "request":  { "method", "url", "headers":[{name,value}], "postData":{mimeType,text} },
          "response": { "status", "content":{text,mimeType}, "headers":[...] } },
        ...
    ] } }

What this module does
---------------------
1. Reads the entries in order and turns each request into a :class:`Step`.
2. Filters out noise (static assets, analytics, OPTIONS pre-flights) so the
   Flow is the *business* sequence, not every image the page loaded.
3. Detects the session/auth token: it scans response bodies for a token-like
   field, then checks which later requests carried that value in a header. The
   result is a :class:`TokenBinding` describing where the token is born and
   reused — see flow.py for why we rebind a live token at replay time rather
   than replaying the captured one.

Interview-defence notes
------------------------
* The parser is pure and side-effect-free: HAR in, Flow out. No network. That
  makes it trivially unit-testable (see tests/test_har_parser.py).
* Token detection is heuristic but conservative: it only binds a token it can
  see *both* produced in a response *and* consumed in a later request header.
  A false "no token found" is safe (flow replays unauthenticated); a false
  binding would be caught immediately because replay would 401.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from .flow import Flow, Step, TokenBinding

# ---------------------------------------------------------------------------
# Filtering: what counts as a "business" request worth replaying.
# ---------------------------------------------------------------------------

# Static asset / media extensions we never want to mutate or replay.
_STATIC_EXT = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".webp", ".avif", ".bmp", ".tiff", ".heic", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3", ".wav", ".m4a", ".ogg",
    ".pdf", ".html", ".htm", ".wasm",
)

# Response content-types that mark an entry as a static document / media asset,
# regardless of its URL. Catches the SPA shell and extension-less image routes.
_STATIC_MIME_PREFIXES = (
    "text/html", "text/css", "image/", "font/", "audio/", "video/",
    "application/javascript", "text/javascript", "application/wasm",
)

# Hostnames (substrings) that are analytics/telemetry, not the app under test.
_NOISE_HOSTS = (
    "google-analytics", "googletagmanager", "doubleclick", "sentry",
    "segment.io", "mixpanel", "hotjar", "facebook", "cdn.",
)

# Keys whose value looks like a bearer/session token in a JSON response.
_TOKEN_KEYS = ("token", "access_token", "accesstoken", "authtoken", "jwt", "id_token")


def _headers_to_dict(har_headers: Iterable[dict[str, str]]) -> dict[str, str]:
    """HAR stores headers as a list of {name,value}; collapse to a dict.

    Browsers emit pseudo-headers like ":authority" for HTTP/2 — we drop those,
    they are not real request headers and httpx sets them itself.
    """
    out: dict[str, str] = {}
    for h in har_headers or []:
        name = h.get("name", "")
        if not name or name.startswith(":"):
            continue
        out[name] = h.get("value", "")
    return out


def _request_body(request: dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
    """Return (body_text, mime_type) from a HAR request's postData."""
    post = request.get("postData")
    if not post:
        return None, None
    mime = post.get("mimeType")
    if "text" in post and post["text"] is not None:
        return post["text"], mime
    # Some exporters put form fields in `params` instead of `text`.
    params = post.get("params")
    if params:
        encoded = "&".join(
            f"{p.get('name','')}={p.get('value','')}" for p in params
        )
        return encoded, mime or "application/x-www-form-urlencoded"
    return None, mime


def _is_noise(url: str, method: str, resp_mime: Optional[str] = None) -> bool:
    """True if this entry is a static asset / telemetry / transport / pre-flight.

    Business-logic testing cares about the app's *data* requests, not the SPA
    shell, its images/fonts, websocket transport polling, or analytics beacons.
    We filter on method, host, URL extension, the websocket transport path, and
    — most robustly — the response content-type (so an extension-less image or
    HTML route is still dropped).
    """
    if method.upper() == "OPTIONS":
        return True
    split = urlsplit(url)
    host = split.netloc.lower()
    if any(n in host for n in _NOISE_HOSTS):
        return True
    path = split.path.lower()
    if path.endswith(_STATIC_EXT):
        return True
    if "/socket.io/" in path:          # websocket transport polling, not business
        return True
    if resp_mime:
        mime = resp_mime.split(";", 1)[0].strip().lower()
        if any(mime.startswith(p) for p in _STATIC_MIME_PREFIXES):
            return True
    return False


def _dig(obj: Any, path: list[str]) -> Any:
    """Follow a dotted path into nested dicts; return None if any hop misses."""
    cur = obj
    for key in path:
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return None
    return cur


def _find_token_in_json(obj: Any, _prefix: tuple[str, ...] = ()) -> Optional[tuple[str, str]]:
    """Depth-first search a decoded JSON body for a token-like field.

    Returns (dotted_json_path, token_value) for the first match, else None.
    Only accepts string values long enough to plausibly be a token, to avoid
    matching e.g. a CSRF nonce field that happens to be named "token" but is
    empty.
    """
    if isinstance(obj, dict):
        for key, val in obj.items():
            if (
                key.lower() in _TOKEN_KEYS
                and isinstance(val, str)
                and len(val) >= 20
            ):
                return ".".join(_prefix + (key,)), val
        # Recurse into nested objects (e.g. {"authentication": {"token": ...}}).
        for key, val in obj.items():
            found = _find_token_in_json(val, _prefix + (key,))
            if found:
                return found
    elif isinstance(obj, list):
        for i, val in enumerate(obj):
            found = _find_token_in_json(val, _prefix + (str(i),))
            if found:
                return found
    return None


def _detect_token(entries: list[dict[str, Any]], steps: list[Step]) -> Optional[TokenBinding]:
    """Find a token produced by one step's response and reused by later steps.

    `entries` and `steps` are index-aligned (same filtering applied). For each
    step we look at the paired HAR response body; the first token we find that
    *also* later appears in a request header becomes the binding.
    """
    for src_i, entry in enumerate(entries):
        resp = entry.get("response", {})
        content = resp.get("content", {})
        text = content.get("text")
        if not text:
            continue
        try:
            decoded = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            continue
        found = _find_token_in_json(decoded)
        if not found:
            continue
        json_path, token_value = found

        # Where is this token consumed? Scan later steps' headers for the value.
        header_name = "Authorization"
        scheme = "Bearer "
        consumers: list[int] = []
        for step in steps[src_i + 1:]:
            for hname, hval in step.headers.items():
                if token_value and token_value in hval:
                    header_name = hname
                    # Preserve any scheme prefix, e.g. "Bearer ".
                    prefix = hval.split(token_value, 1)[0]
                    scheme = prefix
                    consumers.append(step.index)
                    break

        if consumers:
            return TokenBinding(
                source_index=steps[src_i].index,
                json_path=json_path,
                header_name=header_name,
                scheme=scheme,
                consumer_indices=consumers,
            )
    return None


def _redact_token(flow: Flow, token_value: str) -> None:
    """Replace the captured token in consumer headers with the placeholder, so
    a stale credential never goes out on the wire during replay."""
    if not flow.token:
        return
    ph = flow.token.placeholder
    for step in flow.steps:
        for hname, hval in list(step.headers.items()):
            if token_value and token_value in hval:
                step.headers[hname] = hval.replace(token_value, ph)


def parse_har(path: str | Path, label: str = "") -> Flow:
    """Parse a HAR file at `path` into an ordered, filtered :class:`Flow`.

    Parameters
    ----------
    path:
        Path to the ``.har`` file exported from the browser.
    label:
        Optional human name for the flow; defaults to the file stem.
    """
    p = Path(path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    all_entries = raw.get("log", {}).get("entries", [])

    kept_entries: list[dict[str, Any]] = []
    steps: list[Step] = []
    idx = 0
    for entry in all_entries:
        req = entry.get("request", {})
        method = req.get("method", "GET")
        url = req.get("url", "")
        resp_mime = (entry.get("response", {}).get("content", {}) or {}).get("mimeType")
        if not url or _is_noise(url, method, resp_mime):
            continue
        body, mime = _request_body(req)
        steps.append(
            Step(
                index=idx,
                method=method,
                url=url,
                headers=_headers_to_dict(req.get("headers", [])),
                body=body,
                mime_type=mime,
            )
        )
        kept_entries.append(entry)
        idx += 1

    base_url = ""
    if steps:
        s = urlsplit(steps[0].url)
        base_url = f"{s.scheme}://{s.netloc}"

    flow = Flow(
        steps=steps,
        base_url=base_url,
        label=label or p.stem,
        meta={"source_har": str(p), "entries_total": len(all_entries), "steps_kept": len(steps)},
    )

    # Token detection + redaction of the captured credential.
    binding = _detect_token(kept_entries, steps)
    if binding:
        flow.token = binding
        # Re-find the captured value to redact it everywhere.
        src_entry = kept_entries[binding.source_index]
        text = src_entry.get("response", {}).get("content", {}).get("text", "")
        try:
            decoded = json.loads(text)
            token_value = _dig(decoded, binding.json_path.split("."))
            if isinstance(token_value, str):
                _redact_token(flow, token_value)
        except (json.JSONDecodeError, TypeError):
            pass

    return flow
