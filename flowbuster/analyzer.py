"""Analyzer: decide whether a mutated run reveals a business-logic flaw.

The replayer gives us a baseline run (the captured flow, unchanged) and, for
each mutation, a mutated run. The analyzer compares them and emits
:class:`Finding` objects wherever the server *failed to enforce a rule it should
have*. The guiding principle:

    A mutation is a question. The baseline is the "correct" answer. A finding is
    raised when the server gives the SAME (successful) answer to a deviation it
    should have rejected.

Each mutation kind maps to one targeted check:

    TAMPER   -> did the server accept a value it should have re-validated?
                (plus: did a price/total drop, or did we reach another object?)
    SKIP     -> did a later state-changing step still succeed without its
                prerequisite?
    REORDER  -> did an out-of-order step still succeed?
    REPLAY   -> did a single-use / non-idempotent action succeed twice?

Design notes (interview-defence)
--------------------------------
* **Every finding carries its evidence** (baseline vs mutated status, body
  snippets, the field/value changed) and the mutation's own ``expected`` text,
  so a human can verify it. The analyzer never claims certainty it doesn't have
  — ``severity`` reflects how strong the signal is, and IDOR-style findings are
  explicitly marked "verify".
* **Rule-based and transparent.** No scoring black box: each finding names the
  rule that produced it. This is what makes the tool defensible and is the clean
  seam a future confirmation step (even an LLM one) could plug into.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional

from .mutations import Mutation, MutationKind
from .replayer import RunResult

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

_PRICE_KEYS = ("price", "total", "amount", "grandtotal", "subtotal", "cost")
_ID_HINTS = ("id", "userid", "user_id", "basketid", "productid", "ownerid", "bid", "uid")


@dataclass
class Finding:
    """One anomaly: the server did not enforce a rule under a mutation."""

    title: str
    severity: str                     # high | medium | low | info
    kind: str                         # mutation kind that triggered it
    rule: str                         # which heuristic fired
    detail: str                       # human explanation
    mutation: str                     # the mutation's description
    expected: str = ""                # what a correct server should have done
    evidence: dict[str, Any] = field(default_factory=dict)
    reproduce: Optional[dict[str, Any]] = None   # how to reproduce (rendered as curl)

    @property
    def sort_key(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 9)


def _repro(step, *, repeat: int = 1, note: str = "") -> dict[str, Any]:
    """Describe the single request to replay to reproduce a finding."""
    return {
        "method": step.method,
        "url": step.url,
        "body": step.request_body,
        "auth": step.authenticated,
        "repeat": repeat,
        "note": note,
    }


def _is_success(code: Optional[int]) -> bool:
    return code is not None and 200 <= code < 300


def _snippet(text: str, limit: int = 240) -> str:
    text = (text or "").replace("\n", " ")
    return text[:limit] + ("…" if len(text) > limit else "")


def _json_leaves(obj: Any, prefix: str = ""):
    """Yield (dotted_path, key, value) for scalar leaves of a JSON structure."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                yield from _json_leaves(v, path)
            else:
                yield path, k, v
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            path = f"{prefix}.{i}" if prefix else str(i)
            if isinstance(v, (dict, list)):
                yield from _json_leaves(v, path)
            else:
                yield path, str(i), v


def _price_map(body: str) -> dict[str, float]:
    """Map dotted-path -> numeric value for price-like fields in a JSON body."""
    out: dict[str, float] = {}
    try:
        decoded = json.loads(body)
    except (ValueError, TypeError):
        return out
    for path, key, value in _json_leaves(decoded):
        if (isinstance(value, (int, float)) and not isinstance(value, bool)
                and any(p in key.lower() for p in _PRICE_KEYS)):
            out[path] = float(value)
    return out


class Analyzer:
    """Compare a baseline run against mutated runs and surface findings."""

    def analyze(
        self,
        baseline: RunResult,
        mutated: RunResult,
        mutation: Mutation,
    ) -> list[Finding]:
        kind = mutation.kind
        if kind is MutationKind.TAMPER:
            return self._analyze_tamper(baseline, mutated, mutation)
        if kind is MutationKind.SKIP:
            return self._analyze_skip(baseline, mutated, mutation)
        if kind is MutationKind.REORDER:
            return self._analyze_reorder(baseline, mutated, mutation)
        if kind is MutationKind.REPLAY:
            return self._analyze_replay(baseline, mutated, mutation)
        return []

    def analyze_batch(
        self,
        baseline: RunResult,
        runs: list[tuple[Mutation, RunResult]],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for mutation, mutated in runs:
            findings.extend(self.analyze(baseline, mutated, mutation))
        findings.sort(key=lambda f: f.sort_key)
        return findings

    # ---- per-kind checks -------------------------------------------------
    def _analyze_tamper(self, baseline, mutated, mutation) -> list[Finding]:
        findings: list[Finding] = []
        idx = mutation.params.get("index")
        path = mutation.params.get("path", "")
        new_value = mutation.params.get("new_value")
        target = mutated.by_index(idx)
        base = baseline.by_index(idx)
        if target is None:
            return findings

        # (1) The tampered request was accepted (2xx).
        if _is_success(target.status):
            is_id = any(h in path.lower() for h in _ID_HINTS)
            is_state_changing = target.method != "GET"
            sev = "high" if (is_state_changing or is_id) else "medium"
            findings.append(Finding(
                title=f"Tampered value accepted at step {idx} ({target.name})",
                severity=sev,
                kind="tamper",
                rule="tamper-accepted",
                detail=(f"The server returned {target.status} after the field "
                        f"'{path}' was changed to {new_value!r}. A correctly "
                        f"enforcing server should re-validate this value server-side."),
                mutation=mutation.description,
                expected=mutation.expected,
                evidence={
                    "step": target.name, "path": path, "new_value": new_value,
                    "baseline_status": base.status if base else None,
                    "mutated_status": target.status,
                    "mutated_body": _snippet(target.body),
                },
                reproduce=_repro(target, note=(
                    "Authenticate, then send this single request. The server "
                    f"accepts the tampered field '{path}'.")),
            ))

        # (2) A price/total dropped somewhere after tampering.
        findings.extend(self._price_drop_findings(baseline, mutated, mutation))

        # (3) IDOR: id-like field tampered, accepted, and the response changed.
        if (any(h in path.lower() for h in _ID_HINTS)
                and _is_success(target.status) and base is not None
                and target.body and base.body and target.body != base.body):
            findings.append(Finding(
                title=f"Possible IDOR at step {idx} ({target.name}) — verify",
                severity="high",
                kind="tamper",
                rule="idor-suspected",
                detail=(f"Incrementing id-like field '{path}' returned {target.status} "
                        f"with a response body that differs from the baseline — the "
                        f"server may have returned another object's data. Confirm the "
                        f"returned object does not belong to the authenticated user."),
                mutation=mutation.description,
                expected="Server should scope the object to the authenticated user.",
                evidence={
                    "path": path, "new_value": new_value,
                    "baseline_body": _snippet(base.body),
                    "mutated_body": _snippet(target.body),
                },
                reproduce=_repro(target, note=(
                    f"Authenticate as one user, then send this request with id "
                    f"field '{path}' set to another object's id and compare the "
                    f"returned data.")),
            ))
        return findings

    def _price_drop_findings(self, baseline, mutated, mutation) -> list[Finding]:
        findings: list[Finding] = []
        for mstep in mutated.results:
            bstep = baseline.by_index(mstep.index)
            if bstep is None or not mstep.body or not bstep.body:
                continue
            base_prices = _price_map(bstep.body)
            mut_prices = _price_map(mstep.body)
            for path, mval in mut_prices.items():
                bval = base_prices.get(path)
                if bval is not None and mval < bval:
                    findings.append(Finding(
                        title=f"Price/total decreased at step {mstep.index} ({mstep.name})",
                        severity="high",
                        kind="tamper",
                        rule="price-dropped",
                        detail=(f"Field '{path}' fell from {bval} (baseline) to {mval} "
                                f"after mutation — the server honored a client-controlled "
                                f"price/total instead of recomputing it."),
                        mutation=mutation.description,
                        expected="Server should recompute prices/totals from trusted data.",
                        evidence={"path": path, "baseline_value": bval, "mutated_value": mval},
                        reproduce=_repro(mstep, note=(
                            "Replay the flow with the price/quantity tamper applied; "
                            f"this response reports '{path}' as {mval} instead of {bval}.")),
                    ))
        return findings

    def _analyze_skip(self, baseline, mutated, mutation) -> list[Finding]:
        findings: list[Finding] = []
        skipped = mutation.params.get("index")
        base_skipped = baseline.by_index(skipped)
        # Only a *state-changing* step is a plausible precondition; skipping a
        # read (GET) rarely means anything, and flagging it floods the report
        # with noise on a full browser capture.
        if base_skipped is None or base_skipped.method == "GET":
            return findings
        # A later state-changing step that still succeeds without its prerequisite.
        for mstep in mutated.results:
            if mstep.index <= skipped or mstep.method == "GET":
                continue
            bstep = baseline.by_index(mstep.index)
            if _is_success(mstep.status) and (bstep is None or _is_success(bstep.status)):
                # Medium, not high: we cannot prove a true data dependency without
                # a model of it, so this is a strong lead for a human to confirm.
                findings.append(Finding(
                    title=f"Step {skipped} not enforced as a prerequisite of step {mstep.index}",
                    severity="medium",
                    kind="skip",
                    rule="skip-not-enforced",
                    detail=(f"After omitting step {skipped} "
                            f"({base_skipped.name if base_skipped else '?'}), the later "
                            f"state-changing step {mstep.index} ({mstep.name}) still "
                            f"returned {mstep.status}. The server did not require the "
                            f"omitted step."),
                    mutation=mutation.description,
                    expected=mutation.expected,
                    evidence={
                        "skipped_step": base_skipped.name if base_skipped else None,
                        "downstream_step": mstep.name,
                        "mutated_status": mstep.status,
                        "mutated_body": _snippet(mstep.body),
                    },
                    reproduce=_repro(mstep, note=(
                        f"Authenticate, then issue this request WITHOUT first "
                        f"performing step {skipped} "
                        f"({base_skipped.name if base_skipped else '?'}).")),
                ))
                break  # one finding per skip is enough
        return findings

    def _analyze_reorder(self, baseline, mutated, mutation) -> list[Finding]:
        order = mutation.params.get("order", [])
        # Find the first inversion and flag the step that JUMPED AHEAD — the
        # higher-captured index now running before a lower one it originally
        # followed. If that step still succeeds, ordering isn't enforced.
        seen_max = -1
        early_idx = None            # index currently running ahead of its place
        for idx in order:
            if idx < seen_max:
                mstep = mutated.by_index(early_idx)
                # Reordering idempotent reads is low-signal; only a state-changing
                # step running out of order is interesting.
                if mstep and mstep.method != "GET" and _is_success(mstep.status):
                    return [Finding(
                        title=f"Out-of-order step {early_idx} ({mstep.name}) accepted",
                        severity="medium",
                        kind="reorder",
                        rule="reorder-not-enforced",
                        detail=(f"Step {early_idx} ({mstep.name}) ran before step {idx}, "
                                f"which it originally followed, yet the server returned "
                                f"{mstep.status}. Step ordering may not be enforced."),
                        mutation=mutation.description,
                        expected=mutation.expected,
                        evidence={"order": order, "step": mstep.name,
                                  "ran_before_step": idx,
                                  "mutated_status": mstep.status,
                                  "mutated_body": _snippet(mstep.body)},
                        reproduce=_repro(mstep, note=(
                            f"Authenticate, then send this request before step {idx}, "
                            f"which it originally followed.")),
                    )]
            if idx > seen_max:
                seen_max = idx
                early_idx = idx
        return []

    def _analyze_replay(self, baseline, mutated, mutation) -> list[Finding]:
        idx = mutation.params.get("index")
        occurrences = [r for r in mutated.results if r.index == idx]
        successes = [r for r in occurrences if _is_success(r.status)]
        if len(occurrences) >= 2 and len(successes) >= 2:
            first = occurrences[0]
            sev = "high" if first.method != "GET" else "low"
            return [Finding(
                title=f"Repeated action accepted at step {idx} ({first.name})",
                severity=sev,
                kind="replay",
                rule="replay-accepted",
                detail=(f"Step {idx} ({first.name}) was sent {len(occurrences)} times "
                        f"and succeeded {len(successes)} times "
                        f"(statuses: {[o.status for o in occurrences]}). A single-use or "
                        f"non-idempotent action should reject the repeat."),
                mutation=mutation.description,
                expected=mutation.expected,
                evidence={"statuses": [o.status for o in occurrences],
                          "mutated_body": _snippet(first.body)},
                reproduce=_repro(first, repeat=len(occurrences), note=(
                    f"Authenticate, then send this identical request "
                    f"{len(occurrences)} times; the repeat is accepted.")),
            )]
        return []
