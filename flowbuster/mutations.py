"""Mutators: the deliberate, controlled variations we apply to a captured flow.

A business-logic flaw is a *server* that fails to re-check something the client
did correctly. To find one we take a known-good captured flow and deviate from
it in one small way, then observe whether the server still lets the action
through. The four mutation kinds map to four classic business-logic questions:

    SKIP     — "Does the server enforce that step N must happen?"
               (omit a step: e.g. does checkout work if we never added an item?)
    REORDER  — "Does the server enforce the *order* of steps?"
               (e.g. check out before a coupon is applied/validated)
    REPLAY   — "Is this action idempotent / single-use as intended?"
               (e.g. apply a one-time coupon twice, submit checkout twice)
    TAMPER   — "Does the server re-validate client-supplied values?"
               (e.g. negative quantity, price=0, another user's id, isAdmin=true)

Architecture / Phase-2 seam
---------------------------
A :class:`Mutation` is **declarative data** describing one deviation, plus an
``apply()`` that returns a NEW mutated :class:`Flow` (the baseline is never
touched). A :class:`MutationStrategy` decides *which* mutations to try.

v0.1 ships :class:`RuleBasedStrategy` (deterministic, no network). A later phase
can add an ``LLMStrategy`` that asks a model to propose deviations and returns
the *same* ``Mutation`` objects — the replayer, analyzer and report are entirely
unaffected. That is the whole point of making mutations data, not code paths.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterator, Optional

from .flow import Flow, Step


class MutationKind(str, Enum):
    SKIP = "skip"
    REORDER = "reorder"
    REPLAY = "replay"
    TAMPER = "tamper"


@dataclass
class Mutation:
    """One declarative deviation from the baseline flow.

    Attributes
    ----------
    kind:
        Which of the four mutation families this is.
    description:
        Human sentence for the report, e.g.
        "Tamper step 2 (POST /api/BasketItems): quantity forced negative".
    params:
        Kind-specific parameters (see ``apply``).
    expected:
        What a *correctly enforcing* server should do, in words — used by the
        report to frame the finding ("server should reject with 4xx").
    """

    kind: MutationKind
    description: str
    params: dict[str, Any] = field(default_factory=dict)
    expected: str = ""

    # ---- application -----------------------------------------------------
    def apply(self, flow: Flow) -> Flow:
        """Return a NEW flow with this mutation applied. Baseline is untouched."""
        mutated = flow.copy()
        handler = {
            MutationKind.SKIP: self._apply_skip,
            MutationKind.REORDER: self._apply_reorder,
            MutationKind.REPLAY: self._apply_replay,
            MutationKind.TAMPER: self._apply_tamper,
        }[self.kind]
        handler(mutated)
        mutated.label = f"{flow.label}::{self.kind.value}"
        mutated.meta["mutation"] = self.description
        return mutated

    def _step_by_index(self, flow: Flow, index: int) -> Optional[Step]:
        for s in flow.steps:
            if s.index == index:
                return s
        return None

    def _apply_skip(self, flow: Flow) -> None:
        target = self.params["index"]
        flow.steps = [s for s in flow.steps if s.index != target]

    def _apply_reorder(self, flow: Flow) -> None:
        # params["order"] is a list of original indices in the desired order.
        order = self.params["order"]
        by_index = {s.index: s for s in flow.steps}
        flow.steps = [by_index[i] for i in order if i in by_index]

    def _apply_replay(self, flow: Flow) -> None:
        target = self.params["index"]
        times = self.params.get("times", 1)
        out: list[Step] = []
        for s in flow.steps:
            out.append(s)
            if s.index == target:
                for _ in range(times):
                    out.append(s.copy())  # duplicate keeps the same .index
        flow.steps = out

    def _apply_tamper(self, flow: Flow) -> None:
        step = self._step_by_index(flow, self.params["index"])
        if step is None or step.body is None:
            return
        path = self.params["path"].split(".")
        new_value = self.params["new_value"]
        try:
            decoded = json.loads(step.body)
        except (json.JSONDecodeError, TypeError):
            return
        # Only rewrite an existing leaf. A path that does not resolve is a safe
        # no-op — we never invent new keys (which would change the request shape
        # and could itself look like a finding). This matters most for the
        # Phase-2 LLM path, where a proposed path may not exist in this body.
        if _set_by_path(decoded, path, new_value):
            step.body = json.dumps(decoded)


# ---------------------------------------------------------------------------
# JSON path helpers for TAMPER
# ---------------------------------------------------------------------------

def _set_by_path(obj: Any, path: list[str], value: Any) -> bool:
    """Assign `value` at a dotted path inside a decoded-JSON structure.

    Returns True if an existing leaf was rewritten, False if the path does not
    resolve (in which case nothing is changed — we never create new keys).
    """
    cur = obj
    try:
        for key in path[:-1]:
            if isinstance(cur, list):
                cur = cur[int(key)]
            elif isinstance(cur, dict) and key in cur:
                cur = cur[key]
            else:
                return False
        last = path[-1]
        if isinstance(cur, list):
            idx = int(last)
            if 0 <= idx < len(cur):
                cur[idx] = value
                return True
            return False
        if isinstance(cur, dict) and last in cur:
            cur[last] = value
            return True
    except (ValueError, IndexError, KeyError, TypeError):
        return False
    return False


def _walk_json(obj: Any, prefix: tuple[str, ...] = ()) -> Iterator[tuple[str, str, Any]]:
    """Yield (dotted_path, key, value) for every scalar leaf in a JSON tree."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from _walk_json(v, prefix + (k,))
            else:
                yield ".".join(prefix + (k,)), k, v
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                yield from _walk_json(v, prefix + (str(i),))
            else:
                yield ".".join(prefix + (str(i),)), str(i), v


# Field-name patterns worth tampering, grouped by the probe they invite.
_PRICE_FIELDS = ("price", "amount", "total", "cost", "discount", "unitprice")
_QUANTITY_FIELDS = ("quantity", "qty", "count")
_ID_FIELDS = ("id", "userid", "user_id", "ownerid", "basketid", "productid", "bid", "uid")
_FLAG_FIELDS = ("isadmin", "admin", "role", "isdeluxe", "deluxe", "verified")


def _tamper_candidates(key: str, value: Any) -> list[tuple[Any, str]]:
    """Return [(new_value, human_label), ...] probes for one JSON leaf.

    `bool` is excluded from the numeric branches because in Python
    ``isinstance(True, int)`` is True and we do not want to treat a flag as a
    price/quantity.
    """
    lk = key.lower()
    out: list[tuple[Any, str]] = []
    is_number = isinstance(value, (int, float)) and not isinstance(value, bool)

    if is_number and any(f in lk for f in _PRICE_FIELDS):
        out.append((0, "price-like field forced to 0"))
        out.append((-abs(value) - 1 if value else -1, "price-like field forced negative"))
    if is_number and any(f in lk for f in _QUANTITY_FIELDS):
        out.append((-1, "quantity forced negative (refund/credit abuse)"))
        out.append((999999, "quantity forced absurdly high"))
    if isinstance(value, int) and not isinstance(value, bool) and any(f in lk for f in _ID_FIELDS):
        out.append((value + 1, "id incremented (IDOR: reach another object)"))
    if any(f == lk or f in lk for f in _FLAG_FIELDS):
        if isinstance(value, bool):
            out.append((True, f"boolean flag '{key}' forced true (privilege escalation)"))
        elif isinstance(value, str) and value.lower() in ("customer", "user", "false", "no"):
            out.append(("admin", f"role field '{key}' forced to 'admin'"))
    return out


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

class MutationStrategy(ABC):
    """Produces a list of Mutations to try against a flow. This is the seam a
    future LLMStrategy will also implement."""

    @abstractmethod
    def propose(self, flow: Flow) -> list[Mutation]:
        ...


class RuleBasedStrategy(MutationStrategy):
    """Deterministic v0.1 strategy: enumerate SKIP/REORDER/REPLAY/TAMPER probes.

    Flags let a caller focus a run (e.g. tamper-only).
    """

    def __init__(
        self,
        skip: bool = True,
        reorder: bool = True,
        replay: bool = True,
        tamper: bool = True,
    ) -> None:
        self.skip = skip
        self.reorder = reorder
        self.replay = replay
        self.tamper = tamper

    def propose(self, flow: Flow) -> list[Mutation]:
        out: list[Mutation] = []
        token_source = flow.token.source_index if flow.token else None
        if self.skip:
            out.extend(self._skips(flow, token_source))
        if self.reorder:
            out.extend(self._reorders(flow))
        if self.replay:
            out.extend(self._replays(flow))
        if self.tamper:
            out.extend(self._tampers(flow))
        return out

    def _skips(self, flow: Flow, token_source: Optional[int]) -> list[Mutation]:
        muts = []
        for s in flow.steps:
            # Skipping the login/token step just breaks auth for everything —
            # not an interesting business-logic signal, so leave it in.
            if s.index == token_source:
                continue
            muts.append(
                Mutation(
                    kind=MutationKind.SKIP,
                    description=f"Skip step {s.index} ({s.name})",
                    params={"index": s.index},
                    expected="Steps depending on this one should fail (4xx).",
                )
            )
        return muts

    def _reorders(self, flow: Flow) -> list[Mutation]:
        """Move each step one position earlier — the cheap, high-signal reorder
        (e.g. checkout before the coupon is applied)."""
        muts = []
        indices = [s.index for s in flow.steps]
        for pos in range(1, len(indices)):
            order = indices.copy()
            order[pos - 1], order[pos] = order[pos], order[pos - 1]
            moved_name = flow.steps[pos].name
            muts.append(
                Mutation(
                    kind=MutationKind.REORDER,
                    description=f"Run step {indices[pos]} ({moved_name}) before step {indices[pos-1]}",
                    params={"order": order},
                    expected="Server should enforce step ordering and reject the out-of-order request.",
                )
            )
        return muts

    def _replays(self, flow: Flow) -> list[Mutation]:
        """Duplicate state-changing (non-GET) steps once — catches non-idempotent
        actions such as reusing a single-use coupon."""
        muts = []
        for s in flow.steps:
            if s.method == "GET":
                continue
            muts.append(
                Mutation(
                    kind=MutationKind.REPLAY,
                    description=f"Replay step {s.index} ({s.name}) twice",
                    params={"index": s.index, "times": 1},
                    expected="Single-use / non-idempotent actions should reject the repeat.",
                )
            )
        return muts

    def _tampers(self, flow: Flow) -> list[Mutation]:
        muts = []
        for s in flow.steps:
            if not s.body:
                continue
            try:
                decoded = json.loads(s.body)
            except (json.JSONDecodeError, TypeError):
                continue
            for path, key, value in _walk_json(decoded):
                for new_value, label in _tamper_candidates(key, value):
                    muts.append(
                        Mutation(
                            kind=MutationKind.TAMPER,
                            description=(
                                f"Tamper step {s.index} ({s.name}): {label} "
                                f"[{path}={value!r}->{new_value!r}]"
                            ),
                            params={"index": s.index, "path": path, "new_value": new_value},
                            expected="Server should re-validate this value and reject the tampered request.",
                        )
                    )
        return muts
