"""Unit tests for the LLM planner. No network: a FakeClient returns canned text.

These pin the trust boundary: valid proposals become applyable Mutations;
malformed ones are rejected and recorded; the flow summary sent to the model
has secrets redacted; and an LLM failure degrades to an empty list, not a crash.
"""

import json

from flowbuster.flow import Flow, Step, TokenBinding
from flowbuster.llm import LLMClient, LLMError
from flowbuster.mutations import MutationKind
from flowbuster.planner import LLMPlanner, summarize_flow, _extract_json_array


class FakeClient(LLMClient):
    """Returns a preset reply (or raises) and records the prompts it was sent."""

    def __init__(self, reply="[]", raise_exc=None):
        self.reply = reply
        self.raise_exc = raise_exc
        self.seen_system = None
        self.seen_user = None

    def complete(self, system, user):
        self.seen_system, self.seen_user = system, user
        if self.raise_exc:
            raise self.raise_exc
        return self.reply

    @property
    def name(self):
        return "fake:test"


def make_flow() -> Flow:
    steps = [
        Step(index=0, method="POST", url="https://shop.test/rest/user/login",
             body='{"email":"a@b.co","password":"hunter2"}', mime_type="application/json"),
        Step(index=1, method="POST", url="https://shop.test/api/BasketItems",
             body='{"ProductId":1,"BasketId":6,"quantity":1}', mime_type="application/json"),
        Step(index=2, method="POST", url="https://shop.test/rest/basket/6/checkout",
             body='{"couponData":null}', mime_type="application/json"),
    ]
    return Flow(steps=steps, base_url="https://shop.test", label="checkout",
                token=TokenBinding(source_index=0, json_path="authentication.token",
                                   consumer_indices=[1, 2]))


# ---- summary / redaction --------------------------------------------------

def test_summary_redacts_password_but_keeps_structure():
    summary = summarize_flow(make_flow())
    assert "hunter2" not in summary
    assert "<redacted>" in summary
    assert '"quantity": 1' in summary        # non-secret values stay
    assert '"authenticated": true' in summary


def test_planner_never_sends_secret_to_model():
    planner = LLMPlanner(FakeClient(reply="[]"))
    planner.propose(make_flow())
    assert "hunter2" not in planner.client.seen_user


# ---- JSON extraction ------------------------------------------------------

def test_extract_plain_array():
    assert _extract_json_array('[{"kind":"skip","index":1}]') == [{"kind": "skip", "index": 1}]


def test_extract_from_code_fence_with_prose():
    text = 'Here are my suggestions:\n```json\n[{"kind":"skip","index":1}]\n```\nDone.'
    assert _extract_json_array(text) == [{"kind": "skip", "index": 1}]


# ---- valid proposals become applyable mutations ---------------------------

def test_valid_proposals_map_to_mutations():
    reply = json.dumps([
        {"kind": "skip", "index": 1, "description": "skip add-to-basket"},
        {"kind": "tamper", "index": 1, "path": "quantity", "new_value": -5,
         "description": "negative qty"},
        {"kind": "reorder", "order": [0, 2, 1], "description": "checkout early"},
        {"kind": "replay", "index": 2, "times": 2, "description": "double checkout"},
    ])
    flow = make_flow()
    planner = LLMPlanner(FakeClient(reply=reply))
    muts = planner.propose(flow)

    assert [m.kind for m in muts] == [
        MutationKind.SKIP, MutationKind.TAMPER, MutationKind.REORDER, MutationKind.REPLAY,
    ]
    assert planner.last_errors == []
    assert all(m.description.startswith("[LLM]") for m in muts)
    # every mutation actually applies against the real flow
    for m in muts:
        m.apply(flow)
    # tamper really changed the value on the copy
    tampered = muts[1].apply(flow)
    assert json.loads(tampered.steps[1].body)["quantity"] == -5


# ---- malformed proposals are rejected, good ones survive ------------------

def test_invalid_proposals_are_rejected_and_recorded():
    reply = json.dumps([
        {"kind": "teleport", "index": 1},               # unknown kind
        {"kind": "skip", "index": 99},                  # index out of range
        {"kind": "reorder", "order": [0, 1]},           # not a full permutation
        {"kind": "tamper", "index": 1, "path": "quantity"},   # missing new_value
        {"kind": "skip", "index": 2, "description": "ok"},    # the one good one
    ])
    planner = LLMPlanner(FakeClient(reply=reply))
    muts = planner.propose(make_flow())

    assert len(muts) == 1
    assert muts[0].kind is MutationKind.SKIP and muts[0].params["index"] == 2
    assert len(planner.last_errors) == 4


# ---- graceful degradation -------------------------------------------------

def test_llm_failure_returns_empty_and_records_error():
    planner = LLMPlanner(FakeClient(raise_exc=LLMError("connection refused")))
    muts = planner.propose(make_flow())
    assert muts == []
    assert any("LLM call failed" in e for e in planner.last_errors)


def test_unparseable_output_returns_empty_and_records_error():
    planner = LLMPlanner(FakeClient(reply="I cannot help with that."))
    muts = planner.propose(make_flow())
    assert muts == []
    assert any("parse" in e.lower() for e in planner.last_errors)


def test_max_proposals_is_capped():
    reply = json.dumps([{"kind": "skip", "index": 1} for _ in range(100)])
    planner = LLMPlanner(FakeClient(reply=reply), max_proposals=5)
    muts = planner.propose(make_flow())
    assert len(muts) == 5


def test_planner_is_a_mutation_strategy():
    from flowbuster.mutations import MutationStrategy
    assert isinstance(LLMPlanner(FakeClient()), MutationStrategy)
