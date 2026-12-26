"""Unit tests for the mutation engine. Pure, fast, no network.

They pin two things: (1) each mutation kind transforms a flow correctly and
leaves the baseline untouched, and (2) the RuleBasedStrategy proposes the right
probes for a small checkout-like flow.
"""

import json

from flowbuster.flow import Flow, Step, TokenBinding
from flowbuster.mutations import (
    Mutation,
    MutationKind,
    RuleBasedStrategy,
)


def make_flow() -> Flow:
    steps = [
        Step(index=0, method="POST", url="https://shop.test/rest/user/login",
             body='{"email":"a@b.co","password":"pw"}', mime_type="application/json"),
        Step(index=1, method="POST", url="https://shop.test/api/BasketItems",
             body='{"ProductId":1,"BasketId":6,"quantity":1}', mime_type="application/json"),
        Step(index=2, method="GET", url="https://shop.test/rest/basket/6"),
        Step(index=3, method="POST", url="https://shop.test/rest/basket/6/checkout",
             body='{"couponData":null}', mime_type="application/json"),
    ]
    return Flow(steps=steps, base_url="https://shop.test", label="checkout",
                token=TokenBinding(source_index=0, json_path="authentication.token",
                                   consumer_indices=[1, 2, 3]))


# ---- individual mutation application --------------------------------------

def test_skip_removes_only_target_and_preserves_baseline():
    flow = make_flow()
    m = Mutation(MutationKind.SKIP, "skip 2", {"index": 2})
    out = m.apply(flow)
    assert [s.index for s in out.steps] == [0, 1, 3]
    # baseline untouched
    assert [s.index for s in flow.steps] == [0, 1, 2, 3]


def test_reorder_applies_requested_order():
    flow = make_flow()
    m = Mutation(MutationKind.REORDER, "checkout first", {"order": [0, 3, 1, 2]})
    out = m.apply(flow)
    assert [s.index for s in out.steps] == [0, 3, 1, 2]
    assert [s.index for s in flow.steps] == [0, 1, 2, 3]


def test_replay_duplicates_target_in_place():
    flow = make_flow()
    m = Mutation(MutationKind.REPLAY, "replay checkout", {"index": 3, "times": 1})
    out = m.apply(flow)
    assert [s.index for s in out.steps] == [0, 1, 2, 3, 3]


def test_tamper_edits_json_body_only_on_the_copy():
    flow = make_flow()
    m = Mutation(MutationKind.TAMPER, "qty -1", {"index": 1, "path": "quantity", "new_value": -1})
    out = m.apply(flow)
    assert json.loads(out.steps[1].body)["quantity"] == -1
    assert json.loads(flow.steps[1].body)["quantity"] == 1  # baseline untouched


def test_tamper_on_missing_field_is_noop():
    """A path that does not resolve must leave the body byte-for-byte unchanged
    (no new key invented, no crash) — important for LLM-proposed mutations."""
    flow = make_flow()
    original = flow.steps[1].body
    m = Mutation(MutationKind.TAMPER, "no such path",
                 {"index": 1, "path": "nope.deeper", "new_value": 9})
    out = m.apply(flow)
    assert out.steps[1].body == original
    assert "nope" not in out.steps[1].body


# ---- strategy proposals ---------------------------------------------------

def test_strategy_skips_everything_except_token_source():
    flow = make_flow()
    skips = RuleBasedStrategy(skip=True, reorder=False, replay=False, tamper=False).propose(flow)
    skipped_indices = sorted(m.params["index"] for m in skips)
    assert skipped_indices == [1, 2, 3]  # step 0 (login/token source) preserved


def test_strategy_replays_only_non_get():
    flow = make_flow()
    replays = RuleBasedStrategy(skip=False, reorder=False, replay=True, tamper=False).propose(flow)
    assert sorted(m.params["index"] for m in replays) == [0, 1, 3]  # not the GET at 2


def test_strategy_tampers_quantity_and_ids():
    flow = make_flow()
    tampers = RuleBasedStrategy(skip=False, reorder=False, replay=False, tamper=True).propose(flow)
    descs = " ".join(m.description for m in tampers)
    assert "quantity forced negative" in descs
    assert "IDOR" in descs            # ProductId / BasketId incremented
    # every tamper targets a real, applyable path
    for m in tampers:
        m.apply(flow)  # must not raise


def test_strategy_reorder_count_matches_adjacent_swaps():
    flow = make_flow()
    reorders = RuleBasedStrategy(skip=False, reorder=True, replay=False, tamper=False).propose(flow)
    assert len(reorders) == len(flow.steps) - 1  # 3 adjacent swaps for 4 steps
