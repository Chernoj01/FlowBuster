"""Unit tests for the CLI orchestration. No network: a MockTransport-backed
Replayer plays an auth-gated server, and a stub strategy injects mutations.
"""

import httpx
import pytest

from flowbuster.cli import build_parser, main, retarget, run_flow, _LLMWithFallback
from flowbuster.flow import Flow, Step, TokenBinding
from flowbuster.mutations import Mutation, MutationKind, MutationStrategy, RuleBasedStrategy
from flowbuster.replayer import Replayer


LIVE = "LIVE-TOKEN"
PH = "{{FLOWBUSTER_TOKEN}}"


def server():
    def handler(request):
        path = request.url.path
        if path == "/rest/user/login":
            return httpx.Response(200, json={"authentication": {"token": LIVE}})
        # basket/checkout accept anything (a deliberately weak server), so the
        # tamper mutation will be "accepted" -> a finding.
        return httpx.Response(200, json={"ok": True})
    return Replayer(http_client=httpx.Client(transport=httpx.MockTransport(handler)))


def flow():
    steps = [
        Step(index=0, method="POST", url="http://shop.test/rest/user/login",
             body='{"email":"a@b.co","password":"pw"}', mime_type="application/json"),
        Step(index=1, method="POST", url="http://shop.test/api/BasketItems",
             headers={"Authorization": f"Bearer {PH}"},
             body='{"quantity":1}', mime_type="application/json"),
    ]
    return Flow(steps=steps, base_url="http://shop.test", label="checkout",
                token=TokenBinding(source_index=0, json_path="authentication.token",
                                   consumer_indices=[1]))


class StubStrategy(MutationStrategy):
    def __init__(self, mutations):
        self._m = mutations
        self.last_errors = ["stub note"]
        self.strategy_name = "stub"

    def propose(self, f):
        return self._m


# ---- run_flow orchestration ----------------------------------------------

def test_run_flow_runs_baseline_plus_each_mutation_and_analyzes():
    tamper = Mutation(MutationKind.TAMPER, "qty -1",
                      {"index": 1, "path": "quantity", "new_value": -1},
                      expected="should reject")
    outcome = run_flow(flow(), StubStrategy([tamper]), server())

    assert outcome.mutations_run == 1
    assert outcome.baseline.token_obtained is True
    # weak server accepted the tampered value -> a tamper-accepted finding
    assert any(f.rule == "tamper-accepted" for f in outcome.findings)
    assert outcome.planner_notes == ["stub note"]
    assert outcome.strategy_name == "stub"


def test_run_flow_respects_max_mutations():
    muts = [Mutation(MutationKind.SKIP, f"skip {i}", {"index": 1}) for i in range(10)]
    outcome = run_flow(flow(), StubStrategy(muts), server(), max_mutations=3)
    assert outcome.mutations_run == 3


# ---- retarget -------------------------------------------------------------

def test_retarget_rewrites_host_but_keeps_paths():
    out = retarget(flow(), "http://127.0.0.1:3000")
    assert out.base_url == "http://127.0.0.1:3000"
    assert out.steps[1].url == "http://127.0.0.1:3000/api/BasketItems"
    # original flow untouched (copy semantics)
    assert flow().steps[1].url.startswith("http://shop.test")


# ---- LLM fallback ---------------------------------------------------------

def test_llm_fallback_uses_rule_based_when_planner_empty():
    class EmptyPlanner:
        class _C:
            name = "ollama:test"
        client = _C()
        last_errors = ["could not reach model"]

        def propose(self, f):
            return []

    strat = _LLMWithFallback(EmptyPlanner(), RuleBasedStrategy())
    muts = strat.propose(flow())
    assert len(muts) > 0                                  # rule-based kicked in
    assert strat.strategy_name == "rule-based (LLM fallback)"
    assert any("fell back" in n for n in strat.last_errors)


# ---- argparse / main ------------------------------------------------------

def test_dry_run_prints_plan_and_touches_no_network(capsys, tmp_path):
    har = tmp_path / "f.har"
    har.write_text(_SAMPLE_HAR, encoding="utf-8")
    rc = main(["run", str(har), "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Proposed mutations (no network):" in out


def test_run_missing_har_returns_1(capsys):
    rc = main(["run", "does_not_exist.har"])
    assert rc == 1
    assert "not found" in capsys.readouterr().err


def test_parser_requires_subcommand():
    with pytest.raises(SystemExit):
        build_parser().parse_args([])


# Minimal HAR for dry-run (one login + one basket POST).
_SAMPLE_HAR = """{
  "log": {"entries": [
    {"request": {"method": "POST", "url": "http://shop.test/rest/user/login",
      "headers": [{"name":"Content-Type","value":"application/json"}],
      "postData": {"mimeType":"application/json","text":"{\\"email\\":\\"a@b.co\\",\\"password\\":\\"pw\\"}"}},
     "response": {"status":200,"content":{"mimeType":"application/json",
      "text":"{\\"authentication\\":{\\"token\\":\\"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123\\"}}"}}},
    {"request": {"method": "POST", "url": "http://shop.test/api/BasketItems",
      "headers": [{"name":"Authorization","value":"Bearer ABCDEFGHIJKLMNOPQRSTUVWXYZ0123"}],
      "postData": {"mimeType":"application/json","text":"{\\"quantity\\":1}"}},
     "response": {"status":200,"content":{"mimeType":"application/json","text":"{}"}}}
  ]}
}"""
