"""Command-line entry point: ``flowbuster run flow.har``.

Ties the whole pipeline together:

    parse HAR -> build Flow -> propose mutations -> replay baseline + each
    mutated flow -> analyze vs baseline -> write a Markdown findings report.

The orchestration lives in :func:`run_flow`, which takes an injectable
``Replayer`` and ``MutationStrategy`` so it can be unit-tested with a mock
transport and a stub strategy — no network. The ``main``/argparse layer only
parses arguments, constructs the real objects, and writes the report.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from .analyzer import Analyzer, Finding
from .flow import Flow
from .har_parser import parse_har
from .llm import AnthropicClient, OllamaClient
from .mutations import Mutation, MutationStrategy, RuleBasedStrategy
from .planner import LLMPlanner
from .replayer import Replayer, RunResult
from .report import build_report, write_report

_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class RunOutcome:
    baseline: RunResult
    findings: list[Finding]
    mutations_run: int
    planner_notes: list[str] = field(default_factory=list)
    strategy_name: str = "rule-based"


def retarget(flow: Flow, target: str) -> Flow:
    """Rewrite every step's scheme+host to point at `target`.

    A HAR captured from ``https://shop.example`` can thus be replayed against a
    local ``http://127.0.0.1:3000`` instance without re-capturing. Paths, query
    strings, headers and bodies are untouched.
    """
    t = urlsplit(target)
    out = flow.copy()
    for step in out.steps:
        parts = urlsplit(step.url)
        step.url = urlunsplit((t.scheme, t.netloc, parts.path, parts.query, parts.fragment))
    out.base_url = f"{t.scheme}://{t.netloc}"
    return out


def run_flow(
    flow: Flow,
    strategy: MutationStrategy,
    replayer: Replayer,
    *,
    max_mutations: Optional[int] = None,
) -> RunOutcome:
    """Execute the pipeline for one flow. No argparse, no file I/O."""
    mutations = strategy.propose(flow)
    if max_mutations is not None:
        mutations = mutations[:max_mutations]

    baseline = replayer.run(flow)

    analyzer = Analyzer()
    runs: list[tuple[Mutation, RunResult]] = []
    for mutation in mutations:
        mutated = mutation.apply(flow)
        runs.append((mutation, replayer.run(mutated)))
    findings = analyzer.analyze_batch(baseline, runs)

    notes = list(getattr(strategy, "last_errors", []) or [])
    name = getattr(strategy, "strategy_name", None) or type(strategy).__name__
    return RunOutcome(
        baseline=baseline,
        findings=findings,
        mutations_run=len(mutations),
        planner_notes=notes,
        strategy_name=name,
    )


class _LLMWithFallback(MutationStrategy):
    """Try the LLM planner; if it yields nothing (unreachable/garbage), fall
    back to the rule-based strategy so a run never silently does nothing."""

    def __init__(self, planner: LLMPlanner, fallback: RuleBasedStrategy) -> None:
        self.planner = planner
        self.fallback = fallback
        self.last_errors: list[str] = []
        self.strategy_name = f"llm ({planner.client.name})"

    def propose(self, flow: Flow) -> list[Mutation]:
        mutations = self.planner.propose(flow)
        self.last_errors = list(self.planner.last_errors)
        if not mutations:
            self.last_errors.append(
                "LLM produced no usable proposals; fell back to the rule-based strategy."
            )
            self.strategy_name = "rule-based (LLM fallback)"
            return self.fallback.propose(flow)
        return mutations


def _build_strategy(args) -> MutationStrategy:
    kinds = {k.strip() for k in args.mutations.split(",")} if args.mutations else None
    rule_based = RuleBasedStrategy(
        skip=kinds is None or "skip" in kinds,
        reorder=kinds is None or "reorder" in kinds,
        replay=kinds is None or "replay" in kinds,
        tamper=kinds is None or "tamper" in kinds,
    )
    if not args.llm:
        return rule_based

    if args.llm_provider == "anthropic":
        client = AnthropicClient(model=args.llm_model or "claude-opus-5-6")
    else:
        client = OllamaClient(
            model=args.llm_model or "qwen2.5-coder:7b",
            base_url=args.ollama_url,
        )
    planner = LLMPlanner(client, max_proposals=args.max_mutations or 40)
    return _LLMWithFallback(planner, rule_based)


def _cmd_run(args) -> int:
    har_path = Path(args.har)
    if not har_path.exists():
        print(f"error: HAR file not found: {har_path}", file=sys.stderr)
        return 1

    flow = parse_har(har_path, label=args.label or har_path.stem)
    if args.target:
        flow = retarget(flow, args.target)

    if not flow.steps:
        print("error: no replayable steps found in HAR (all filtered as noise?)",
              file=sys.stderr)
        return 1

    strategy = _build_strategy(args)

    if args.dry_run:
        print(flow.describe())
        print("\nProposed mutations (no network):")
        for m in strategy.propose(flow):
            print(f"  - [{m.kind.value}] {m.description}")
        return 0

    replayer = Replayer(timeout=args.timeout, verify=not args.insecure)
    outcome = run_flow(flow, strategy, replayer, max_mutations=args.max_mutations)

    report_md = build_report(
        outcome.findings,
        base_url=flow.base_url,
        flow_label=flow.label,
        total_mutations=outcome.mutations_run,
        strategy_name=outcome.strategy_name,
        baseline=outcome.baseline,
        planner_notes=outcome.planner_notes,
    )
    out_path = write_report(args.out, report_md)

    # Console summary
    counts: dict[str, int] = {}
    for f in outcome.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print(f"Flow: {flow.label}  target: {flow.base_url}")
    print(f"Strategy: {outcome.strategy_name}  mutations run: {outcome.mutations_run}")
    print(f"Findings: {len(outcome.findings)} "
          f"(high={counts.get('high',0)} medium={counts.get('medium',0)} "
          f"low={counts.get('low',0)} info={counts.get('info',0)})")
    print(f"Report written to: {out_path}")

    # Optional CI gate
    if args.fail_on != "none":
        threshold = _SEVERITY_RANK[args.fail_on]
        if any(_SEVERITY_RANK.get(f.severity, 9) <= threshold for f in outcome.findings):
            return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="flowbuster",
        description="Business-logic flaw detection by HAR replay with mutations "
                    "(authorized testing only).",
    )
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Replay a HAR with mutations and write a report.")
    run.add_argument("har", help="Path to a browser-exported .har file.")
    run.add_argument("--out", default="reports/findings.md", help="Report output path.")
    run.add_argument("--target", default=None,
                     help="Rewrite every step to this base URL, e.g. http://127.0.0.1:3000")
    run.add_argument("--label", default=None, help="Human label for the flow.")
    run.add_argument("--mutations", default=None,
                     help="Comma list to restrict kinds: skip,reorder,replay,tamper.")
    run.add_argument("--max-mutations", type=int, default=None,
                     help="Cap the number of mutations run.")
    run.add_argument("--timeout", type=float, default=30.0, help="Per-request timeout (s).")
    run.add_argument("--insecure", action="store_true", help="Disable TLS verification.")
    run.add_argument("--dry-run", action="store_true",
                     help="Parse + propose mutations and print them; no network.")
    run.add_argument("--fail-on", choices=["none", "high", "medium", "low", "info"],
                     default="none", help="Exit non-zero if a finding at/above this severity exists.")
    # LLM (Phase 2) options
    run.add_argument("--llm", action="store_true",
                     help="Use the LLM planner to propose mutations (falls back to rule-based).")
    run.add_argument("--llm-provider", choices=["ollama", "anthropic"], default="ollama")
    run.add_argument("--llm-model", default=None,
                     help="Model id (default qwen2.5-coder:7b for ollama, claude-opus-5-6 for anthropic).")
    run.add_argument("--ollama-url", default="http://localhost:11434",
                     help="Base URL for a local Ollama.")
    run.set_defaults(func=_cmd_run)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
