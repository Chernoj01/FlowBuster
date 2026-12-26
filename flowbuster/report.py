"""Render findings as a Markdown remediation report.

The report is the product a developer actually reads, so it is written for
*remediation*, not just disclosure: every finding states what happened, what a
correct server should have done, and the concrete evidence behind the claim, so
the reader can reproduce and fix it (or dismiss a false positive).

Pure string-building — no I/O except the thin ``write_report`` helper — which
keeps it deterministic and unit-testable (pass a fixed ``generated_at``).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from .analyzer import Finding, SEVERITY_ORDER
from .replayer import RunResult

_SEVERITY_LABEL = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}
_DISCLAIMER = (
    "> **Authorized security testing only.** This report was produced by "
    "replaying a captured flow against a target the operator is authorized to "
    "test. Findings are heuristic signals — verify each before acting."
)


def _shell_quote(s: str) -> str:
    """Single-quote a string for a POSIX shell (for the body in a curl -d)."""
    return "'" + s.replace("'", "'\\''") + "'"


def _fmt_reproduce(repro: dict) -> str:
    """Render a finding's reproduction as a copy-pasteable curl command."""
    method = repro.get("method", "GET")
    url = repro.get("url", "")
    body = repro.get("body")
    auth = repro.get("auth")
    repeat = repro.get("repeat", 1) or 1

    parts = [f"curl -i -X {method} {_shell_quote(url)}"]
    if auth:
        parts.append("  -H 'Authorization: Bearer $TOKEN'")
    if body is not None:
        parts.append("  -H 'Content-Type: application/json'")
        parts.append(f"  -d {_shell_quote(body)}")
    cmd = " \\\n".join(parts)

    lines = []
    note = repro.get("note")
    if note:
        lines.append(f"{note}")
        lines.append("")
    if auth:
        lines.append("# $TOKEN = a session token from an authenticated login, e.g.:")
        lines.append("#   TOKEN=$(curl -s -X POST '<base>/rest/user/login' \\")
        lines.append("#     -H 'Content-Type: application/json' \\")
        lines.append("#     -d '{\"email\":\"<you>\",\"password\":\"<pw>\"}' | jq -r .authentication.token)")
    lines.append(cmd)
    if repeat > 1:
        lines.append(f"# send the request above {repeat} times to reproduce")
    return "```bash\n" + "\n".join(lines) + "\n```"


def _fmt_evidence(evidence: dict) -> str:
    if not evidence:
        return "_(none)_"
    lines = []
    for k, v in evidence.items():
        text = str(v)
        if len(text) > 500:
            text = text[:500] + "…"
        lines.append(f"{k}: {text}")
    return "```\n" + "\n".join(lines) + "\n```"


def _severity_counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def build_report(
    findings: list[Finding],
    *,
    base_url: str,
    flow_label: str,
    total_mutations: int = 0,
    strategy_name: str = "rule-based",
    baseline: Optional[RunResult] = None,
    planner_notes: Optional[list[str]] = None,
    generated_at: Optional[datetime] = None,
) -> str:
    ts = (generated_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S UTC")
    # Stable, severity-first ordering regardless of caller.
    findings = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),))
    counts = _severity_counts(findings)

    out: list[str] = []
    out.append("# FlowBuster Findings Report")
    out.append("")
    out.append(_DISCLAIMER)
    out.append("")
    out.append(f"- **Target:** `{base_url}`")
    out.append(f"- **Flow:** {flow_label}")
    out.append(f"- **Generated:** {ts}")
    out.append(f"- **Mutation strategy:** {strategy_name}")
    out.append(f"- **Mutations run:** {total_mutations}")
    out.append(f"- **Findings:** {len(findings)}")
    out.append("")

    # Summary table
    out.append("## Summary")
    out.append("")
    out.append("| Severity | Count |")
    out.append("|----------|-------|")
    for sev in ("high", "medium", "low", "info"):
        out.append(f"| {_SEVERITY_LABEL[sev]} | {counts[sev]} |")
    out.append("")

    # Findings
    out.append("## Findings")
    out.append("")
    if not findings:
        out.append("_No rule-enforcement failures were detected in this run._")
        out.append("")
        out.append(
            "A clean run is **not** proof of security: it only means none of the "
            "mutations tried in this run bypassed a server-side check."
        )
        out.append("")
    else:
        for i, f in enumerate(findings, 1):
            out.append(f"### {i}. [{_SEVERITY_LABEL.get(f.severity, '?')}] {f.title}")
            out.append("")
            out.append(f"- **Rule:** `{f.rule}`  **Mutation kind:** `{f.kind}`")
            out.append(f"- **Mutation:** {f.mutation}")
            out.append(f"- **What happened:** {f.detail}")
            if f.expected:
                out.append(f"- **Expected (correct server):** {f.expected}")
            out.append("- **Evidence:**")
            out.append("")
            out.append(_fmt_evidence(f.evidence))
            out.append("")
            if f.reproduce:
                out.append("- **Reproduce:**")
                out.append("")
                out.append(_fmt_reproduce(f.reproduce))
                out.append("")

    # Baseline appendix
    if baseline is not None:
        out.append("## Baseline run (reference)")
        out.append("")
        out.append("| # | Step | Method | Status |")
        out.append("|---|------|--------|--------|")
        for r in baseline.results:
            status = r.status if r.error is None else f"ERR ({r.error})"
            out.append(f"| {r.index} | {r.name} | {r.method} | {status} |")
        out.append("")

    # Planner / rejected-proposal notes
    if planner_notes:
        out.append("## Planner notes")
        out.append("")
        out.append(
            "Proposals the planner rejected before execution (malformed or "
            "unreachable), kept for transparency:"
        )
        out.append("")
        for note in planner_notes:
            out.append(f"- {note}")
        out.append("")

    out.append("---")
    out.append("_Generated by FlowBuster — business-logic flaw detection by HAR replay._")
    return "\n".join(out) + "\n"


def write_report(path: str | Path, content: str) -> Path:
    """Write the report to disk (UTF-8), creating parent dirs. Returns the path."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p
