"""Unit tests for the Markdown report builder. Pure string-building."""

from datetime import datetime, timezone

from flowbuster.analyzer import Finding
from flowbuster.replayer import RunResult, StepResult
from flowbuster.report import build_report, write_report

TS = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)


def a_finding(sev="high"):
    return Finding(
        title="Tampered value accepted at step 1 (basket)",
        severity=sev, kind="tamper", rule="tamper-accepted",
        detail="The server returned 200 after quantity was changed to -5.",
        mutation="Tamper step 1: quantity -> -5",
        expected="Server should re-validate this value.",
        evidence={"path": "quantity", "new_value": -5, "mutated_status": 200},
    )


def test_report_has_header_disclaimer_and_metadata():
    md = build_report([a_finding()], base_url="http://127.0.0.1:3000",
                      flow_label="checkout", total_mutations=12,
                      strategy_name="rule-based", generated_at=TS)
    assert "# FlowBuster Findings Report" in md
    assert "Authorized security testing only" in md
    assert "`http://127.0.0.1:3000`" in md
    assert "2026-12-26 12:00:00 UTC" in md
    assert "**Mutations run:** 12" in md


def test_summary_counts_by_severity():
    findings = [a_finding("high"), a_finding("high"), a_finding("medium")]
    md = build_report(findings, base_url="t", flow_label="f", generated_at=TS)
    assert "| HIGH | 2 |" in md
    assert "| MEDIUM | 1 |" in md
    assert "| LOW | 0 |" in md


def test_finding_section_renders_detail_expected_and_evidence():
    md = build_report([a_finding()], base_url="t", flow_label="f", generated_at=TS)
    assert "[HIGH] Tampered value accepted" in md
    assert "**Rule:** `tamper-accepted`" in md
    assert "**Expected (correct server):**" in md
    assert "new_value: -5" in md           # evidence rendered in a code block


def test_findings_sorted_high_before_medium():
    md = build_report([a_finding("medium"), a_finding("high")],
                      base_url="t", flow_label="f", generated_at=TS)
    assert md.index("[HIGH]") < md.index("[MEDIUM]")


def test_empty_findings_states_not_proof_of_security():
    md = build_report([], base_url="t", flow_label="f", generated_at=TS)
    assert "No rule-enforcement failures" in md
    assert "not** proof of security" in md


def test_baseline_and_planner_notes_appendices():
    baseline = RunResult(label="checkout", base_url="t", results=[
        StepResult(index=0, name="login", method="POST", url="t/login", status=200),
        StepResult(index=1, name="boom", method="GET", url="t/boom", error="ConnectError: x"),
    ])
    md = build_report([], base_url="t", flow_label="checkout", baseline=baseline,
                      planner_notes=["proposal #2: unknown kind 'teleport'"],
                      generated_at=TS)
    assert "## Baseline run (reference)" in md
    assert "| 0 | login | POST | 200 |" in md
    assert "ERR (ConnectError: x)" in md
    assert "## Planner notes" in md
    assert "teleport" in md


def test_reproduce_renders_curl_with_auth_and_body():
    f = a_finding()
    f.reproduce = {"method": "POST", "url": "http://t/api/BasketItems",
                   "body": '{"quantity":-5}', "auth": True, "repeat": 1,
                   "note": "Authenticate, then send this request."}
    md = build_report([f], base_url="t", flow_label="f", generated_at=TS)
    assert "- **Reproduce:**" in md
    assert "curl -i -X POST 'http://t/api/BasketItems'" in md
    assert "Authorization: Bearer $TOKEN" in md
    assert "-d '{\"quantity\":-5}'" in md


def test_reproduce_repeat_note_for_replay():
    f = a_finding()
    f.reproduce = {"method": "POST", "url": "http://t/checkout", "body": "{}",
                   "auth": True, "repeat": 2, "note": "send twice"}
    md = build_report([f], base_url="t", flow_label="f", generated_at=TS)
    assert "send the request above 2 times" in md


def test_body_with_single_quote_is_shell_escaped():
    f = a_finding()
    f.reproduce = {"method": "POST", "url": "http://t/x",
                   "body": "{\"name\":\"O'Brien\"}", "auth": False, "repeat": 1}
    md = build_report([f], base_url="t", flow_label="f", generated_at=TS)
    assert "'\\''" in md            # the embedded single quote is escaped


def test_write_report_roundtrip(tmp_path):
    md = build_report([a_finding()], base_url="t", flow_label="f", generated_at=TS)
    out = write_report(tmp_path / "sub" / "findings.md", md)
    assert out.exists()
    assert out.read_text(encoding="utf-8") == md
