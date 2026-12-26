"""Unit tests for the analyzer. Pure: build RunResults by hand, assert findings.

Each test isolates one heuristic by constructing a baseline run, a mutated run,
and the Mutation that produced it — no network, no replayer needed.
"""

from flowbuster.analyzer import Analyzer
from flowbuster.mutations import Mutation, MutationKind
from flowbuster.replayer import RunResult, StepResult


def run(label, *step_specs):
    """step_specs: (index, name, method, status, body)."""
    results = [
        StepResult(index=i, name=n, method=m, url=f"http://t/{n}", status=s, body=b)
        for (i, n, m, s, b) in step_specs
    ]
    return RunResult(label=label, base_url="http://t", results=results)


A = Analyzer()


# ---- TAMPER ---------------------------------------------------------------

def test_tamper_accepted_flags_finding():
    base = run("b", (1, "basket", "POST", 200, '{"quantity":1}'))
    mut = run("m", (1, "basket", "POST", 200, '{"quantity":-5}'))
    m = Mutation(MutationKind.TAMPER, "negative qty",
                 {"index": 1, "path": "quantity", "new_value": -5},
                 expected="Server should re-validate.")
    findings = A.analyze(base, mut, m)
    rules = {f.rule for f in findings}
    assert "tamper-accepted" in rules
    f = next(f for f in findings if f.rule == "tamper-accepted")
    assert f.severity == "high"      # non-GET state-changing step
    assert f.evidence["new_value"] == -5


def test_tamper_finding_carries_reproduction():
    base = run("b", (1, "basket", "POST", 200, "{}"))
    mut = RunResult(label="m", base_url="http://t", results=[
        StepResult(index=1, name="basket", method="POST", url="http://t/api/BasketItems",
                   status=200, body="{}", authenticated=True,
                   request_body='{"quantity":-5}'),
    ])
    m = Mutation(MutationKind.TAMPER, "qty -5",
                 {"index": 1, "path": "quantity", "new_value": -5})
    f = next(f for f in A.analyze(base, mut, m) if f.rule == "tamper-accepted")
    assert f.reproduce["method"] == "POST"
    assert f.reproduce["url"] == "http://t/api/BasketItems"
    assert f.reproduce["body"] == '{"quantity":-5}'
    assert f.reproduce["auth"] is True


def test_tamper_rejected_produces_no_finding():
    base = run("b", (1, "basket", "POST", 200, '{"quantity":1}'))
    mut = run("m", (1, "basket", "POST", 400, '{"error":"bad quantity"}'))
    m = Mutation(MutationKind.TAMPER, "negative qty",
                 {"index": 1, "path": "quantity", "new_value": -5})
    assert A.analyze(base, mut, m) == []   # server enforced -> nothing to report


def test_price_drop_detected():
    base = run("b", (2, "checkout", "POST", 200, '{"orderDetails":{"total":42.0}}'))
    mut = run("m", (2, "checkout", "POST", 200, '{"orderDetails":{"total":0.0}}'))
    m = Mutation(MutationKind.TAMPER, "price=0",
                 {"index": 2, "path": "price", "new_value": 0})
    findings = A.analyze(base, mut, m)
    drop = next(f for f in findings if f.rule == "price-dropped")
    assert drop.severity == "high"
    assert drop.evidence["baseline_value"] == 42.0 and drop.evidence["mutated_value"] == 0.0


def test_idor_suspected_when_id_tamper_changes_body():
    base = run("b", (1, "profile", "GET", 200, '{"id":6,"email":"me@t"}'))
    mut = run("m", (1, "profile", "GET", 200, '{"id":7,"email":"other@t"}'))
    m = Mutation(MutationKind.TAMPER, "id+1",
                 {"index": 1, "path": "id", "new_value": 7})
    findings = A.analyze(base, mut, m)
    assert any(f.rule == "idor-suspected" and f.severity == "high" for f in findings)


# ---- SKIP -----------------------------------------------------------------

def test_skip_not_enforced_when_downstream_still_succeeds():
    base = run("b",
               (1, "add-item", "POST", 200, "{}"),
               (2, "checkout", "POST", 200, '{"order":"ok"}'))
    # mutated: step 1 skipped, checkout still 200
    mut = run("m", (2, "checkout", "POST", 200, '{"order":"ok"}'))
    m = Mutation(MutationKind.SKIP, "skip add-item", {"index": 1},
                 expected="Checkout should fail without an item.")
    findings = A.analyze(base, mut, m)
    f = next(f for f in findings if f.rule == "skip-not-enforced")
    assert f.severity == "medium"   # strong lead, but dependency unproven
    assert f.evidence["downstream_step"] == "checkout"


def test_skip_of_a_get_read_produces_no_finding():
    """Skipping a read is not a precondition violation — must not flag."""
    base = run("b",
               (1, "config", "GET", 200, "{}"),
               (2, "checkout", "POST", 200, "{}"))
    mut = run("m", (2, "checkout", "POST", 200, "{}"))
    m = Mutation(MutationKind.SKIP, "skip config GET", {"index": 1})
    assert A.analyze(base, mut, m) == []


def test_reorder_of_get_reads_produces_no_finding():
    base = run("b",
               (0, "a", "GET", 200, "{}"),
               (1, "b", "GET", 200, "{}"))
    mut = run("m",
              (1, "b", "GET", 200, "{}"),
              (0, "a", "GET", 200, "{}"))
    m = Mutation(MutationKind.REORDER, "swap reads", {"order": [1, 0]})
    assert A.analyze(base, mut, m) == []


def test_skip_with_downstream_failure_no_finding():
    base = run("b",
               (1, "add-item", "POST", 200, "{}"),
               (2, "checkout", "POST", 200, "{}"))
    mut = run("m", (2, "checkout", "POST", 400, '{"error":"empty basket"}'))
    m = Mutation(MutationKind.SKIP, "skip add-item", {"index": 1})
    assert A.analyze(base, mut, m) == []   # server enforced the prerequisite


# ---- REORDER --------------------------------------------------------------

def test_reorder_not_enforced():
    base = run("b",
               (0, "login", "POST", 200, "{}"),
               (1, "add", "POST", 200, "{}"),
               (2, "checkout", "POST", 200, "{}"))
    # order places checkout (2) before add (1): inversion at index 2
    mut = run("m",
              (0, "login", "POST", 200, "{}"),
              (2, "checkout", "POST", 200, '{"order":"ok"}'),
              (1, "add", "POST", 200, "{}"))
    m = Mutation(MutationKind.REORDER, "checkout before add",
                 {"order": [0, 2, 1]}, expected="Ordering should be enforced.")
    findings = A.analyze(base, mut, m)
    f = next(f for f in findings if f.rule == "reorder-not-enforced")
    assert f.severity == "medium" and f.evidence["step"] == "checkout"


# ---- REPLAY ---------------------------------------------------------------

def test_replay_accepted_twice():
    base = run("b", (2, "coupon", "PUT", 200, "{}"))
    # mutated has the coupon step twice, both 200
    mut = RunResult(label="m", base_url="http://t", results=[
        StepResult(index=2, name="coupon", method="PUT", url="http://t/c", status=200, body="{}"),
        StepResult(index=2, name="coupon", method="PUT", url="http://t/c", status=200, body="{}"),
    ])
    m = Mutation(MutationKind.REPLAY, "replay coupon", {"index": 2, "times": 1},
                 expected="Single-use action should reject the repeat.")
    f = next(f for f in A.analyze(base, mut, m) if f.rule == "replay-accepted")
    assert f.severity == "high"
    assert f.evidence["statuses"] == [200, 200]


def test_replay_second_rejected_no_finding():
    base = run("b", (2, "coupon", "PUT", 200, "{}"))
    mut = RunResult(label="m", base_url="http://t", results=[
        StepResult(index=2, name="coupon", method="PUT", url="http://t/c", status=200, body="{}"),
        StepResult(index=2, name="coupon", method="PUT", url="http://t/c", status=400, body="{}"),
    ])
    m = Mutation(MutationKind.REPLAY, "replay coupon", {"index": 2, "times": 1})
    assert A.analyze(base, mut, m) == []


# ---- batch + sorting ------------------------------------------------------

def test_batch_sorts_by_severity():
    base = run("b", (1, "x", "POST", 200, '{"total":10}'))
    high = run("m1", (1, "x", "POST", 200, '{"total":0}'))
    med = run("m2",
              (0, "login", "POST", 200, "{}"),
              (1, "x", "POST", 200, "{}"))
    runs = [
        (Mutation(MutationKind.REORDER, "ro", {"order": [1, 0]}),
         run("m3", (1, "x", "POST", 200, "{}"), (0, "login", "POST", 200, "{}"))),
        (Mutation(MutationKind.TAMPER, "price0", {"index": 1, "path": "total", "new_value": 0}), high),
    ]
    findings = A.analyze_batch(base, runs)
    assert findings[0].severity == "high"   # high sorts before medium
