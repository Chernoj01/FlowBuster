# FlowBuster

**Business-logic flaw detection by HAR replay with mutations.**

FlowBuster is a defensive application-security testing tool in the same family
as [OWASP ZAP](https://www.zaproxy.org/) and Burp Suite. It takes a HAR file you
capture from an **authorized** test session, then replays the request sequence
with small, controlled variations to check whether the server correctly enforces
its own business rules — authentication, step ordering, and pricing/quantity
integrity. Where the server *fails* to enforce a rule (for example, returns a
success response to a request it should have denied), FlowBuster reports it so a
developer can fix it.

> ⚠️ **Authorized use only.** Run FlowBuster only against applications you own or
> have explicit written permission to test. The reference target is
> [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately
> vulnerable app built for security training. Replaying mutated traffic against
> systems you do not control may be illegal.

## Why business-logic flaws need a tool like this

Classic scanners (SQLi, XSS) look at *individual* requests. Business-logic flaws
live in the *relationships between* requests — paying before the price is
validated, skipping an authorization step, reordering a checkout, or tampering
with an `isAdmin` field the server trusts. You can only find those by replaying a
**real captured flow** with deliberate deviations and watching how the server
responds. That is exactly what FlowBuster automates.

## Pipeline

```
 HAR file ──har_parser──▶ Flow ──mutations──▶ Flow' ──replayer──▶ results
                                         │                          │
                                         └──────────────────────────┤
                                                                     ▼
                                         baseline results ──analyzer──▶ findings ──report──▶ findings.md
```

| Module | Responsibility |
|---|---|
| `flow.py` | `Flow` / `Step` data model + `TokenBinding` (session-token propagation). |
| `har_parser.py` | Parse a browser HAR into an ordered, de-noised `Flow`; detect the auth token. |
| `mutations.py` | Mutation strategies: omit a step, reorder, repeat, or tamper with a field. |
| `replayer.py` | Replay a (mutated) flow with `httpx`; re-bind a live token; capture status + body. |
| `analyzer.py` | Diff a mutated run against the baseline; flag failed server-side enforcement. |
| `report.py` | Write a Markdown findings report for remediation, with a `curl` reproduction per finding. |
| `llm.py` | Provider-agnostic `LLMClient` (local Ollama default, Anthropic alternative). |
| `planner.py` | `LLMPlanner` (a `MutationStrategy`): the model proposes mutations, validated before execution. |
| `cli.py` | `flowbuster run flow.har` ties it all together. |

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt

# 1. Start a local Juice Shop and capture a HAR of an authorized session
#    with the Playwright capture helper:
docker run -d -p 127.0.0.1:3000:3000 bkimminich/juice-shop
python tools/capture_juiceshop.py --out flows/checkout.har

# 2. Run FlowBuster against the captured flow. --target rewrites every step's
#    host, so a HAR captured anywhere can be replayed at your local instance:
flowbuster run flows/checkout.har --target http://127.0.0.1:3000 --out reports/findings.md

# Preview what would run, without sending any traffic:
flowbuster run flows/checkout.har --dry-run
```

### Useful flags

| Flag | Purpose |
|---|---|
| `--target URL` | Rewrite every step's scheme+host (replay a captured HAR at a live instance). |
| `--mutations skip,reorder,replay,tamper` | Restrict which rule-based mutation kinds run. |
| `--max-mutations N` | Cap the number of mutations executed. |
| `--dry-run` | Parse + propose mutations and print them; no network. |
| `--fail-on high\|medium\|low\|info` | Exit non-zero if a finding at/above that severity exists (CI gate). |
| `--insecure` | Disable TLS verification (self-signed test targets). |
| `--llm` | Use the LLM planner to propose mutations (see below). |

## LLM-assisted mode (Phase 2)

Mutations are represented as **data** (`Mutation` objects), produced by a
`MutationStrategy`. v0.1 ships a deterministic `RuleBasedStrategy`; Phase 2 adds
an `LLMPlanner` that implements the *same* `MutationStrategy` interface, so the
replayer, analyzer, report, and CLI are unchanged. The model only **proposes**
(as JSON); FlowBuster validates each proposal and its own engine **executes** —
the model never touches the network.

```bash
# Local, default: Ollama (OpenAI-compatible) with qwen2.5-coder:7b
ollama pull qwen2.5-coder:7b
flowbuster run flows/checkout.har --target http://127.0.0.1:3000 --llm

# Alternative provider (reads ANTHROPIC_API_KEY from the environment):
flowbuster run flows/checkout.har --llm --llm-provider anthropic
```

The flow summary sent to the model has credential-like fields (password, token,
…) redacted, and if the model is unreachable or returns nothing usable the run
**falls back to the rule-based strategy** automatically.

## Reproducing a finding

Every finding in the report includes a **Reproduce** block: a copy-pasteable
`curl` command for the exact mutated request, plus a one-line helper to obtain a
session token via login. For `skip`/`reorder` findings the note explains the
altered sequence to send (e.g. "issue this request without first performing step
N"); for `replay` it says how many times to send it. This lets a developer
confirm (or dismiss) the server-side gap by hand before remediating.

## Known limitations (v0.1)

FlowBuster v0.1 is a rule-based heuristic tool, not an oracle. Read findings as
*leads to confirm*, not confirmed vulnerabilities:

- **No dependency / idempotency model.** `skip-not-enforced` can flag a step
  whose omission is harmless (e.g. an optional coupon, or an action repeated in
  a fresh session), and `replay-accepted` can flag a legitimately idempotent
  action such as logging in twice. These are reported at **medium**, and
  severity reflects signal strength, not certainty.
- **IDOR detection is a heuristic.** `idor-suspected` fires when an id-like
  field is incremented, accepted, and the response differs from baseline — it is
  explicitly marked *verify*. Confirm the returned object is not legitimately
  the caller's.
- **Capture noise.** A full browser HAR contains SPA bootstrap and media
  traffic. The parser drops static assets (by extension and response
  content-type), `socket.io` transport, analytics, and pre-flights, but
  legitimate-looking API reads that are not part of the business flow may
  remain. Use `--mutations` or a trimmed capture to focus a run.
- **A clean report is not proof of security** — it only means none of the
  mutations tried in that run bypassed a server-side check.
- **Authorized targets only.** See the warning at the top of this file.

## Development

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License & scope

For educational / portfolio use. Authorized security testing only.
