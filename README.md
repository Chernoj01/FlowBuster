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
| `report.py` | Write a Markdown findings report for remediation. |
| `cli.py` | `flowbuster run flow.har` ties it all together. |

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt

# 1. Capture a HAR from an authorized session (see docs/capture.md), or use
#    the Playwright capture helper against a local Juice Shop:
#       docker run -d -p 127.0.0.1:3000:3000 bkimminich/juice-shop
#       python tools/capture_juiceshop.py

# 2. Run FlowBuster against the captured flow:
flowbuster run flows/checkout.har --out reports/findings.md
```

## Design for a later LLM-assisted mode (not built in v0.1)

Mutations are represented as **data** (`Mutation` objects), produced by a
`MutationStrategy`. v0.1 ships a deterministic `RuleBasedStrategy`. A future
phase can add an `LLMStrategy` that proposes mutations via an API and emits the
*same* `Mutation` objects — the replayer, analyzer, and report need no changes.
This seam is the main architectural decision in v0.1.

## Development

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License & scope

For educational / portfolio use. Authorized security testing only.
