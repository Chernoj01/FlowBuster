"""Capture a real HAR of the Juice Shop checkout/coupon flow.

A *capture helper* for the reference target only. It drives a local OWASP Juice
Shop through a realistic authenticated purchase and records every
request/response into a HAR — exactly as a browser's DevTools "Export HAR"
would. That HAR is the authorized-session input FlowBuster replays.

    docker run -d -p 127.0.0.1:3000:3000 bkimminich/juice-shop
    python tools/capture_juiceshop.py --out flows/checkout.har

We issue the REST calls as ``fetch()`` from inside a loaded page (not via
Playwright's APIRequestContext, whose traffic the HAR recorder does not capture)
so every request/response is recorded into the HAR exactly as a browser would.
Driving the REST API directly — rather than clicking through the Angular UI —
keeps the captured flow clean and deterministic while still exercising the real
server.

Authorized-use note: this only ever targets a local Juice Shop you run yourself.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

DEFAULT_BASE = "http://127.0.0.1:3000"

# Runs in the page: performs the whole authenticated checkout flow with fetch(),
# so each call is recorded into the HAR. Returns [[label, status], ...].
_FLOW_JS = r"""
async ({ email, password }) => {
  const steps = [];
  const j = (o) => ({ headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(o) });

  let r = await fetch('/api/Users/', { method: 'POST', ...j({
      email, password, passwordRepeat: password,
      securityQuestion: { id: 1, question: 'x', createdAt: '', updatedAt: '' },
      securityAnswer: 'flowbuster' }) });
  steps.push(['register', r.status]);

  r = await fetch('/rest/user/login', { method: 'POST', ...j({ email, password }) });
  steps.push(['login', r.status]);
  const auth = (await r.json()).authentication || {};
  const token = auth.token, bid = auth.bid;
  const authHdr = { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token };

  r = await fetch('/api/BasketItems/', { method: 'POST',
      headers: authHdr, body: JSON.stringify({ ProductId: 1, BasketId: bid, quantity: 1 }) });
  steps.push(['add item', r.status]);

  r = await fetch('/rest/basket/' + bid, { headers: authHdr });
  steps.push(['get basket', r.status]);

  r = await fetch('/rest/basket/' + bid + '/coupon/WRONGCODE', { method: 'PUT', headers: authHdr });
  steps.push(['apply coupon', r.status]);

  r = await fetch('/rest/basket/' + bid + '/checkout', { method: 'POST',
      headers: authHdr, body: JSON.stringify({}) });
  steps.push(['checkout', r.status]);

  return steps;
}
"""


def capture(base: str, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    email = f"flowbuster_{int(time.time())}@example.test"
    password = "Fl0wBuster!Pass"

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        # record_har_mode="full" keeps response bodies — the parser needs them
        # to see the login token in the response content.
        context = browser.new_context(
            record_har_path=str(out_path),
            record_har_mode="full",
        )
        page = context.new_page()
        try:
            page.goto(base, wait_until="domcontentloaded")
            steps = page.evaluate(_FLOW_JS, {"email": email, "password": password})
            for label, status in steps:
                print(f"{label:<14} -> {status}")
        finally:
            context.close()   # flushes the HAR
            browser.close()

    print(f"\nHAR written to {out_path}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Capture a Juice Shop checkout HAR.")
    ap.add_argument("--base", default=DEFAULT_BASE, help="Juice Shop base URL.")
    ap.add_argument("--out", default="flows/checkout.har", type=Path, help="Output HAR path.")
    args = ap.parse_args(argv)
    try:
        capture(args.base, args.out)
    except Exception as exc:  # noqa: BLE001 - capture helper, surface any failure
        print(f"capture failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
