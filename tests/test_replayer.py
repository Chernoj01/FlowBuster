"""Unit tests for the replayer. No real network: an httpx.MockTransport plays a
small auth-gated server so we can prove the live token rebind end to end.
"""

import httpx
import pytest

from flowbuster.flow import Flow, Step, TokenBinding
from flowbuster.replayer import Replayer

LIVE = "LIVE-TOKEN-xyz"
PH = "{{FLOWBUSTER_TOKEN}}"


def make_server(record):
    """A mock Juice-Shop-ish server. /login issues a token; the basket and
    checkout endpoints require 'Bearer LIVE-TOKEN-xyz'."""
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        record[path] = {"headers": request.headers, "content": request.content,
                        "method": request.method}
        if path == "/rest/user/login":
            return httpx.Response(200, json={"authentication": {"token": LIVE}})
        auth = request.headers.get("authorization")
        authed = auth == f"Bearer {LIVE}"
        if path.startswith("/rest/basket") and request.method == "GET":
            return httpx.Response(200 if authed else 401, json={"basket": 6})
        if "checkout" in path:
            return httpx.Response(200 if authed else 401, json={"order": "ok"})
        return httpx.Response(404)
    return handler


def replayer_for(handler, **kw):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return Replayer(http_client=client, **kw)


def login_step():
    return Step(index=0, method="POST", url="http://shop.test/rest/user/login",
                body='{"email":"a@b.co","password":"pw"}', mime_type="application/json")


def basket_step():
    return Step(index=1, method="GET", url="http://shop.test/rest/basket/6",
                headers={"Authorization": f"Bearer {PH}"})


def checkout_step():
    return Step(index=2, method="POST", url="http://shop.test/rest/basket/6/checkout",
                headers={"Authorization": f"Bearer {PH}"}, body='{"x":1}',
                mime_type="application/json")


def auth_flow(steps):
    return Flow(steps=steps, base_url="http://shop.test", label="checkout",
                token=TokenBinding(source_index=0, json_path="authentication.token",
                                   header_name="Authorization", scheme="Bearer ",
                                   consumer_indices=[1, 2]))


# ---- the core behaviour: live token rebind --------------------------------

def test_live_token_is_captured_and_injected_into_consumers():
    record = {}
    flow = auth_flow([login_step(), basket_step(), checkout_step()])
    run = replayer_for(make_server(record)).run(flow)

    assert run.token_obtained is True
    basket = run.by_index(1)
    assert basket.status == 200 and basket.authenticated is True
    assert run.by_index(2).status == 200
    # the live token (not the placeholder) actually went on the wire
    assert record["/rest/basket/6"]["headers"]["authorization"] == f"Bearer {LIVE}"
    assert PH not in record["/rest/basket/6/checkout"]["headers"]["authorization"]


def test_consumer_before_source_runs_unauthenticated():
    """Reorder probe: basket (consumer) runs before login (source). No token
    yet, so the placeholder header is dropped and the server 401s."""
    record = {}
    flow = auth_flow([basket_step(), login_step(), checkout_step()])
    run = replayer_for(make_server(record)).run(flow)

    basket = run.by_index(1)
    assert basket.status == 401 and basket.authenticated is False
    assert "authorization" not in record["/rest/basket/6"]["headers"]
    # checkout runs after login, so it IS authenticated
    assert run.by_index(2).status == 200


# ---- request fidelity -----------------------------------------------------

def test_auto_managed_headers_are_stripped_and_length_recomputed():
    record = {}
    step = Step(index=0, method="POST", url="http://shop.test/rest/user/login",
                headers={"Content-Type": "application/json", "Content-Length": "999",
                         "Host": "stale.example", "Cookie": "token=STALE"},
                body='{"email":"a@b.co","password":"pw"}')
    run = replayer_for(make_server(record)).run(auth_flow([step]))

    sent = record["/rest/user/login"]["headers"]
    assert "cookie" not in sent                        # stale cookie dropped
    assert sent["content-length"] == str(len(step.body.encode()))  # recomputed, not 999
    assert sent.get("content-type") == "application/json"          # kept


# ---- robustness -----------------------------------------------------------

def test_body_truncation_flagged():
    big = "x" * 5000
    def handler(request):
        return httpx.Response(200, text=big)
    step = Step(index=0, method="GET", url="http://shop.test/big")
    flow = Flow(steps=[step], base_url="http://shop.test", label="big")
    run = replayer_for(handler, max_body_chars=100).run(flow)
    r = run.by_index(0)
    assert r.body_truncated is True and len(r.body) == 100


def test_transport_error_is_recorded_and_run_continues():
    def handler(request):
        if request.url.path == "/boom":
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200, text="ok")
    steps = [
        Step(index=0, method="GET", url="http://shop.test/boom"),
        Step(index=1, method="GET", url="http://shop.test/ok"),
    ]
    flow = Flow(steps=steps, base_url="http://shop.test", label="err")
    run = replayer_for(handler).run(flow)

    assert run.by_index(0).error is not None and run.by_index(0).ok_sent is False
    assert run.by_index(1).status == 200          # run continued past the error
