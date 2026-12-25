"""Unit tests for the HAR parser. Pure, fast, no network."""

from pathlib import Path

import pytest

from flowbuster.har_parser import parse_har

FIXTURE = Path(__file__).parent / "fixtures" / "sample.har"
CAPTURED_TOKEN = "HEADER.PAYLOAD.SIGNATURE_abcdefghij_1234567890"


@pytest.fixture(scope="module")
def flow():
    return parse_har(FIXTURE, label="sample")


def test_filters_noise(flow):
    """Static JS, the google-analytics beacon, and the OPTIONS pre-flight are
    all dropped; only the three business requests remain."""
    names = [s.name for s in flow.steps]
    assert names == [
        "POST /rest/user/login",
        "GET /rest/basket/6",
        "POST /rest/basket/6/checkout",
    ]


def test_indices_are_sequential(flow):
    assert [s.index for s in flow.steps] == [0, 1, 2]


def test_base_url_derived(flow):
    assert flow.base_url == "https://shop.example"


def test_pseudo_headers_dropped(flow):
    login = flow.steps[0]
    assert ":authority" not in login.headers
    assert login.header("content-type") == "application/json"


def test_body_preserved(flow):
    login = flow.steps[0]
    assert login.body == '{"email":"a@b.co","password":"pw"}'
    assert login.mime_type == "application/json"


def test_token_binding_detected(flow):
    tok = flow.token
    assert tok is not None
    assert tok.source_index == 0                       # login step
    assert tok.json_path == "authentication.token"
    assert tok.header_name == "Authorization"
    assert tok.scheme == "Bearer "
    assert tok.consumer_indices == [1, 2]              # basket + checkout


def test_captured_token_is_redacted(flow):
    """The real (stale) token must not survive in any stored header — it is
    replaced by the placeholder so replay can't leak an expired credential."""
    for s in flow.steps:
        for v in s.headers.values():
            assert CAPTURED_TOKEN not in v
    assert flow.steps[1].header("Authorization") == f"Bearer {flow.token.placeholder}"


def test_copy_is_independent(flow):
    clone = flow.copy()
    clone.steps[0].headers["X-New"] = "1"
    assert "X-New" not in flow.steps[0].headers
    assert clone.token is not flow.token
