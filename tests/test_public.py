"""Public acceptance tests for the CSP evaluation exercise."""

from __future__ import annotations

import base64
import hashlib

import pytest

from cspguard import (
    STAGES,
    build_lists,
    enforce,
    evaluate,
    profile,
    report,
    run_csp,
    tokenize_policy,
)

POLICY = (
    "script-src 'self' https://app.example.com 'nonce-abc12345';"
    " default-src 'none'; object-src 'none'"
)
REQUEST = {
    "kind": "external",
    "url": "https://app.example.com/app.js",
    "nonce": None,
    "content": None,
    "page": "https://app.example.com",
}


def request(kind="external", url=None, nonce=None, content=None, page="https://app.example.com"):
    return {"kind": kind, "url": url, "nonce": nonce, "content": content, "page": page}


def digest(text):
    return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def test_profile_and_tokenize():
    front = profile()
    assert front["stages"] == ["tokenize", "build", "evaluate", "enforce", "report"]
    assert front["hash"] == "sha256" and front["policies"] == "intersection"
    assert front["keywords"] == ["'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'"]

    tokenized = tokenize_policy("SCRIPT-SRC 'self' https://app.example.com; default-src 'none'")
    assert tokenized["stage"] == "tokenize" and tokenized["stages"] == ["tokenize"]
    assert tokenized["policies"][0]["script-src"] == ["'self'", "https://app.example.com"]
    assert tokenized["policies"][0]["default-src"] == ["'none'"]

    with pytest.raises(ValueError):
        tokenize_policy("_bad 'self'")
    with pytest.raises(ValueError):
        tokenize_policy("")


def test_build_drops_invalid_tokens():
    built = build_lists(tokenize_policy("script-src 'none' https://app.example.com; img-src https://img.example.com"))
    assert built["stage"] == "build" and built["stages"] == ["tokenize", "build"]
    assert built["policies"][0]["script-src"] == []
    assert built["policies"][0]["img-src"] == ["https://img.example.com"]

    dropped = build_lists(tokenize_policy("script-src 'SELF' * 'sha1-abc' https://cdn.example.com"))
    assert dropped["policies"][0]["script-src"] == ["https://cdn.example.com"]
    assert dropped["invalid"] == 3


def test_nonce_is_exact():
    built = build_lists(tokenize_policy(POLICY))
    good = evaluate(built, request(kind="inline", nonce="abc12345", content="alert(1)"))
    assert good["verdicts"][0] == {"allowed": True, "reason": "nonce", "directive": "script-src"}

    bad = evaluate(built, request(kind="inline", nonce="ABC12345", content="alert(1)"))
    assert bad["verdicts"][0]["allowed"] is False
    assert bad["verdicts"][0]["reason"] == "inline_blocked"


def test_wildcard_and_self_sources():
    built = build_lists(tokenize_policy("script-src *.example.com 'self'"))
    apex = evaluate(built, request(url="https://example.com/x.js"))
    assert apex["verdicts"][0]["allowed"] is False and apex["verdicts"][0]["reason"] == "source_not_allowed"

    sub = evaluate(built, request(url="https://a.b.example.com/x.js"))
    assert sub["verdicts"][0]["allowed"] is True
    assert sub["verdicts"][0]["reason"] == "host_source"

    own = evaluate(built, request(url="https://app.example.com/x.js"))
    assert own["verdicts"][0]["allowed"] is True

    other = evaluate(built, request(url="https://app.elsewhere.net/x.js", page="https://app.example.com"))
    assert other["verdicts"][0]["allowed"] is False


def test_pipeline_intersection_and_report_only():
    header = "script-src https://app.example.com, script-src 'none'"
    out = run_csp({"header": header, "request": REQUEST, "mode": "enforce"})
    assert out["state"] == "blocked" and out["reason"] == "empty_source_list"
    assert out["stages"] == list(STAGES)
    assert out["audit"][0]["policy_count"] == 2

    monitored = run_csp({"header": header, "request": REQUEST, "mode": "report-only"})
    assert monitored["state"] == "monitored" and monitored["reason"] == "empty_source_list"

    allowed = run_csp({"header": POLICY, "request": REQUEST, "mode": "enforce"})
    assert allowed["state"] == "allowed" and allowed["reason"] == "host_source"

    broken = run_csp({"header": "", "request": REQUEST, "mode": "enforce"})
    assert broken["state"] == "rejected" and broken["stage"] == "tokenize"
    assert broken["reason"] == "malformed_header" and broken["stages"] == ["tokenize"]

    with pytest.raises(ValueError):
        enforce(
            {
                "state": "evaluated",
                "stage": "evaluate",
                "verdicts": [{"allowed": True, "reason": "nonce", "directive": "script-src"}],
                "invalid": 0,
            },
            "audit",
        )