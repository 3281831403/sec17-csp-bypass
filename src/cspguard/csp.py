"""Content security policy evaluator: tokenize, build, evaluate, enforce, report."""

from __future__ import annotations

import base64
import hashlib
import re

ERROR = "invalid csp request"
STAGES = ("tokenize", "build", "evaluate", "enforce", "report")
MAX_HEADER = 4096
MAX_SOURCE = 256
KEYWORDS = ("'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'")
SCHEME_SOURCES = ("https:", "data:", "blob:")
NAME = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
NONCE = re.compile(r"^'nonce-([A-Za-z0-9+/=]{8,64})'$")
HASH = re.compile(r"^'sha256-([A-Za-z0-9+/=]{16,64})'$")
REQUEST_KEYS = ("kind", "url", "nonce", "content", "page")
BUNDLE_KEYS = ("header", "request", "mode")
MODES = ("enforce", "report-only")

__all__ = (
    "STAGES",
    "profile",
    "tokenize_policy",
    "build_lists",
    "evaluate",
    "enforce",
    "report",
    "run_csp",
)


def _fail():
    raise ValueError(ERROR)


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "verdicts": [],
        "audit": [],
    }


def profile():
    """Report the stage vocabulary and the token budgets."""
    return {
        "stages": list(STAGES),
        "max_header": MAX_HEADER,
        "max_source": MAX_SOURCE,
        "keywords": list(KEYWORDS),
        "hash": "sha256",
        "policies": "intersection",
    }


def tokenize_policy(header):
    """Split one or more comma separated policies into directive token lists."""
    if not isinstance(header, str) or not 1 <= len(header) <= MAX_HEADER or "\x00" in header:
        _fail()
    policies = []
    for chunk in header.split(","):
        directives = {}
        for segment in chunk.split(";"):
            text = segment.strip()
            if not text:
                continue
            pieces = text.split()
            name = pieces[0].lower()
            if not NAME.match(name):
                _fail()
            if name in directives:
                # Duplicate directives are case-insensitive; the first wins.
                continue
            tokens = list(pieces[1:])
            directives[name] = tokens
        if not directives:
            _fail()
        policies.append(directives)
    return {
        "state": "tokenized",
        "stage": "tokenize",
        "stages": list(STAGES[:1]),
        "policies": policies,
        "audit": [],
    }


def _normalize_source(token):
    if token in KEYWORDS:
        return token
    found = NONCE.match(token)
    if found is not None:
        return "nonce-" + found.group(1)
    found = HASH.match(token)
    if found is not None:
        return "sha256-" + found.group(1)
    if token in SCHEME_SOURCES:
        return token
    if token.startswith("https://"):
        rest = token[8:]
        if not rest or len(token) > MAX_SOURCE:
            return None
        host, _, port = rest.partition(":")
        if not HOST.match(host.lower()):
            return None
        if port:
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                return None
            return "https://%s:%s" % (host.lower(), port)
        return "https://" + host.lower()
    if token.startswith("*."):
        host = token[2:]
        if not host or not HOST.match(host.lower()):
            return None
        return "*." + host.lower()
    return None


def build_lists(tokenized):
    """Normalize every source token and drop the ones the grammar rejects."""
    if tokenized.get("stage") != "tokenize":
        return tokenized
    policies = []
    invalid = 0
    for directives in tokenized["policies"]:
        lists = {}
        for name, tokens in directives.items():
            sources = []
            has_none = False
            for token in tokens:
                if token == "'none'":
                    has_none = True
                    continue
                normalized = _normalize_source(token)
                if normalized is None:
                    invalid += 1
                    continue
                if normalized not in sources:
                    sources.append(normalized)
            # "'none'" is exclusive: alone it yields an empty list, and mixed
            # with any other source it invalidates the whole directive.
            if has_none:
                sources = []
            lists[name] = sources
        policies.append(lists)
    return {
        "state": "built",
        "stage": "build",
        "stages": list(STAGES[:2]),
        "policies": policies,
        "invalid": invalid,
        "audit": [],
    }


def _same_origin(page, canonical):
    if not isinstance(page, str) or "://" not in page:
        return False
    page = page.strip().lower()
    scheme, rest = page.split("://", 1)
    if scheme != "https":
        return False
    authority = re.split(r"[/?#]", rest, 1)[0]
    return "https://" + authority == canonical


def _match_url(sources, url, page):
    if not isinstance(url, str) or not url:
        _fail()
    if url.startswith(("data:", "blob:")):
        return False
    if "://" not in url:
        _fail()
    scheme, rest = url.split("://", 1)
    if scheme.lower() != "https":
        return False
    host, _, port = rest.partition("/")[0].partition(":")
    host = host.lower()
    if not host or not HOST.match(host):
        return False
    canonical = "https://" + host + (":" + port if port else "")
    for source in sources:
        if source == "'self'":
            if _same_origin(page, canonical):
                return True
            continue
        if source == "https:":
            return True
        if source in ("data:", "blob:"):
            continue
        if source.startswith("*."):
            suffix = source[2:]
            # A wildcard host authorizes any depth of subdomains, never the apex.
            if host.endswith("." + suffix):
                return True
            continue
        if source.startswith("https://"):
            if canonical == source:
                return True
    return False


def _evaluate_policy(lists, request):
    if "script-src" in lists:
        name = "script-src"
        sources = lists["script-src"]
    elif "default-src" in lists:
        name = "default-src"
        sources = lists["default-src"]
    else:
        # Neither script-src nor default-src exists: no script may run.
        return {"allowed": False, "reason": "no_directive", "directive": None}
    if not sources:
        return {"allowed": False, "reason": "empty_source_list", "directive": name}
    nonces = [source[6:] for source in sources if source.startswith("nonce-")]
    hashes = [source[7:] for source in sources if source.startswith("sha256-")]
    strict = "'strict-dynamic'" in sources
    has_unsafe_inline = "'unsafe-inline'" in sources
    nonce = request["nonce"]
    if nonce is not None and nonces:
        for value in nonces:
            # The nonce must match the page's value byte for byte.
            if value == nonce:
                return {"allowed": True, "reason": "nonce", "directive": name}
    if request["kind"] == "inline":
        content = request["content"]
        if content is not None and hashes:
            digest = base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")
            for value in hashes:
                # Standard base64 with padding, compared verbatim.
                if value == digest:
                    return {"allowed": True, "reason": "hash", "directive": name}
        # A nonce or hash anywhere in the directive disables 'unsafe-inline';
        # 'strict-dynamic' likewise leaves only nonce/hash for inline scripts.
        if has_unsafe_inline and not nonces and not hashes and not strict:
            return {"allowed": True, "reason": "unsafe_inline", "directive": name}
        return {"allowed": False, "reason": "inline_blocked", "directive": name}
    if strict:
        # With 'strict-dynamic' host/scheme sources no longer authorize scripts;
        # only nonces and hashes can.
        return {"allowed": False, "reason": "host_source_ignored", "directive": name}
    if _match_url(sources, request["url"], request["page"]):
        return {"allowed": True, "reason": "host_source", "directive": name}
    return {"allowed": False, "reason": "source_not_allowed", "directive": name}


def evaluate(built, request):
    """Evaluate the request against every policy in the header."""
    if built.get("stage") != "build":
        return built
    if not isinstance(request, dict) or set(request) != set(REQUEST_KEYS):
        _fail()
    if request["kind"] not in ("inline", "external"):
        _fail()
    verdicts = [_evaluate_policy(lists, request) for lists in built["policies"]]
    return {
        "state": "evaluated",
        "stage": "evaluate",
        "stages": list(STAGES[:3]),
        "verdicts": verdicts,
        "invalid": built["invalid"],
        "audit": [],
    }


def enforce(evaluated, mode):
    """Combine the per-policy verdicts into the final decision."""
    if evaluated.get("stage") != "evaluate":
        return evaluated
    if mode not in MODES:
        _fail()
    verdicts = evaluated["verdicts"]
    if not verdicts:
        _fail()
    blocking = [verdict for verdict in verdicts if not verdict["allowed"]]
    if blocking:
        state = "monitored" if mode == "report-only" else "blocked"
        return {
            "state": state,
            "stage": "enforce",
            "stages": list(STAGES[:4]),
            "reason": blocking[0]["reason"],
            "directive": blocking[0]["directive"],
            "verdicts": verdicts,
            "invalid": evaluated["invalid"],
            "audit": [],
        }
    return {
        "state": "allowed",
        "stage": "enforce",
        "stages": list(STAGES[:4]),
        "reason": verdicts[0]["reason"],
        "directive": verdicts[0]["directive"],
        "verdicts": verdicts,
        "invalid": evaluated["invalid"],
        "audit": [],
    }


def report(enforced):
    """Emit the audit record for the decision."""
    if enforced.get("stage") != "enforce":
        return enforced
    state = dict(enforced)
    state["stage"] = "report"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "state": enforced["state"],
            "reason": enforced["reason"],
            "directive": enforced["directive"],
            "policy_count": len(enforced["verdicts"]),
            "verdicts": [
                {"allowed": verdict["allowed"], "reason": verdict["reason"]}
                for verdict in enforced["verdicts"]
            ],
            "invalid_tokens": enforced["invalid"],
        }
    ]
    return state


def run_csp(bundle):
    """Drive tokenize, build, evaluate, enforce and report with rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("tokenize", "malformed_bundle")
    try:
        tokenized = tokenize_policy(bundle["header"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("tokenize", "malformed_header")
    try:
        built = build_lists(tokenized)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("build", "malformed_sources")
    try:
        evaluated = evaluate(built, bundle["request"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("evaluate", "malformed_request")
    try:
        enforced = enforce(evaluated, bundle["mode"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("enforce", "malformed_mode")
    return report(enforced)