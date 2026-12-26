"""真实来源、会话安全属性、缓存与浏览器安全头的一致性。"""

import pytest
from fastapi import Request
from http_fixtures import browser as browser
from link42_api.config import settings
from link42_api.routes.account import cookie_should_be_secure, login_rate_key
from link42_api.web_access import request_is_secure, request_source_ip

TRUSTED = "10.1.0.0/16,2001:db8:42::/48"


def request_for(peer, headers):
    return Request({
        "type": "http", "method": "GET", "scheme": "http", "path": "/", "query_string": b"",
        "client": (peer, 5555), "server": ("controller", 80),
        "headers": [(name.lower().encode(), value.encode()) for name, value in headers],
    })


@pytest.mark.parametrize("peer,values,expected", [
    ("192.0.2.1", ["198.51.100.1"], "192.0.2.1"),
    ("10.1.0.2", ["198.51.100.1"], "198.51.100.1"),
    ("10.1.0.2", ["198.51.100.1:54321, 10.1.0.3, 10.1.0.4"], "198.51.100.1"),
    ("10.1.0.2", ["198.51.100.1", "203.0.113.7, 10.1.0.4"], "203.0.113.7"),
    ("10.1.0.2", ["spoofed, 192.0.2.9, 10.1.0.5"], "192.0.2.9"),
    ("10.1.0.2", ["192.0.2.1, unknown, 10.1.0.9"], "10.1.0.2"),
    ("10.1.0.2", ["192.0.2.1,"], "10.1.0.2"),
    ("10.1.0.2", ["192.0.2.1:99999"], "10.1.0.2"),
    ("10.1.0.2", ["192.0.2.1:invalid"], "10.1.0.2"),
    ("10.1.0.2", ["[2001:db8::8]untrusted"], "10.1.0.2"),
    ("10.1.0.2", ["fe80::1%eth0"], "10.1.0.2"),
    ("10.1.0.2", ["10.1.0.3, 10.1.0.4"], "10.1.0.3"),
    ("10.1.0.2", [", ".join(["10.1.0.3"] * 33)], "10.1.0.2"),
    ("2001:db8:42::2", ['"[2001:db8::3]:443", 10.1.0.2'], "2001:db8::3"),
    ("2001:db8:42::2", ["198.51.100.1, 2001:db8::9, 2001:db8:42::3"], "2001:db8::9"),
])
def test_proxy_chain_stops_at_first_untrusted_hop(monkeypatch, peer, values, expected):
    monkeypatch.setattr(settings, "trusted_proxy_cidrs", TRUSTED)
    request = request_for(peer, [("x-forwarded-for", v) for v in values] + [("x-real-ip", "203.0.113.99")])
    assert request_source_ip(request) == expected
    assert login_rate_key(request, "Admin") == (expected, "admin")


@pytest.mark.parametrize("headers,expected", [
    ([("forwarded", 'for=192.0.2.2, for="[2001:db8::6]:443";proto=https, for=10.1.0.7')], "2001:db8::6"),
    ([("forwarded", 'for=192.0.2.2;for=192.0.2.3')], "10.1.0.2"),
    ([("x-real-ip", "192.0.2.2")], "192.0.2.2"),
    ([("cf-connecting-ip", "192.0.2.2")], "192.0.2.2"),
    ([("x-forwarded-for", ""), ("x-real-ip", "192.0.2.2")], "10.1.0.2"),
    ([("x-real-ip", "192.0.2.3"), ("x-real-ip", "192.0.2.2")], "10.1.0.2"),
])
def test_alternate_headers_cannot_override_a_broken_chain(monkeypatch, headers, expected):
    monkeypatch.setattr(settings, "trusted_proxy_cidrs", TRUSTED)
    assert request_source_ip(request_for("10.1.0.2", headers)) == expected


@pytest.mark.parametrize("peer,chain,protocols,secure", [
    ("192.0.2.1", "203.0.113.1", "https", False),
    ("10.1.0.2", "203.0.113.1", "https", True),
    ("10.1.0.2", "203.0.113.1, 192.0.2.2", "https, http", False),
    ("10.1.0.2", "203.0.113.1, 10.1.0.1", "https, http", True),
    ("10.1.0.2", "203.0.113.1, invalid", "https, http", False),
])
def test_secure_cookie_uses_protocol_at_the_trust_boundary(monkeypatch, peer, chain, protocols, secure):
    monkeypatch.setattr(settings, "trusted_proxy_cidrs", TRUSTED)
    monkeypatch.setattr(settings, "web_cookie_secure", "auto")
    request = request_for(peer, [("x-forwarded-for", chain), ("x-forwarded-proto", protocols)])
    assert request_is_secure(request) is secure
    assert cookie_should_be_secure(request) is secure


def test_sensitive_api_success_and_error_headers(browser):
    for path in (
        "/api/ready", "/api/health", "/api/auth/me", "/api/branding", "/api/nodes", "/api/settings",
        "/api/metrics", "/api/tasks", "/api/missing", "/third-party-api/looking-glass/v1/nodes",
    ):
        response = browser.get(path)
        assert response.status_code in {200, 401, 404}
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["strict-transport-security"] == "max-age=31536000"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert response.headers["x-request-id"]


@pytest.mark.parametrize("prefix", ["/controller", "/control/tenant", "/api/outer", "/apiary"])
def test_mounted_application_uses_the_same_route_for_security_and_dispatch(browser, prefix):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from link42_api.http_security import LOGIN_BODY_LIMIT, THIRD_PARTY_BODY_LIMIT

    outer = FastAPI()
    outer.mount(prefix, browser.app)
    with TestClient(outer, base_url="https://testserver") as client:
        denied = client.get(prefix + "/api/nodes")
        assert denied.status_code == 401 and denied.headers["cache-control"] == "no-store"
        assert client.get(prefix + "/api/health").status_code == 200
        assert client.post(prefix + "/api/auth/login", content=b"x" * (LOGIN_BODY_LIMIT + 1)).status_code == 413
        bad = client.post(
            prefix + "/third-party-api/looking-glass/v1/nodes",
            content=b"x" * (THIRD_PARTY_BODY_LIMIT + 1),
        )
        assert bad.status_code == 413 and "error" in bad.json()
        missing = client.get(prefix + "/third-party-api/looking-glass/v1/missing")
        assert missing.status_code == 404 and "error" in missing.json()
        client.cookies.update(browser.cookies)
        assert client.get(prefix + "/api/tasks").status_code == 200
        assert client.post(prefix + "/api/nodes", json={}).status_code == 403
        client.headers["X-Link42-CSRF"] = "1"
        assert client.post(prefix + "/api/nodes", json={}).status_code == 422


@pytest.mark.parametrize(("root", "path"), [("/ap", "/api/nodes"), ("/controller", "/api/nodes"), ("/x", "/x/api/nodes")])
def test_root_path_respects_segment_boundary_and_stripped_prefix(browser, root, path):
    from fastapi.testclient import TestClient

    with TestClient(browser.app, base_url="https://testserver", root_path=root) as client:
        response = client.get(path)
        assert response.status_code == 401
        assert response.headers["cache-control"] == "no-store"
