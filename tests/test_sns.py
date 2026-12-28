"""SNS 순찰을 실제 DNS 및 HTTP 통신 없이 검증합니다."""

import json
import socket

import httpx
import pytest

from src.config import Config
from src.tools import sns_security as sns


@pytest.fixture(autouse=True)
def network(monkeypatch, tmp_path):
    """모든 요청을 가짜 전송기로 보내고 검증한 주소만 사용했는지 확인합니다."""
    monkeypatch.setattr(Config, "WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(Config, "PROJECT_DIR", tmp_path)
    monkeypatch.setattr(Config, "SNS_TARGETS_FILE", str(tmp_path / "sns_targets.json"))
    monkeypatch.setattr(Config, "AUDIT_LOG_FILE", str(tmp_path / "audit.jsonl"))
    calls, routes = [], {}
    client = httpx.Client

    def resolve(host, port, **kwargs):
        if host == "error.test":
            raise socket.gaierror
        addresses = {
            "mixed.test": ["1.1.1.1", "10.0.0.1"],
            "empty.test": [],
            "internal.test": ["::1"],
            "shared.test": ["100.64.0.1"],
        }.get(host, ["1.1.1.1"])
        return [(0, 0, 0, "", (ip, port)) for ip in addresses]

    def handle(request):
        host = request.headers["host"]
        assert request.extensions["sni_hostname"] == host
        assert request.url.host == "1.1.1.1"
        assert request.headers["accept-encoding"] == "identity"
        assert "cookie" not in request.headers
        calls.append((request.method, host, request.url.path))
        status, headers, body = routes[(host, request.url.path)]
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))

    def new_client(**kwargs):
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(httpx, "Client", new_client)
    return routes, calls


@pytest.mark.parametrize("host", [
    "internal.test", "mixed.test", "empty.test", "shared.test", "error.test",
    "localhost", "public.test:8080", "user:pass@public.test",
])
def test_unverified_destination_is_blocked_before_http(network, host):
    result = json.loads(sns.audit_sns_profile(f"https://{host}/"))
    assert result["blocked_ssrf"] and "total_findings" not in result
    assert not network[1]


def test_redirect_to_unverified_destination_stops(network):
    routes, calls = network
    routes["public.test", "/"] = 302, {"location": "https://internal.test/"}, b""
    result = json.loads(sns.audit_sns_profile("https://public.test/"))
    assert result["status"] == "blocked"
    assert calls == [("GET", "public.test", "/")]


def test_redirect_and_link_request_share_policy(network):
    routes, calls = network
    routes["public.test", "/"] = 302, {"location": "/page", "set-cookie": "id=x"}, b""
    routes["public.test", "/page"] = (200, {}, (
        b'<a href="https://internal.test/">hidden</a><a href="https://other.test/">visible</a>'
    ))
    routes["other.test", "/"] = 302, {"location": "https://error.test/"}, b""
    result = json.loads(sns.audit_sns_profile("https://public.test/"))
    assert result["status"] == "audited" and result["links_skipped"] == 2
    assert calls == [("GET", "public.test", "/"), ("GET", "public.test", "/page")]
    calls.clear()
    result = json.loads(sns.audit_sns_profile("https://public.test/", check_links=True))
    assert result["links_unverified"] == 2 and result["partial"]
    assert calls[2:] == [("HEAD", "other.test", "/")]


@pytest.mark.parametrize("code,headers,body,expected", [
    (404, {}, b"page missing", "unreachable"),
    (503, {}, b"maintenance", "unreachable"),
    (403, {}, b"", "manual_check_required"),
    (200, {}, b"captcha", "manual_check_required"),
    (200, {}, b'<input type="password">', "manual_check_required"),
    (200, {}, b"", "unreachable"),
    (200, {"content-length": "2560000"}, b"small", "unreachable"),
    (200, {"content-encoding": "gzip"}, b"small", "unreachable"),
    (200, {}, b"x" * 65, "unreachable"),
])
def test_incomplete_scan_never_claims_zero_findings(network, monkeypatch, code, headers, body, expected):
    monkeypatch.setattr(sns, "MAX_RESPONSE_BYTES", 64)
    network[0]["public.test", "/"] = code, headers, body
    result = json.loads(sns.audit_sns_profile("https://public.test/"))
    assert result["status"] == expected and "total_findings" not in result


def test_no_implicit_example_or_outside_file(network, tmp_path):
    (tmp_path / "sns_targets.example.json").write_text(
        '{"targets":[{"url":"https://public.test/"}]}', encoding="utf-8",
    )
    assert json.loads(sns.audit_all_sns_targets())["status"] == "not_configured"
    outside = str(tmp_path.parent / "outside.json")
    assert json.loads(sns.load_sns_targets(outside))["status"] == "failed"
    assert not network[1]


@pytest.mark.parametrize("paths,expected", [
    (["/ok"], "complete"), (["/ok", "/limit", "/error"], "partial"),
    (["/limit"], "partial"), (["/error"], "failed"), ([], "not_configured"),
])
def test_batch_status(network, tmp_path, paths, expected):
    routes, calls = network
    routes["public.test", "/ok"] = 200, {}, b'<a href="https://other.test/">test</a>'
    routes["public.test", "/limit"] = 429, {}, b""
    routes["public.test", "/error"] = 500, {}, b""
    targets = [{"url": f"https://public.test{path}"} for path in paths]
    (tmp_path / "sns_targets.json").write_text(json.dumps({"targets": targets}), encoding="utf-8")
    result = json.loads(sns.audit_all_sns_targets())
    assert result["status"] == expected
    assert len(calls) == len(paths)
    if paths:
        assert result["audited_targets"] == paths.count("/ok")
        assert result["manual_targets"] == paths.count("/limit")
        assert result["failed_targets"] == paths.count("/error")
