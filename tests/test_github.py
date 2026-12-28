"""GitHub 권한, 페이지 범위, 설정 조회 실패를 외부 통신 없이 검증합니다."""

import json
from urllib.parse import parse_qs

import pytest

from src.config import Config
from src.tools import github_security as gh


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def reject(*args, **kwargs):
        pytest.fail("실제 GitHub 요청은 허용하지 않습니다.")

    monkeypatch.setattr(gh, "_gh_api_json", reject)
    monkeypatch.setattr(gh, "_http_api_json", reject)
    monkeypatch.setattr(Config, "GITHUB_USERNAME", "")


def _repo(name="app", owner="team", private=False):
    return {
        "owner": {"login": owner}, "name": name, "full_name": f"{owner}/{name}",
        "default_branch": "main", "private": private,
    }


def _ok(data):
    return True, data, "gh_cli"


def _fail():
    return False, "HTTP 403 비공개 응답", "failed"


def test_unconfigured_and_invalid_inputs_do_not_send_requests():
    assert json.loads(gh.audit_github_account())["status"] == "not_configured"
    assert json.loads(gh.audit_github_account("team", -1))["status"] == "failed"
    assert json.loads(gh.audit_github_repository("team", "bad/name"))["status"] == "failed"


def test_unrelated_session_only_uses_public_target(monkeypatch):
    def api(endpoint):
        if endpoint == "user":
            return _ok({"login": "other"})
        assert endpoint.startswith("users/team/repos?type=owner")
        return _ok([_repo(), _repo(owner="other"), _repo("hidden", private=True)])

    monkeypatch.setattr(gh, "_github_get", api)
    result = json.loads(gh.audit_github_account("team"))
    assert result["access_scope"] == "public_only" and result["status"] == "partial"
    assert result["checked_repos"] == 1 and result["excluded_repos"] == 2
    assert result["private_repos"] == 0 and result["inspected_repos"] == 0


@pytest.mark.parametrize("limit,count,truncated", [(0, 103, False), (30, 30, True), (100, 100, True), (103, 103, False)])
def test_owned_pages_and_limits(monkeypatch, limit, count, truncated):
    records = [_repo(f"project{i}") for i in range(103)]

    def api(endpoint):
        if endpoint == "user":
            return _ok({"login": "TEAM"})
        path, query = endpoint.split("?")
        values = parse_qs(query)
        assert path == "user/repos" and values["affiliation"] == ["owner"]
        size, page = int(values["per_page"][0]), int(values["page"][0])
        assert 0 < size <= 100
        return _ok(records[(page - 1) * size:page * size])

    monkeypatch.setattr(gh, "_github_get", api)
    result = json.loads(gh.audit_github_account("team", limit=limit))
    assert result["status"] == ("partial" if truncated else "complete")
    assert result["checked_repos"] == count and result["truncated"] is truncated
    assert result["access_scope"] == "owned" and result["repository_audits"] == []


def test_private_scope_is_not_assumed(monkeypatch):
    def api(endpoint):
        if endpoint == "user":
            return _ok({"login": "team", "owned_private_repos": 5})
        return _ok([_repo(private=True)])

    monkeypatch.setattr(gh, "_github_get", api)
    result = json.loads(gh.audit_github_account("team"))
    assert result["status"] == "partial" and result["private_repos"] == 1


def test_failed_page_keeps_successful_results(monkeypatch):
    def api(endpoint):
        if endpoint == "user":
            return _ok({"login": "team"})
        if endpoint.endswith("&page=1"):
            return _ok([_repo(f"project{i}") for i in range(100)])
        return _fail()

    monkeypatch.setattr(gh, "_github_get", api)
    result = json.loads(gh.audit_github_account("team", limit=0))
    assert result["checked_repos"] == 100 and result["truncated"]
    assert result["status"] == "partial"


def test_unavailable_list_is_failed(monkeypatch):
    monkeypatch.setattr(gh, "_github_get", lambda endpoint: _fail())
    result = json.loads(gh.audit_github_account("team"))
    assert result["status"] == "failed"
    assert "비공개 응답" not in result["error"]


def test_deep_inspects_each_owned_repository_once(monkeypatch):
    def api(endpoint):
        if endpoint == "user":
            return _ok({"login": "team"})
        if endpoint.startswith("user/repos?"):
            return _ok([_repo(), _repo(), _repo(owner="other"), _repo("private", private=True)])
        if endpoint == "repos/team/app":
            return _ok(_repo())
        if endpoint.startswith("repos/team/app/") or endpoint == "repos/team/private":
            return _fail()
        pytest.fail(f"허용되지 않은 요청 {endpoint}")

    monkeypatch.setattr(gh, "_github_get", api)
    result = json.loads(gh.audit_github_account("team", deep=True))
    assert result["status"] == "partial"
    assert result["checked_repos"] == 2 and result["inspected_repos"] == 1
    assert [item["status"] for item in result["repository_audits"]] == ["partial", "failed"]


def test_failed_calls_never_create_missing_settings(monkeypatch):
    def api(endpoint):
        return _ok(_repo()) if endpoint == "repos/team/app" else _fail()

    monkeypatch.setattr(gh, "_github_get", api)
    result = json.loads(gh.audit_github_repository("team", "app"))
    assert result["status"] == "partial" and not result["findings"]
    assert result["branch_protected"] is None and result["failed_workflow_runs"] is None
    assert result["dependabot_security_updates"] is None
    assert set(result["unknown_checks"]) == {
        "root_contents", "branch_protection", "dependabot_security_updates", "actions",
    }


@pytest.mark.parametrize("enabled,paused,state,count", [
    (True, False, "enabled", 0), (False, False, "disabled", 1), (True, True, "paused", 1),
])
def test_security_updates_are_independent_of_configuration_file(monkeypatch, enabled, paused, state, count):
    routes = {
        "repos/team/app": {**_repo(), "default_branch": "release/v2"},
        "repos/team/app/contents": [{"name": ".gitignore"}, {"name": ".github", "type": "dir"}],
        "repos/team/app/contents/.github": [{"name": "SECURITY.md"}],
        "repos/team/app/automated-security-fixes": {"enabled": enabled, "paused": paused},
        "repos/team/app/branches/release%2Fv2": {"name": "release/v2", "protected": True},
        "repos/team/app/actions/runs?per_page=5": {"workflow_runs": []},
    }
    monkeypatch.setattr(gh, "_github_get", lambda endpoint: _ok(routes[endpoint]))
    result = json.loads(gh.audit_github_repository("team", "app"))
    assert result["status"] == "complete" and result["total_findings"] == count
    assert result["repository_security_policy"] is True
    assert result["dependabot_security_updates"] == state


def test_different_repository_is_rejected(monkeypatch):
    monkeypatch.setattr(gh, "_github_get", lambda endpoint: _ok(_repo(owner="other")))
    result = json.loads(gh.audit_github_repository("team", "app"))
    assert result["status"] == "failed" and "total_findings" not in result
