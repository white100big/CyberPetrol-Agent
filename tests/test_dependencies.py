"""가상의 의존성과 보안 공지를 사용한 오프라인 대조 검사입니다."""

import json
from pathlib import Path

import pytest

from src.config import Config

from src.tools import dependencies as scanner


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    folder = root / "project"
    folder.mkdir(parents=True)
    monkeypatch.setattr(Config, "WORKSPACE_ROOT", str(root))
    monkeypatch.setattr(Config, "APP_DATA_DIR", str(tmp_path / "local-data"))
    monkeypatch.setattr(Config, "AUDIT_LOG_FILE", str(tmp_path / "events.jsonl"))
    return folder


def _notice(eco="PyPI", name="sample_lib", **fields):
    return {
        "id": "TEST-2026-1",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": eco, "name": name}, **fields}],
    }


def _run(project, feed):
    path = project / "advisories.json"
    path.write_text(json.dumps(feed), encoding="utf-8")
    return json.loads(scanner.scan_dependencies("project", "advisories.json"))


def test_local_feed_optional_and_explicit_missing_fails(project):
    (project / "requirements.txt").write_text("sample-lib==1.1\n", encoding="utf-8")
    result = json.loads(scanner.scan_dependencies("project"))
    assert result["status"] == "not_configured" and result["total_packages"] == 1
    assert json.loads(scanner.scan_dependencies("project", "missing.json"))["status"] == "failed"
    local = Path(Config.APP_DATA_DIR)
    local.mkdir()
    (local / "advisories.json").write_text(json.dumps([_notice(versions=["1.1.0"])]), encoding="utf-8")
    result = json.loads(scanner.scan_dependencies(str(project)))
    assert result["status"] == "complete" and result["summary"]["HIGH"] == 1


def test_uv_and_declarations_deduplicate_packages(project):
    (project / "uv.lock").write_text(
        '[[package]]\nname = "myproject"\nsource = {editable = "."}\n'
        '[[package]]\nname = "sample.lib"\nversion = "1.2.1"\n', encoding="utf-8",
    )
    (project / "pyproject.toml").write_text(
        '[project]\ndependencies = ["sample_lib>=1"]\n'
        '[project.optional-dependencies]\ndev = ["extra==2.0"]\n', encoding="utf-8",
    )
    (project / "requirements.txt").write_text("sample-lib==1.2.1\n", encoding="utf-8")
    notice = _notice(versions=["1.2.1"])
    result = _run(project, {"vulns": [notice, notice]})
    assert result["status"] == "complete" and result["total_findings"] == 1
    assert result["total_packages"] == result["checked_packages"] == 2
    assert result["findings"][0]["file"] == "uv.lock"


@pytest.mark.parametrize("version, affected", [
    ("0.9", True), ("1.0", False), ("1.1", False), ("2.0", True), ("2.1", True), ("2.1.post1", False),
])
def test_pypi_range_boundaries(project, version, affected):
    events = [{"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"}, {"last_affected": "2.1"}]
    (project / "requirements.txt").write_text(f"# 설명\nSample-Lib=={version}  # 고정\n", encoding="utf-8")
    result = _run(project, [_notice(ranges=[{"type": "ECOSYSTEM", "events": events}])])
    assert result["status"] == "complete"
    assert result["total_findings"] == int(affected)
    if affected:
        assert result["findings"][0]["line"] == 2


def test_npm_scoped_package_and_prerelease(project):
    lock = {"packages": {
        "": {"name": "app"},
        "node_modules/@org/app": {"version": "1.0.0-beta.2"},
        "node_modules/other/node_modules/@org/app": {"version": "1.0.0-beta.10"},
        "node_modules/other": {"version": "1.0.0"},
    }}
    (project / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    interval = {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0-beta.10"}]}
    notice = _notice("npm", "@org/app", ranges=[interval])
    notice["database_specific"]["severity"] = "MODERATE"
    result = _run(project, notice)
    assert result["status"] == "complete" and result["checked_packages"] == 3
    assert result["summary"]["MEDIUM"] == 1
    assert result["findings"][0]["evidence"].endswith("-beta.2")


def test_legacy_package_lock_and_withdrawn_notice(project):
    lock = {"dependencies": {"outer": {"version": "2.0.0", "dependencies": {"inner": {"version": "1.0.0"}}}}}
    (project / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    notice = _notice("npm", "inner", versions=["1.0.0"])
    notice.pop("database_specific")
    withdrawn = dict(_notice("npm", "outer", versions=["2.0.0"]), withdrawn="2025-01-01T00:00:00Z")
    result = _run(project, [notice, withdrawn])
    assert result["checked_packages"] == 2 and result["summary"]["UNKNOWN"] == 1
    assert result["total_findings"] == 1


def test_unsupported_inputs_not_treated_as_clear(project):
    text = "sample-lib==1.0\nother>=1.0\ninvalid @ https://example.invalid/path/token-secret\n-r other.txt\n"
    (project / "requirements.txt").write_text(text, encoding="utf-8")
    interval = {"type": "GIT", "events": [{"introduced": "0"}]}
    result = _run(project, [_notice(ranges=[interval])])
    assert result["status"] == "partial" and len(result["unresolved"]) == 3
    assert result["checked_packages"] == 0 and result["issues"]
    assert "token-secret" not in json.dumps(result)


def test_local_scope_links_and_size_limits(project, monkeypatch, tmp_path):
    manifest = project / "requirements.txt"
    manifest.write_text("sample-lib==1.0\n", encoding="utf-8")
    external = tmp_path / "outside.json"
    external.write_text(json.dumps(_notice(versions=["1.0"])), encoding="utf-8")
    assert json.loads(scanner.scan_dependencies("project", str(external)))["status"] == "failed"
    assert json.loads(scanner.scan_dependencies("../outside"))["status"] == "failed"
    with monkeypatch.context() as patch:
        patch.setattr(scanner, "_MANIFEST_LIMIT", 5)
        assert _run(project, _notice(versions=["1.0"]))["status"] == "failed"
    with monkeypatch.context() as patch:
        patch.setattr(scanner, "_FEED_LIMIT", 5)
        assert _run(project, _notice(versions=["1.0"]))["status"] == "failed"
    with monkeypatch.context() as patch:
        patch.setattr(scanner, "_linked", lambda info: True)
        assert _run(project, _notice(versions=["1.0"]))["status"] == "failed"


def test_bad_data_does_not_hide_other_findings(project):
    (project / "requirements.txt").write_text("sample-lib==1.0", encoding="utf-8")
    (project / "package-lock.json").write_text("{", encoding="utf-8")
    result = _run(project, [{}, _notice(versions=["1.0"])])
    assert result["status"] == "partial" and result["total_findings"] == 1
    assert _run(project, [])["status"] == "failed"
