"""통합 순찰의 판정과 마스킹 경계를 확인합니다."""

import json
from pathlib import Path

import pytest

from src import operations
from src.cli import _finish
from src.config import Config
from src.patrol import run_patrol
from src.hooks.audit_log import audited


def sample():
    project = Path(Config.WORKSPACE_ROOT) / "sample"
    project.mkdir(parents=True)
    (project / "plain.py").write_text("pass", encoding="utf-8")
    return project


def test_full_patrol_keeps_local_results_on_failure(monkeypatch):
    sample()
    monkeypatch.setattr(operations, "audit_github_account", lambda *a, **kw: '{"error":"offline"}')
    monkeypatch.setattr(operations, "audit_all_sns_targets", lambda: json.dumps({
        "status": "partial", "results": [{"status": "manual_check_required"}],
    }))
    result = run_patrol()
    assert result["status"] == "partial"
    assert result["sources"]["github"] == "failed"
    assert "미산정" in Path(result["report_path"]).read_text(encoding="utf-8")
    body = json.loads(Path(result["details_path"]).read_text(encoding="utf-8"))
    assert body["details"]["local"]["complete_projects"] == 1
    with pytest.raises(SystemExit) as err:
        _finish(result)
    assert err.value.code == 2


def test_local_only_and_audit(monkeypatch):
    sample()
    monkeypatch.setattr(operations, "audit_github_account", lambda *a, **kw: pytest.fail("외부 요청"))
    result = run_patrol(local_only=True)
    assert result["status"] == "complete"
    events = [json.loads(row) for row in Path(Config.AUDIT_LOG_FILE).read_text(encoding="utf-8").splitlines()]
    assert any(e["tool"] == "full-patrol" and e["run_id"] == result["run_id"] for e in events)
    assert "result_preview" not in events[-1]


def test_sensitive_output_is_filtered():
    mail = "person" + "@example.invalid"
    phone = "010-" + "1234-5678"
    text = f"{mail} {phone} https://example.invalid/?p=private"
    path = json.loads(operations.generate_unified_security_report(local_summary=text))["report_path"]
    output = Path(path).read_text(encoding="utf-8") + audited(lambda: json.dumps({"message": text}))()
    output += Path(Config.AUDIT_LOG_FILE).read_text(encoding="utf-8")
    for raw in (mail, phone, "p=private"):
        assert raw not in output


def test_audit_failure_is_visible(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "AUDIT_LOG_FILE", str(tmp_path))
    assert "audit_warning" in json.loads(audited(lambda: "{}")())


def test_sdk_and_mcp_cannot_approve():
    from src import mcp_server, main
    assert not hasattr(mcp_server, "cyberpetrol_apply_gitignore_fix")
    assert not hasattr(main, "apply_approved_gitignore_fix")

def test_deep_mode_turns_on_repository_and_code_checks(monkeypatch):
    project = sample()
    (project / "bind.py").write_text("ip = '0.0.0.0'", encoding="utf-8")
    calls = []

    def github(username, limit, deep):
        calls.append((username, limit, deep))
        return '{"status":"complete","checked_repos":1,"inspected_repos":1}'

    monkeypatch.setattr(operations, "audit_github_account", github)
    monkeypatch.setattr(operations, "audit_all_sns_targets", lambda: '{"status":"not_configured"}')
    res = run_patrol(username="demo", mode="deep")
    assert calls == [("demo", 0, True)]
    assert res["status"] == "partial"
    data = json.loads(Path(res["details_path"]).read_text(encoding="utf-8"))
    assert data["details"]["local"]["total_summary"]["LOW"] == 1


def test_incremental_patrol_resumes():
    project = sample()
    (project / "next.py").write_text("pass", encoding="utf-8")
    opts = dict(mode="incremental", max_files_per_project=1, local_only=True)
    assert run_patrol(**opts)["status"] == "partial"
    assert run_patrol(**opts)["status"] == "complete"

def test_dependency_option_writes_local_history():
    project = sample()
    (project / "requirements.txt").write_text("demo==1.0.0", encoding="utf-8")
    data = Path(Config.APP_DATA_DIR)
    data.mkdir(exist_ok=True)
    (data / "advisories.json").write_text(json.dumps([{
        "id": "LOCAL-EXAMPLE", "affected": [{
            "package": {"name": "demo", "ecosystem": "PyPI"}, "versions": ["1.0.0"],
        }],
    }]), encoding="utf-8")
    result = run_patrol(local_only=True, dependencies=True)
    assert result["sources"]["dependencies"] == "complete"
    assert "LOCAL-EXAMPLE" in Path(result["report_path"]).read_text(encoding="utf-8")
    assert json.loads(operations.get_history())["issues"][0]["source"] == "dependencies"


def test_absent_feed_does_not_claim_success():
    sample()
    result = run_patrol(local_only=True, dependencies=True)
    assert result["status"] == "partial"
    assert result["sources"]["dependencies"] == "not_configured"


def test_six_specialists_without_approval_tools():
    from src.main import get_agent_config
    agents = get_agent_config(is_web=True, provider="gemini").subagents
    assert len({agent.name for agent in agents}) == 6
    for agent in agents:
        assert agent.tools
        assert operations.approve_remediation_plan not in agent.tools
        assert operations.apply_approved_gitignore_fix not in agent.tools
