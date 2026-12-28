"""티켓과 감시기, 관제판을 합성 프로젝트에서 검증합니다."""

import json
from pathlib import Path

from src import operations
from src.config import Config
from src.patrol import run_patrol
from src.watcher import watch


def sample():
    project = Path(Config.WORKSPACE_ROOT) / "local-sample"
    project.mkdir(parents=True)
    path = project / "app.py"
    path.write_text("bind='0.0.0.0'", encoding="utf-8")
    return path


def test_ticket_recheck_and_recurrence():
    path = sample()
    result = run_patrol(mode="deep", local_only=True)
    assert result.get("dashboard_path")
    state = json.loads(operations.get_history())
    issue = state["issues"][0]["issue_id"]
    ticket = json.loads(operations.issue_ticket(issue))
    assert ticket["issued"]
    assert not json.loads(operations.issue_ticket(issue))["issued"]
    key = ticket["ticket_id"]
    assert json.loads(operations.mark_ready(key))["status"] == "ready"
    assert "error" in json.loads(operations.mark_ready(key))
    run_patrol(mode="quick", local_only=True)
    assert "재검증 대기" in Path(ticket["path"]).read_text(encoding="utf-8")
    run_patrol(mode="deep", local_only=True)
    assert "조치 대기" in Path(ticket["path"]).read_text(encoding="utf-8")
    json.loads(operations.mark_ready(key))
    path.write_text("pass", encoding="utf-8")
    checked = run_patrol(mode="deep", local_only=True)
    assert checked["changes"]["resolved"] == 1
    report = json.loads(Path(checked["summary_path"]).read_text(encoding="utf-8"))
    assert report["tickets"][0]["status"] == "verified"
    assert "재검증 완료" in Path(ticket["path"]).read_text(encoding="utf-8")
    assert "error" in json.loads(operations.issue_ticket(issue))
    path.write_text("bind='0.0.0.0'", encoding="utf-8")
    assert run_patrol(mode="deep", local_only=True)["changes"]["reopened"] == 1
    assert json.loads(operations.issue_ticket(issue))["ticket_id"] != key


def test_watch_once_and_export(monkeypatch):
    sample()
    results = list(watch(cycles=1))
    assert len(results) == 1
    assert results[0]["mode"] == "incremental"
    assert results[0]["sources"]["github"] == "not_requested"
    html = Path(results[0]["dashboard_path"]).read_text(encoding="utf-8")
    assert "local-sample" in html
    assert "script>" not in html.lower()


def test_unrecognized_ticket_does_not_write():
    assert "error" in json.loads(operations.issue_ticket("unknown"))
    assert "error" in json.loads(operations.mark_ready("unknown"))
    assert not list(Path(Config.REPORTS_DIR).glob("patch_ticket_*"))

def test_ticket_id_not_linked_to_previous_cycle():
    from src.dashboard import render_dashboard
    html = render_dashboard({
        "issues": [{"issue_id": "abc", "project": "demo", "rule": "test", "state": "open", "severity": "LOW"}],
        "tickets": [{"issue_id": "abc", "ticket_id": "ticket-for-old-cycle", "status": "verified"}],
    })
    assert "연결 없음" in html
    assert html.count("ticket-for-old-cycle") == 1
