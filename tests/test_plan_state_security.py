"""반려된 계획의 직접 실행과 잘못된 작업 유형을 차단하는 회귀 검사입니다."""

import json

import pytest

from src.config import Config
from src.tools.plan_approve import create_remediation_plan, apply_approved_gitignore_fix


@pytest.mark.parametrize("status", ["rejected", "needs_review", "approved", "unknown", None])
def test_disallowed_plan_state_never_writes(tmp_path, monkeypatch, status):
    monkeypatch.setattr(Config, "PLANS_DIR", str(tmp_path / "plans"))
    monkeypatch.setattr(Config, "REPORTS_DIR", str(tmp_path / "reports"))
    target = tmp_path / ".gitignore"
    target.write_text("original\n", encoding="utf-8")
    created = json.loads(create_remediation_plan("gitignore_fix", str(target), "검사", "검사"))
    plan = created["plan"]
    plan["status"] = status
    from pathlib import Path
    Path(created["plan_file"]).write_text(json.dumps(plan), encoding="utf-8")
    result = json.loads(apply_approved_gitignore_fix(plan["plan_id"], approved=True))
    assert result["applied"] is False
    assert target.read_text(encoding="utf-8") == "original\n"
    assert not target.with_name(".gitignore.bak").exists()


@pytest.mark.parametrize("action, status, allowed", [
    ("gitignore_fix", "pending_approval", True),
    ("gitignore_fix", "applying", True),
    ("other_action", "pending_approval", False),
])
def test_plan_action_and_office_handoff(tmp_path, monkeypatch, action, status, allowed):
    from pathlib import Path
    monkeypatch.setattr(Config, "PLANS_DIR", str(tmp_path / "plans"))
    monkeypatch.setattr(Config, "REPORTS_DIR", str(tmp_path / "reports"))
    target = tmp_path / ".gitignore"
    created = json.loads(create_remediation_plan(action, str(target), "검사", "검사"))
    plan = created["plan"]
    plan["status"] = status
    Path(created["plan_file"]).write_text(json.dumps(plan), encoding="utf-8")
    result = json.loads(apply_approved_gitignore_fix(plan["plan_id"], approved=True))
    assert result["applied"] is allowed
    assert target.exists() is allowed
