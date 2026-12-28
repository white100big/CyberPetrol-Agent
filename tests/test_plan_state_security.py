"""반려된 계획의 직접 실행과 잘못된 작업 유형을 차단하는 회귀 검사입니다."""

import json
from pathlib import Path

import pytest

from src.config import Config
from src.tools.plan_approve import (
    apply_approved_gitignore_fix,
    approve_remediation_plan,
    create_remediation_plan,
)


@pytest.mark.parametrize("status", ["rejected", "needs_review", "approved", "applying", "pending_approval", "applied", "unknown", None])
def test_disallowed_plan_state_never_writes(tmp_path, monkeypatch, status):
    monkeypatch.setattr(Config, "WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(Config, "PLANS_DIR", str(tmp_path / "plans"))
    monkeypatch.setattr(Config, "REPORTS_DIR", str(tmp_path / "reports"))
    target = tmp_path / ".gitignore"
    target.write_text("original\n", encoding="utf-8")
    created = json.loads(create_remediation_plan("gitignore_fix", str(target), "검사", "검사"))
    plan = created["plan"]
    plan["status"] = status
    Path(created["plan_file"]).write_text(json.dumps(plan), encoding="utf-8")
    result = json.loads(apply_approved_gitignore_fix(plan["plan_id"], approved=True))
    assert result["applied"] is False
    assert target.read_text(encoding="utf-8") == "original\n"
    assert not (tmp_path / "plans" / "backups").exists()


@pytest.mark.parametrize("status, allowed", [
    ("approved", True),
    ("applying", True),
    ("pending_approval", False),
    ("rejected", False),
    ("needs_review", False),
])
def test_plan_action_and_office_handoff(tmp_path, monkeypatch, status, allowed):
    monkeypatch.setattr(Config, "WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(Config, "PLANS_DIR", str(tmp_path / "plans"))
    monkeypatch.setattr(Config, "REPORTS_DIR", str(tmp_path / "reports"))
    target = tmp_path / ".gitignore"
    created = json.loads(create_remediation_plan("gitignore_fix", str(target), "검사", "검사"))
    plan = created["plan"]
    assert json.loads(approve_remediation_plan(plan["plan_id"], plan["digest"]))["approved"]
    plan["status"] = status
    Path(created["plan_file"]).write_text(json.dumps(plan), encoding="utf-8")
    result = json.loads(apply_approved_gitignore_fix(plan["plan_id"], approved=True))
    assert result["applied"] is allowed
    assert target.exists() is allowed
