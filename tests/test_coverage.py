"""임시 프로젝트에서 검사 범위와 심각도별 집계를 검증합니다."""

import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from src.tools import local_security as local


def test_workspace_reports_budget_without_marking_clean(tmp_path):
    project = tmp_path / "large"
    project.mkdir()
    for index in range(151):
        (project / f"{index:03}.py").write_text("x = 0", encoding="utf-8")
    result = json.loads(local.scan_all_workspace_projects(str(tmp_path)))
    assert result["status"] == "partial"
    assert result["clean_projects"] == 0
    assert result["partial_projects"] == 1
    assert result["disabled_rules"] == ["code_risk"]
    coverage = result["projects"][0]["coverage"]
    assert coverage == result["coverage"]
    assert coverage["eligible"] == 151 and coverage["scanned"] == 150
    assert coverage["remaining"] == coverage["reasons"]["file_limit"] == 1


def test_preserves_all_findings_and_prioritizes_critical(tmp_path):
    project = tmp_path / "example"
    project.mkdir()
    token = "AKIA" + "ABCDEFGHIJKLMNOP"
    (project / "app.py").write_text('host = "0.0.0.0"\n' * 81 + f'key = "{token}"', encoding="utf-8")
    raw = local.scan_all_workspace_projects(str(tmp_path), include_code_risks=True)
    result = json.loads(raw)
    assert token not in raw
    assert result["status"] == "complete"
    assert len(result["projects"][0]["findings"]) == 82
    assert result["risky_projects"][0]["top_findings"][0]["severity"] == "CRITICAL"


def test_failed_empty_and_oversized_are_visible(tmp_path):
    for name in ("broken", "empty", "oversized", "normal"):
        (tmp_path / name).mkdir()
    (tmp_path / "broken" / "app.py").write_bytes(b"\xff")
    (tmp_path / "normal" / "app.py").write_bytes(b"pass")
    (tmp_path / "oversized" / "app.py").write_bytes(b"a" * (local.MAX_FILE_BYTES + 1))
    result = json.loads(local.scan_all_workspace_projects(str(tmp_path)))
    assert result["status"] == "partial"
    assert result["clean_projects"] == result["complete_projects"] == result["failed_projects"] == 1
    assert result["partial_projects"] == 2
    assert result["coverage"]["failed"] == result["coverage"]["skipped"] == 1
    assert result["coverage"]["reasons"] == {"decode": 1, "no_eligible_files": 1, "oversized": 1}


def test_file_read_error_records_only_reason(tmp_path, monkeypatch):
    path = tmp_path / "a.py"
    path.touch()
    (tmp_path / "b.py").touch()
    original = Path.read_text

    def read_text(self, *args, **kwargs):
        if self == path:
            raise PermissionError("결과에 기록하지 않는 예외 원문")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)
    raw = local.scan_project_security(str(tmp_path))
    assert "예외 원문" not in raw
    result = json.loads(raw)
    assert result["status"] == "partial"
    assert result["coverage"]["reasons"]["file_read"] == 1


@pytest.mark.parametrize("is_folder", [False, True])
def test_windows_reparse_point_is_excluded(tmp_path, monkeypatch, is_folder):
    target = tmp_path / ("link" if is_folder else "app.py")
    if is_folder:
        target.mkdir()
        (target / "app.py").touch()
    else:
        target.touch()
    original = Path.lstat

    def lstat(self):
        info = original(self)
        if self == target:
            return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return info

    monkeypatch.setattr(Path, "lstat", lstat)
    result = json.loads(local.scan_project_security(str(tmp_path)))
    assert result["coverage"]["reasons"]["link"] == 1
    assert result["scanned_files"] == 0
    assert result["status"] == "partial"


def test_invalid_paths_and_limit_fail_explicitly(tmp_path):
    missing = str(tmp_path / "missing")
    for raw in (
        local.scan_project_security(missing),
        local.scan_all_workspace_projects(missing),
        local.scan_project_security(str(tmp_path), max_files=0),
    ):
        data = json.loads(raw)
        assert data["status"] == "failed" and data["error"]
        assert data["coverage"]["failed"] == 1
