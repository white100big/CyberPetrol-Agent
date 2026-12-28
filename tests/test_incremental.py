"""정밀·증분 검사와 환경 파일의 실제 Git 상태를 임시 자료로 검증합니다."""

import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from src.tools import local_security as local


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setattr(local.Config, "APP_DATA_DIR", str(tmp_path / "cache"))
    folder = tmp_path / "sample"
    folder.mkdir()
    return folder


def incremental(project, **options):
    return json.loads(local.scan_project_security(str(project), mode="incremental", **options))


def test_incremental_resumes_and_keeps_masked_findings(project):
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    (project / "first.py").write_text(f'key="{key}"', encoding="utf-8")
    (project / "second.py").write_text("eval(x)", encoding="utf-8")
    first = incremental(project, max_files=1)
    assert first["status"] == "partial" and first["coverage"]["remaining"] == 1
    second = incremental(project, max_files=1)
    assert second["status"] == "complete"
    assert second["coverage"]["reused"] == 1
    assert second["summary"]["CRITICAL"] == second["summary"]["HIGH"] == 1
    assert second["findings"][0] == first["findings"][0]
    cache = next(Path(local.Config.APP_DATA_DIR).rglob("*.json")).read_text(encoding="utf-8")
    assert key not in json.dumps(second)
    assert all(s not in cache for s in (key, "first.py", "eval(x)", str(project)))


def test_changed_same_size_deleted_and_invalidated_rules(project, monkeypatch):
    a, b = project / "a.py", project / "b.py"
    a.write_text("eval(x)", encoding="utf-8")
    b.write_text("exec(x)", encoding="utf-8")
    assert incremental(project)["total_findings"] == 2
    a.write_text("run_(x)", encoding="utf-8")
    changed = incremental(project, max_files=1)
    assert changed["total_findings"] == changed["coverage"]["reused"] == 1
    b.unlink()
    deleted = incremental(project)
    assert deleted["status"] == "complete" and deleted["findings"] == []
    cache = next(Path(local.Config.APP_DATA_DIR).rglob("*.json"))
    assert len(json.loads(cache.read_text(encoding="utf-8"))["files"]) == 1
    monkeypatch.setattr(local, "SECRET_RULES", [("HIGH", "시험용 규칙", re.compile("run_"))])
    updated = incremental(project)
    assert updated["coverage"]["reused"] == 0 and updated["total_findings"] == 1


def test_unchanged_cache_does_not_hide_omissions(project):
    (project / "ok.py").touch()
    (project / "bad.py").write_bytes(b"\xff")
    (project / "large.py").write_bytes(b"a" * (local.MAX_FILE_BYTES + 1))
    incremental(project)
    result = incremental(project)
    assert result["status"] == "partial"
    c = result["coverage"]
    assert c["reused"] == c["failed"] == c["skipped"] == 1


def test_deep_mode_ignores_file_and_byte_limits(project):
    (project / "a.py").touch()
    (project / "z.py").write_bytes(b" \n" * local.MAX_FILE_BYTES + b"eval(x)")
    result = json.loads(local.scan_all_workspace_projects(
        str(project.parent), max_files_per_project=1, include_code_risks=True, mode="deep",
    ))
    assert result["status"] == "complete" and result["coverage"]["scanned"] == 2
    assert result["total_summary"]["HIGH"] == 1
    assert result["settings"]["max_file_bytes"] is None
    assert not Path(local.Config.APP_DATA_DIR).exists()


def test_non_repository_checks_individual_paths(project):
    (project / ".gitignore").write_text(".env\n.env.*\n!.env.local\n", encoding="utf-8")
    nested = project / "app"
    nested.mkdir()
    (nested / ".env").touch()
    (nested / ".env.local").touch()
    (nested / ".env.example").touch()
    result = incremental(project)
    assert [row["status"] for row in result["env_checks"]] == ["pattern_only", "no_ignore_pattern"]
    assert result["summary"]["HIGH"] == 1
    assert Path(result["findings"][0]["file"]).name == ".env.local"


def test_git_tracked_ignored_and_unprotected_in_subdirectories(project, monkeypatch):
    (project / ".git").mkdir()
    nested = project / "서비스"
    nested.mkdir()
    for name in (".env", ".env.local", ".env.prod"):
        (nested / name).write_bytes(b"\xff")
    captured = []

    def run(args, **options):
        captured.append(args)
        if "ls-files" in args:
            return SimpleNamespace(returncode=0, stdout="서비스/.env\0".encode())
        assert "check-ignore" in args and "--stdin" in args
        assert options["input"].count(b"\0") == 3
        return SimpleNamespace(returncode=0, stdout="서비스/.env.local\0".encode())

    monkeypatch.setattr(local.subprocess, "run", run)
    result = incremental(project)
    assert len(captured) == 2 and result["status"] == "complete"
    assert [row["status"] for row in result["env_checks"]] == ["tracked", "ignored", "unprotected"]
    assert result["summary"]["CRITICAL"] == result["summary"]["HIGH"] == 1

    def error(*args, **kwargs):
        raise OSError

    monkeypatch.setattr(local.subprocess, "run", error)
    failed = incremental(project)
    assert failed["status"] == "failed" and failed["coverage"]["reasons"]["git_query"] == 3
    assert all(row["status"] == "unknown" for row in failed["env_checks"])


def test_corrupted_cache_and_disabled_code_rules(project):
    (project / "a.py").write_text("eval(x)", encoding="utf-8")
    incremental(project)
    assert incremental(project, include_code_risks=False)["total_findings"] == 0
    cache = next(Path(local.Config.APP_DATA_DIR).rglob("*.json"))
    cache.write_text("broken", encoding="utf-8")
    assert incremental(project)["total_findings"] == 1
    assert json.loads(local.scan_project_security(str(project), mode="bad"))["status"] == "failed"
