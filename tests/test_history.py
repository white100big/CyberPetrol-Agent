"""모의 프로젝트에서 경보 중복·재발과 재검증 조건을 검사합니다."""

import hashlib
import json
from pathlib import Path

import pytest

from src import operations
from src.config import Config
from src.hooks.audit_log import audited
from src.history import history, record_run
from src.patrol import run_patrol
from src.tools import local_security


def project():
    folder = Path(Config.WORKSPACE_ROOT) / "history-demo"
    folder.mkdir(parents=True)
    path = folder / "app.py"
    path.write_text("ip='0.0.0.0'\n" * 2, encoding="utf-8")
    return path


def scan(mode="deep", **options):
    return run_patrol(local_only=True, mode=mode, **options)


def test_group_lifecycle():
    path = project()
    assert scan()["changes"]["new"] == 1
    item = json.loads(history())["issues"][0]
    assert item["lines"] == [1, 2]
    path.write_text("\n\nip='0.0.0.0'", encoding="utf-8")
    assert scan()["changes"]["ongoing"] == 1
    assert json.loads(history())["issues"][0]["lines"] == [3]
    path.write_text("pass", encoding="utf-8")
    assert scan("quick")["changes"]["resolved"] == 0
    assert scan("incremental")["changes"]["resolved"] == 0
    assert scan()["changes"]["resolved"] == 1
    path.write_text("ip='0.0.0.0'", encoding="utf-8")
    assert scan()["changes"]["reopened"] == 1
    row = json.loads(history())["issues"][0]
    assert row["issue_id"] == item["issue_id"] and row["reopened"] == 1


def test_partial_does_not_resolve():
    path = project()
    scan()
    path.write_bytes(b"\xff")
    assert scan()["changes"]["resolved"] == 0
    assert json.loads(history())["totals"]["open"] == 1


def test_run_idempotent_and_no_raw_content():
    path = project()
    token = "AKIA" + "ABCDEFGHIJKLMNOP"
    path.write_text(token, encoding="utf-8")
    res = scan()
    data = json.loads(Path(res["details_path"]).read_text(encoding="utf-8"))
    assert record_run(res, data["details"], "deep") == res["changes"]
    assert len(json.loads(history())["runs"]) == 1
    assert token.encode() not in (Path(Config.APP_DATA_DIR) / "patrol.sqlite3").read_bytes()


def test_no_db_keeps_report(tmp_path, monkeypatch):
    project()
    import sqlite3
    import src.patrol as patrol

    def fail(*args):
        raise sqlite3.OperationalError()

    monkeypatch.setattr(patrol, "record_run", fail)
    res = scan()
    assert res["status"] == "partial" and "history_warning" in res
    assert Path(res["details_path"]).is_file()


def test_ordinary_location_preserves_existing_identity():
    path = project()
    scan()
    item = json.loads(history())["issues"][0]
    key = ["local", str(path.parent), path.name, item["category"], item["rule"]]
    assert item["issue_id"] == hashlib.sha256(json.dumps(key, ensure_ascii=False).encode()).hexdigest()[:24]


def test_redacted_projects_and_files_remain_distinct():
    root = Path(Config.WORKSPACE_ROOT)
    paths = []
    for user in ("first", "second"):
        folder = root / (user + "@example.invalid")
        folder.mkdir(parents=True)
        for name in ("one", "two"):
            path = folder / (name + "@example.invalid.py")
            path.write_text("ip='0.0.0.0'", encoding="utf-8")
            paths.append(path)
    res = scan()
    assert res["changes"]["new"] == 4
    data = Path(res["details_path"]).read_text(encoding="utf-8")
    projects = json.loads(data)["details"]["local"]["projects"]
    assert len({p["target_id"] for p in projects}) == 2
    assert len({f["file_id"] for p in projects for f in p["findings"]}) == 4
    assert "@example.invalid" not in data
    assert b"@example.invalid" not in (Path(Config.APP_DATA_DIR) / "patrol.sqlite3").read_bytes()
    paths[0].write_text("pass", encoding="utf-8")
    assert scan()["changes"] == {"new": 0, "ongoing": 3, "resolved": 1, "reopened": 0}


def test_redacted_project_preserves_dependency_scan():
    folder = Path(Config.WORKSPACE_ROOT) / "first@example.invalid"
    folder.mkdir(parents=True)
    (folder / "requirements.txt").write_text("sample==1.0\n", encoding="utf-8")
    feed = Path(Config.APP_DATA_DIR) / "advisories.json"
    feed.parent.mkdir(parents=True)
    feed.write_text(json.dumps([{
        "id": "TEST-123", "affected": [{"package": {"ecosystem": "PyPI", "name": "sample"}, "versions": ["1.0"]}],
    }]), encoding="utf-8")
    res = scan(dependencies=True)
    assert res["sources"]["dependencies"] == "complete"
    assert json.loads(history())["issues"][0]["source"] == "dependencies"
    assert "first@example.invalid" not in Path(res["details_path"]).read_text(encoding="utf-8")


def test_sns_identical_registrations_and_redacted_query_strings(monkeypatch):
    project().write_text("pass", encoding="utf-8")
    item = {"target_name": "예제", "status": "audited", "total_findings": 1,
            "findings": [{"severity": "MEDIUM", "rule": "예시 경보"}]}
    results = [dict(item, url="https://example.invalid/?person=" + suffix)
               for suffix in ("first", "first", "second")]
    monkeypatch.setattr(operations, "audit_all_sns_targets", audited(lambda: json.dumps({
        "status": "complete", "total_targets": len(results), "results": results,
    })))
    monkeypatch.setattr(operations, "audit_github_account", lambda *a, **kw: '{"status":"complete"}')
    res = run_patrol()
    assert res["changes"]["new"] == 2 and res["status"] == "complete"
    assert "중복 제외 2개" in Path(res["report_path"]).read_text(encoding="utf-8")
    assert "person=" not in Path(res["details_path"]).read_text(encoding="utf-8")
    assert run_patrol()["changes"]["ongoing"] == 2
    assert [i["occurrences"] for i in json.loads(history())["issues"]] == [2, 2]


def test_tracked_env_needs_confirmed_git_untracking(monkeypatch):
    folder = project().parent
    path = folder / ".env"
    path.touch()
    monkeypatch.setattr(local_security, "_nearest_repository", lambda *args: folder)
    monkeypatch.setattr(local_security, "_git_files", lambda *args: ({Path(".env")}, set()))
    assert scan()["changes"]["new"] == 2
    path.unlink()
    assert scan()["changes"]["resolved"] == 0
    path.touch()
    with monkeypatch.context() as patch:
        patch.setattr(local_security, "_nearest_repository", lambda *args: None)
        patch.setattr(local_security, "_ignore_hint", lambda *args: True)
        assert scan()["changes"]["resolved"] == 0
    monkeypatch.setattr(local_security, "_git_files", lambda *args: (set(), {Path(".env")}))
    assert scan()["changes"]["resolved"] == 1
    assert json.loads(history("resolved"))["issues"][0]["category"] == "env_git_tracked"


@pytest.mark.parametrize("suffix", [".md", ".json"])
def test_report_failure_updates_final_history(monkeypatch, suffix):
    project()
    original = Path.write_text

    def write(path, *args, **kwargs):
        if path.parent == Path(Config.REPORTS_DIR) and path.suffix == suffix:
            raise OSError("보고서 저장 실패 모의 시험")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", write)
    result = scan()
    run = json.loads(history())["runs"][0]
    assert run["run_id"] == result["run_id"]
    assert run["status"] == result["status"] == "failed"
    assert run["changes"]["new"] == 1
