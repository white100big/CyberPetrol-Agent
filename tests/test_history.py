"""모의 프로젝트에서 경보 중복·재발과 재검증 조건을 검사합니다."""

import json
from pathlib import Path

from src.config import Config
from src.history import history, record_run
from src.patrol import run_patrol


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
