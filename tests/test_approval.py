"""임시 작업 공간에서 승인과 적용의 일관성을 검증합니다."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
from threading import Barrier

import pytest

from src.config import Config
from src.tools import plan_approve as engine


@pytest.fixture
def target(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    monkeypatch.setattr(Config, "WORKSPACE_ROOT", str(root))
    monkeypatch.setattr(Config, "PLANS_DIR", str(tmp_path / "plans"))
    monkeypatch.setattr(Config, "AUDIT_LOG_FILE", str(tmp_path / "audit.jsonl"))
    return root / ".gitignore"


def _create(target, description="보완"):
    result = json.loads(engine.create_remediation_plan("gitignore_fix", str(target), description, "사용자 임의 변경문"))
    assert result["created"]
    return result["plan"]


def _approve(plan):
    result = json.loads(engine.approve_remediation_plan(plan["plan_id"], plan["digest"]))
    assert result["approved"]


def _apply(plan):
    return json.loads(engine.apply_approved_gitignore_fix(plan["plan_id"], approved=True))


def test_reject_out_of_scope_and_invalid_actions(target, tmp_path):
    outside = tmp_path / ".gitignore"
    for action, path in [
        ("other_action", target),
        ("gitignore_fix", target.with_name("config.txt")),
        ("gitignore_fix", outside),
        ("gitignore_fix", target.parent / ".." / ".gitignore"),
    ]:
        assert not json.loads(engine.create_remediation_plan(action, str(path), "검사"))["created"]
    assert not outside.exists()
    assert not target.exists()


def test_scope_checked_again_before_write(target, tmp_path, monkeypatch):
    plan = _create(target)
    _approve(plan)
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setattr(Config, "WORKSPACE_ROOT", str(other))
    assert not _apply(plan)["applied"]
    assert not target.exists()


def test_generated_preview_matches_bytes_and_unique_backups(target):
    before = b".env\r\ncustom/"
    target.write_bytes(before)
    token = "AKIA" + "ABCDEFGHIJKLMNOP"
    plan = _create(target, "설명 " + token)
    assert token not in json.dumps(plan)
    assert token not in (Path(Config.PLANS_DIR) / f"{plan['plan_id']}.json").read_text(encoding="utf-8")
    assert "사용자 임의 변경문" not in plan["changes_preview"]
    assert ".env" not in plan["added_rules"]
    checked = json.loads(engine.verify_remediation_plan(plan["plan_id"]))
    assert checked["valid"] and not checked["approved"]
    assert checked["plan"]["digest"] == plan["digest"]
    assert not json.loads(engine.approve_remediation_plan(plan["plan_id"], "검토하지 않은 해시"))["approved"]
    _approve(plan)
    assert json.loads(engine.verify_remediation_plan(plan["plan_id"]))["approved"]
    result = _apply(plan)
    assert result["changed"] and result["applied"]
    appended = [line[1:] for line in plan["changes_preview"].splitlines() if line.startswith("+")]
    assert target.read_bytes() == before + ("\r\n" + "\r\n".join(appended) + "\r\n").encode()
    assert hashlib.sha256(target.read_bytes()).hexdigest() == plan["result_sha256"]
    target.write_bytes(b"second/")
    second = _create(target)
    _approve(second)
    second_result = _apply(second)
    assert Path(result["backup_path"]).read_bytes() == before
    assert Path(second_result["backup_path"]).read_bytes() == b"second/"


def test_incomplete_marker_repaired_and_noop_consumed(target):
    marker = engine.DEFAULT_SECURITY_GITIGNORE_BLOCK.splitlines()[0]
    target.write_text(marker + "\n", encoding="utf-8")
    plan = _create(target)
    assert ".env" in plan["added_rules"]
    _approve(plan)
    assert _apply(plan)["changed"]
    assert target.read_text(encoding="utf-8") == engine.DEFAULT_SECURITY_GITIGNORE_BLOCK
    before = target.stat().st_mtime_ns
    second = _create(target)
    assert not second["added_rules"]
    _approve(second)
    result = _apply(second)
    assert result["applied"] and not result["changed"] and not result["backup_path"]
    assert target.stat().st_mtime_ns == before
    assert not _apply(second)["applied"]


def test_expiry_checked_again_after_approval(target, monkeypatch):
    plan = _create(target)
    _approve(plan)

    class Later(datetime):
        @classmethod
        def now(cls):
            return datetime.fromisoformat(plan["expires_at"]) + timedelta(seconds=1)

    monkeypatch.setattr(engine, "datetime", Later)
    assert not json.loads(engine.verify_remediation_plan(plan["plan_id"]))["valid"]
    assert not _apply(plan)["applied"]
    assert not target.exists()


@pytest.mark.parametrize("mutation", ["receipt", "preview", "source", "corrupt_plan", "action"])
def test_changes_after_approval_invalidate_plan(target, mutation):
    plan = _create(target)
    _approve(plan)
    folder = Path(Config.PLANS_DIR)
    plan_path = folder / f"{plan['plan_id']}.json"
    if mutation == "receipt":
        receipt = folder / "approvals" / plan_path.name
        data = json.loads(receipt.read_text(encoding="utf-8"))
        data["digest"] = "0" * 64
        receipt.write_text(json.dumps(data), encoding="utf-8")
    elif mutation == "preview":
        data = json.loads(plan_path.read_text(encoding="utf-8"))
        data["changes_preview"] = "승인 뒤 수정한 미리보기"
        plan_path.write_text(json.dumps(data), encoding="utf-8")
    elif mutation == "source":
        target.write_bytes(b"edited")
    elif mutation == "corrupt_plan":
        plan_path.write_text("{", encoding="utf-8")
    else:
        data = json.loads(plan_path.read_text(encoding="utf-8"))
        data["action_type"] = "other_action"
        plan_path.write_text(json.dumps(data), encoding="utf-8")
    assert not _apply(plan)["applied"]
    assert not (folder / "backups").exists()
    if mutation == "source":
        assert target.read_bytes() == b"edited"
    else:
        assert not target.exists()


def test_parallel_apply_consumes_approval_only_once(target):
    target.write_bytes(b"before")
    plan = _create(target)
    _approve(plan)
    barrier = Barrier(4, timeout=10)

    def apply():
        barrier.wait()
        return _apply(plan)["applied"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        requests = [pool.submit(apply) for _ in range(4)]
        assert sum(request.result() for request in requests) == 1
    assert len(list((Path(Config.PLANS_DIR) / "backups").iterdir())) == 1
    assert hashlib.sha256(target.read_bytes()).hexdigest() == plan["result_sha256"]


def test_replace_failure_does_not_truncate_or_replay(target, monkeypatch):
    target.write_bytes(b"before")
    plan = _create(target)
    _approve(plan)
    original_replace = Path.replace

    def replace(path, destination):
        if destination == target:
            raise OSError("교체 실패 모의 시험")
        return original_replace(path, destination)

    monkeypatch.setattr(Path, "replace", replace)
    assert not _apply(plan)["applied"]
    assert list(target.parent.iterdir()) == [target]
    assert target.read_bytes() == b"before"
    assert not json.loads(engine.verify_remediation_plan(plan["plan_id"]))["valid"]

def test_office_requires_digest_and_independent_receipt(target):
    import re
    plan = _create(target)
    key = plan["plan_id"]
    assert re.fullmatch(r"plan_\d{8}_\d{6}_[a-f0-9]{6}", key)
    record = json.loads(engine.approve_remediation_plan(key, plan["digest"], office_handoff=True))
    assert record["approved"] and not _apply(plan)["applied"]
    file = Path(Config.PLANS_DIR) / f"{key}.json"
    staged = json.loads(file.read_text(encoding="utf-8"))
    assert staged["status"] == "pending_approval"
    staged["status"] = "applying"
    file.write_text(json.dumps(staged), encoding="utf-8")
    assert _apply(plan)["applied"]
    assert not _apply(plan)["applied"]
