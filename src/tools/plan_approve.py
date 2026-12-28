"""Plan & Approve(승인 계획) 보완 엔진 및 Davinci 개발실 패치 티켓 발행 도구."""

from contextlib import contextmanager
from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import uuid

from src.config import Config
from src import __version__
from src.hooks.audit_log import mask_text_secrets


_MARKER = "# === [CyberPetrol 보안 보완 규칙] ==="
_RULES = (
    ".env", ".env.*", "!.env.example", "*.pem", "*.key", "*.p12",
    "credentials.json", "serviceAccountKey.json",
)
DEFAULT_SECURITY_GITIGNORE_BLOCK = "\n".join((_MARKER, *_RULES, ""))
_PLAN_ID = re.compile(r"plan_\d{8}_\d{6}_(?:[a-f0-9]{6}|[a-f0-9]{12})")
_PLAN_FIELDS = (
    "plan_id", "action_type", "target_path", "description", "created_at", "expires_at",
    "target_sha256", "result_sha256", "added_rules", "changes_preview",
)
_ERRORS = (OSError, ValueError, TypeError, KeyError, OverflowError, RuntimeError)


class _PlanError(ValueError):
    """호출자에게 공개 가능한 검증 실패 사유입니다."""


def _result(**fields) -> str:
    return json.dumps(fields, indent=2, ensure_ascii=False)


def _failure(field: str, error: Exception) -> str:
    reason = str(error) if isinstance(error, _PlanError) else "계획이나 파일을 처리할 수 없습니다. 상태를 확인하고 새 계획을 작성하세요."
    return _result(**{field: False}, reason=reason)


def _target(target_path: str) -> Path:
    root = Path(Config.WORKSPACE_ROOT).resolve(strict=True)
    path = root / target_path
    if path.name != ".gitignore" or path.is_symlink():
        raise _PlanError("일반 .gitignore 파일만 보완할 수 있습니다.")
    target = path.resolve()
    if not target.is_relative_to(root) or not target.parent.is_dir() or target.name != ".gitignore":
        raise _PlanError("작업 공간 안의 기존 디렉터리에 있는 .gitignore만 허용합니다.")
    if target.exists() and not target.is_file():
        raise _PlanError("대상이 일반 파일이 아닙니다.")
    return target


def _storage(name: str, subdir: str = "") -> Path:
    root = Path(Config.PLANS_DIR).resolve()
    directory = root / subdir
    path = directory / name
    if directory.resolve() != directory or path.is_symlink():
        raise _PlanError("계획·승인·백업 경로에 링크를 사용할 수 없습니다.")
    return path


def _plan_file(plan_id: str) -> Path:
    if not _PLAN_ID.fullmatch(plan_id):
        raise _PlanError("지원하지 않는 계획 ID입니다. 새 계획을 생성하세요.")
    return _storage(f"{plan_id}.json")


@contextmanager
def _locked():
    """여러 프로세스가 같은 파일에 적용하지 않도록 짧은 승인·적용 구간을 직렬화합니다."""
    lock = _storage(".cyberpetrol.lock")
    with lock.open("a+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise _PlanError("다른 승인 또는 보완 작업이 진행 중입니다.") from exc
        # 파일을 닫으면 운영체제가 잠금을 해제합니다.
        yield


@contextmanager
def _staged(path: Path, data: bytes):
    """동일한 디렉터리에 내용을 준비해 중간 쓰기가 노출되지 않도록 합니다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        yield temp
    finally:
        temp.unlink(missing_ok=True)


def _store_json(path: Path, data: dict) -> None:
    with _staged(path, _result(**data).encode("utf-8")) as temp:
        temp.replace(path)


def _read_json(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise _PlanError("계획 또는 승인 기록의 형식이 올바르지 않습니다.")
    return data


def _digest(plan: dict) -> str:
    # 관제실이 갱신하는 상태와 시각은 제외하고 실제 승인할 내용을 묶습니다.
    body = {key: plan[key] for key in _PLAN_FIELDS}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _change(target: Path) -> tuple[dict, bytes | None, bytes]:
    """기존 파일 바이트를 유지하고 추가할 규칙만 미리보기에 표시합니다."""
    old = target.read_bytes() if target.exists() else None
    original = old or b""
    text = original.decode("utf-8-sig")
    if "\0" in text:
        raise _PlanError("텍스트 .gitignore 파일만 보완할 수 있습니다.")
    lines = text.splitlines()
    last = {line: i for i, line in enumerate(lines)}
    missing = [rule for rule in _RULES if rule not in last or last.get("!" + rule, -1) > last[rule]]
    # 예시 파일 허용 규칙은 .env.* 차단 규칙 뒤에 있어야 합니다.
    if "!.env.example" not in missing and (".env.*" in missing or last["!.env.example"] < last[".env.*"]):
        missing.append("!.env.example")
    additions = ([_MARKER] if missing and _MARKER not in last else []) + missing
    new = original
    preview = "변경 없음"
    if additions:
        eol = "\r\n" if "\r\n" in text else "\n"
        separator = eol if text and not text.endswith("\n") else ""
        new += (separator + eol.join(additions) + eol).encode("utf-8")
        preview = ("기존 마지막 줄에 줄바꿈 추가\n" if separator else "") + "\n".join("+" + line for line in additions)
    return {
        "target_sha256": hashlib.sha256(original).hexdigest() if old is not None else "MISSING",
        "result_sha256": hashlib.sha256(new).hexdigest(),
        "added_rules": missing,
        "changes_preview": preview,
    }, old, new


def create_remediation_plan(
    action_type: str,
    target_path: str,
    description: str,
    changes_preview: str = "",
) -> str:
    """작업 공간 안의 .gitignore를 검토해 실제 변경분과 승인용 해시를 생성합니다."""
    try:
        if action_type != "gitignore_fix":
            raise _PlanError("지원하지 않는 보완 작업입니다.")
        target = _target(target_path)
        # 이전 호출자의 미리보기 인자는 호환을 위해 받되 저장하거나 신뢰하지 않습니다.
        changes, _, _ = _change(target)
        now = datetime.now()
        plan_id = f"plan_{now:%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:6]}"
        plan = {
            "plan_id": plan_id,
            "action_type": action_type,
            "target_path": str(target),
            "description": mask_text_secrets(description),
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=Config.PLAN_TTL_MINUTES)).isoformat(),
            "status": "pending_approval",
            **changes,
        }
        plan["digest"] = _digest(plan)
        path = _plan_file(plan_id)
        # 관제실이 받는 여섯 자리 식별자가 겹쳐도 기존 파일을 교체하지 않습니다.
        path.parent.mkdir(parents=True, exist_ok=True)
        with _locked():
            if path.exists():
                raise _PlanError("계획 번호가 겹쳤습니다. 계획을 다시 작성하세요.")
            _store_json(path, plan)
        return _result(created=True, plan_file=str(path), plan=plan,
                       message="대상과 실제 변경 내용을 확인한 뒤 CLI에서 계획 해시를 지정해 승인하세요.")
    except _ERRORS as exc:
        return _failure("created", exc)


def _validate(plan_id: str) -> tuple[dict, Path, bytes | None, bytes]:
    plan = _read_json(_plan_file(plan_id))
    if plan["plan_id"] != plan_id or plan["action_type"] != "gitignore_fix":
        raise _PlanError("계획 ID 또는 작업 유형이 일치하지 않습니다.")
    if plan["status"] not in {"pending_approval", "approved", "applying"}:
        raise _PlanError("실행할 수 없는 계획 상태입니다.")
    if plan["digest"] != _digest(plan):
        raise _PlanError("계획 내용이 변경되었습니다.")
    created = datetime.fromisoformat(plan["created_at"])
    expires = datetime.fromisoformat(plan["expires_at"])
    if not created <= datetime.now() < expires or expires - created > timedelta(minutes=Config.PLAN_TTL_MINUTES):
        raise _PlanError("계획 유효 시간이 만료되었거나 올바르지 않습니다.")
    target = _target(plan["target_path"])
    changes, old, new = _change(target)
    if str(target) != plan["target_path"] or any(plan[k] != v for k, v in changes.items()):
        raise _PlanError("대상 파일 또는 변경 내용이 달라졌습니다. 새 계획을 작성하세요.")
    if plan["status"] != "pending_approval" or plan.get("office_handoff"):
        record = _read_json(_storage(f"{plan_id}.json", "approvals"))
        if (record.get("plan_id") != plan_id or record.get("digest") != plan["digest"]
                or record.get("status") != "approved"
                or not created <= datetime.fromisoformat(record["approved_at"]) <= datetime.now()):
            raise _PlanError("이 계획과 일치하는 유효한 승인 기록이 없습니다.")
    return plan, target, old, new


def verify_remediation_plan(plan_id: str) -> str:
    """검토 가능 여부와 CLI 승인이 확인된 상태를 구분합니다."""
    try:
        plan, _, _, _ = _validate(plan_id)
        return _result(valid=True, approved=plan["status"] != "pending_approval" or bool(plan.get("office_handoff")), plan=plan)
    except _ERRORS as exc:
        return _failure("valid", exc)


def approve_remediation_plan(plan_id: str, expected_digest: str, office_handoff: bool = False) -> str:
    """CLI에서 사용자가 확인한 해시에 한해 별도의 일회성 승인 기록을 남깁니다."""
    try:
        with _locked():
            plan, _, _, _ = _validate(plan_id)
            if plan["status"] != "pending_approval" or expected_digest != plan["digest"]:
                raise _PlanError("승인 대기 상태와 사용자가 확인한 계획 해시를 확인하세요.")
            receipt = _storage(f"{plan_id}.json", "approvals")
            if receipt.exists():
                raise _PlanError("기존 승인 기록이 있습니다. 새 계획을 작성하세요.")
            now = datetime.now().isoformat()
            _store_json(receipt, dict(plan_id=plan_id, digest=expected_digest, approved_at=now, status="approved"))
            # 관제실은 대기 중인 계획만 인계받고 실행 직전에 applying으로 전환합니다.
            plan.update(status="pending_approval" if office_handoff else "approved", approved_at=now,
                        office_handoff=office_handoff)
            _store_json(_plan_file(plan_id), plan)
            return _result(approved=True, plan_id=plan_id, digest=expected_digest, office_handoff=office_handoff)
    except _ERRORS as exc:
        return _failure("approved", exc)


def apply_approved_gitignore_fix(plan_id: str, approved: bool = False) -> str:
    """별도 승인 기록과 실행 확인이 모두 있는 경우에만 계획을 한 번 적용합니다."""
    try:
        if approved is not True:
            raise _PlanError("명시적 실행 확인이 필요합니다.")
        with _locked():
            plan, target, old, new = _validate(plan_id)
            if plan["status"] == "pending_approval":
                raise _PlanError("사용자의 CLI 승인이 필요합니다.")
            receipt = _storage(f"{plan_id}.json", "approvals")
            backup = None
            changed = old != new
            if changed and old is not None:
                backup = _storage(f"{plan_id}.gitignore.bak", "backups")
                backup.parent.mkdir(parents=True, exist_ok=True)
                with backup.open("xb") as stream:
                    stream.write(old)
                    stream.flush()
                    os.fsync(stream.fileno())
            # 계획을 다시 대기로 돌려도 동일한 승인을 재사용할 수 없도록 먼저 소비합니다.
            record = _read_json(receipt)
            record.update(status="consumed", consumed_at=datetime.now().isoformat())
            if changed:
                with _staged(target, new) as temp:
                    if old is not None:
                        temp.chmod(stat.S_IMODE(target.stat().st_mode))
                    latest, _, _, _ = _validate(plan_id)
                    if latest["digest"] != plan["digest"] or latest["status"] == "pending_approval":
                        raise _PlanError("적용 직전 승인 정보가 변경되었습니다.")
                    _store_json(receipt, record)
                    temp.replace(target)
                if target.read_bytes() != new:
                    raise _PlanError("적용 후 결과가 변경되었습니다. 수동 확인이 필요합니다.")
            else:
                _store_json(receipt, record)
            plan.update(status="applied", applied_at=datetime.now().isoformat(), changed=changed)
            _store_json(_plan_file(plan_id), plan)
            return _result(applied=True, changed=changed, target_path=str(target),
                           backup_path=str(backup) if backup else None,
                           message="보완 규칙을 적용하고 결과를 확인했습니다." if changed else "변경할 규칙이 없습니다.")
    except _ERRORS as exc:
        return _failure("applied", exc)


def create_davinci_patch_ticket(
    title: str,
    target_project: str,
    findings_summary: str,
    recommended_fixes: str,
) -> str:
    """코드 수정이 필요한 취약점을 개발실(Davinci-Agent)로 전달하는 공식 패치 티켓을 발행합니다."""
    Config.ensure_directories()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    ticket_path = Path(Config.REPORTS_DIR) / f"patch_ticket_{ts}_{uuid.uuid4().hex[:10]}.md"

    content = f"""# [보안실 → 개발실 패치 티켓] {title}

- **발행 시각**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
- **발행 부서**: 보안실 (CyberPetrol-Agent {__version__})
- **수신 부서**: 개발실 (Davinci-Agent 2.0)
- **대상 프로젝트**: `{target_project}`
- **상태**: 패치 대기 (수정 완료 후 보안실 재감사 필수)

## 1. 탐지된 보안 이슈 요약
{findings_summary}

## 2. 권고 보완 조치
{recommended_fixes}

## 3. 완료 기준 (Definition of Done)
- [ ] 시크릿/민감 정보가 코드에서 완전히 제거되고 `.env`로 분리됨
- [ ] 단위 테스트 및 빌드 통과
- [ ] CyberPetrol 재스캔 시 해당 취약점 0건 확인
"""
    # 패치 티켓에 원문 시크릿이 저장되지 않도록 전체 마스킹
    content = mask_text_secrets(content)
    ticket_path.write_text(content, encoding="utf-8")
    return json.dumps(
        {
            "ticket_created": True,
            "ticket_path": str(ticket_path),
            "message": "개발실(Davinci-Agent)용 패치 티켓이 발행되었습니다.",
        },
        indent=2,
        ensure_ascii=False,
    )
