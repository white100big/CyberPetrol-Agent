"""Plan & Approve(승인 계획) 보완 엔진 및 Davinci 개발실 패치 티켓 발행 도구."""

from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import shutil
import uuid

from src.config import Config

# .gitignore 보완 시 추가되는 기본 시크릿 보호 규칙
DEFAULT_SECURITY_GITIGNORE_BLOCK = """
# === [CyberPetrol 보안 보완 규칙] ===
.env
.env.*
!.env.example
*.pem
*.key
*.p12
credentials.json
serviceAccountKey.json
"""


def _sha256_file(path: Path) -> str:
    """대상 파일의 SHA-256 해시를 계산합니다 (파일 부재 시 'MISSING')."""
    if not path.exists() or not path.is_file():
        return "MISSING"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def create_remediation_plan(
    action_type: str,
    target_path: str,
    description: str,
    changes_preview: str,
) -> str:
    """실제 보완 변경 전 30분 만료·해시 검증 기반의 승인 계획서를 생성합니다."""
    Config.ensure_directories()
    plan_id = f"plan_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    target = Path(target_path).resolve()

    now = datetime.now()
    expires_at = now + timedelta(minutes=Config.PLAN_TTL_MINUTES)

    plan_data = {
        "plan_id": plan_id,
        "action_type": action_type,
        "target_path": str(target),
        "target_sha256": _sha256_file(target),
        "description": description,
        "changes_preview": changes_preview,
        "created_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "status": "pending_approval",
    }

    plan_file = Path(Config.PLANS_DIR) / f"{plan_id}.json"
    plan_file.write_text(json.dumps(plan_data, indent=2, ensure_ascii=False), encoding="utf-8")

    return json.dumps(
        {
            "message": "승인 계획서가 생성되었습니다. 사용자에게 아래 내용을 보고하고 명시적 승인을 받으세요.",
            "plan_file": str(plan_file),
            "plan": plan_data,
        },
        indent=2,
        ensure_ascii=False,
    )


import re
from src.hooks.audit_log import mask_text_secrets

_SAFE_PLAN_ID_RE = re.compile(r"^[A-Za-z0-9_\-]+$")


def _resolve_plan_file(plan_id: str) -> Path | None:
    """계획서 ID 형식을 검증해 경로 이탈(../)을 원천 차단합니다."""
    if not _SAFE_PLAN_ID_RE.fullmatch(plan_id or ""):
        return None
    plans_root = Path(Config.PLANS_DIR).resolve()
    candidate = (plans_root / f"{plan_id}.json").resolve()
    try:
        candidate.relative_to(plans_root)
    except ValueError:
        return None
    return candidate


def verify_remediation_plan(plan_id: str) -> str:
    """승인 계획서의 만료 시간(30분) 및 대상 파일 해시 무결성을 검증합니다."""
    plan_file = _resolve_plan_file(plan_id)
    if not plan_file or not plan_file.exists():
        return json.dumps({"valid": False, "reason": f"유효하지 않거나 찾을 수 없는 계획서입니다: {plan_id}"}, ensure_ascii=False)

    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    if plan.get("status") == "applied":
        return json.dumps({"valid": False, "reason": "이미 실행 완료된 계획서입니다."}, ensure_ascii=False)
    # 관제실은 실행 직전에 applying 상태를 기록합니다. 반려·검토 대기 상태는 재실행하지 않습니다.
    if plan.get("status") not in {"pending_approval", "applying"}:
        return json.dumps({"valid": False, "reason": "실행할 수 없는 상태의 계획서입니다."}, ensure_ascii=False)
    if plan.get("action_type") != "gitignore_fix":
        return json.dumps({"valid": False, "reason": "지원하지 않는 보완 작업입니다."}, ensure_ascii=False)

    # 1. 30분 TTL 만료 검증
    expires_at = datetime.fromisoformat(plan["expires_at"])
    if datetime.now() > expires_at:
        return json.dumps(
            {"valid": False, "reason": "승인 계획 유효 시간(30분)이 만료되었습니다. 새 계획서를 작성하세요."},
            ensure_ascii=False,
        )

    # 2. 대상 파일 해시 변경 여부 검증
    current_hash = _sha256_file(Path(plan["target_path"]))
    if current_hash != plan["target_sha256"]:
        return json.dumps(
            {
                "valid": False,
                "reason": "계획 수립 이후 대상 파일이 변경되었습니다. 안전을 위해 계획을 무효화합니다. 새 계획서를 작성하세요.",
            },
            ensure_ascii=False,
        )

    return json.dumps({"valid": True, "plan": plan}, indent=2, ensure_ascii=False)


def apply_approved_gitignore_fix(plan_id: str, approved: bool = False) -> str:
    """사용자 승인(approved=True)과 계획 검증이 모두 통과된 경우에만 .gitignore 보안 규칙을 안전 적용합니다."""
    if not approved:
        return json.dumps(
            {
                "applied": False,
                "reason": "사용자 승인(approved=True) 없이는 보완 조치를 실행할 수 없습니다.",
            },
            ensure_ascii=False,
        )

    verification = json.loads(verify_remediation_plan(plan_id))
    if not verification.get("valid"):
        return json.dumps({"applied": False, "reason": verification.get("reason")}, ensure_ascii=False)

    plan = verification["plan"]
    target = Path(plan["target_path"])
    if target.name != ".gitignore":
        return json.dumps(
            {"applied": False, "reason": "이 도구는 .gitignore 파일 보완 전용입니다."},
            ensure_ascii=False,
        )

    # 기존 파일 백업 생성
    backup_path = None
    existing = ""
    if target.exists():
        backup_path = target.with_name(".gitignore.bak")
        shutil.copy2(target, backup_path)
        existing = target.read_text(encoding="utf-8", errors="ignore")

    if "# === [CyberPetrol 보안 보완 규칙] ===" not in existing:
        updated = existing.rstrip() + "\n" + DEFAULT_SECURITY_GITIGNORE_BLOCK.lstrip()
        target.write_text(updated, encoding="utf-8")

    # 계획서 상태 업데이트
    plan["status"] = "applied"
    plan["applied_at"] = datetime.now().isoformat()
    plan_file = Path(Config.PLANS_DIR) / f"{plan_id}.json"
    plan_file.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")

    return json.dumps(
        {
            "applied": True,
            "target_path": str(target),
            "backup_path": str(backup_path) if backup_path else None,
            "message": ".gitignore 보안 보완 규칙이 안전하게 적용되었습니다.",
        },
        indent=2,
        ensure_ascii=False,
    )


def create_davinci_patch_ticket(
    title: str,
    target_project: str,
    findings_summary: str,
    recommended_fixes: str,
) -> str:
    """코드 수정이 필요한 취약점을 개발실(Davinci-Agent)로 전달하는 공식 패치 티켓을 발행합니다."""
    Config.ensure_directories()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    ticket_path = Path(Config.REPORTS_DIR) / f"patch_ticket_{ts}.md"

    content = f"""# [보안실 → 개발실 패치 티켓] {title}

- **발행 시각**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
- **발행 부서**: 보안실 (CyberPetrol-Agent 2.0)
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
