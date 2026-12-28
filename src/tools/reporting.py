"""통합 보안 감사 마크다운 리포트 발행 도구."""

from datetime import datetime
import json
from pathlib import Path
from uuid import uuid4
from src import __version__

from src.config import Config
from src.hooks.audit_log import mask_text_secrets


def generate_unified_security_report(
    local_summary: str = "",
    github_summary: str = "",
    sns_summary: str = "",
    report_title: str = "정기 통합 보안 순찰 리포트",
) -> str:
    """로컬(D:\\Project) · GitHub · SNS 감사 결과를 하나의 마크다운 리포트로 저장합니다."""
    Config.ensure_directories()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = Path(Config.REPORTS_DIR) / f"security_report_{ts}_{uuid4().hex[:10]}.md"

    # 리포트 제목 및 본문에 원문 시크릿이 절대 남지 않도록 최종 마스킹
    safe_title = mask_text_secrets(report_title)
    safe_local = mask_text_secrets(local_summary or "이번 순찰에서 로컬 프로젝트 점검 미수행")
    safe_github = mask_text_secrets(github_summary or "이번 순찰에서 GitHub 점검 미수행")
    safe_sns = mask_text_secrets(sns_summary or "이번 순찰에서 SNS 점검 미수행")

    markdown = f"""# 🛡️ {safe_title}

- **생성 시각**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
- **감사 주체**: 사이버수사대 경수 (CyberPetrol-Agent {__version__})

---

## 1. 로컬 프로젝트 보안 순찰 결과
{safe_local}

---

## 2. GitHub 저장소 보안 감사 결과
{safe_github}

---

## 3. SNS 및 공개 프로필 안전 점검 결과
{safe_sns}

---

## 4. 보완 진행 안내 (Plan & Approve)
- `.gitignore` 보강 등 안전한 설정 보완은 `create_remediation_plan` 승인 계획 생성 후 사용자 승인을 거쳐 적용합니다.
- 소스 코드 수정이 필요한 취약점은 `create_davinci_patch_ticket`으로 개발실(`Davinci-Agent`)에 전달해 수정한 뒤 재검증합니다.
"""
    report_path.write_text(mask_text_secrets(markdown), encoding="utf-8")

    return json.dumps(
        {
            "report_created": True,
            "report_path": str(report_path),
            "message": f"통합 보안 리포트가 생성되었습니다: {report_path}",
        },
        indent=2,
        ensure_ascii=False,
    )
