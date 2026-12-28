"""사이버수사대 경수(CyberPetrol 2.0) 로컬 스캐너, 마스킹, Plan & Approve, 멀티 LLM 단위 테스트."""

import json
from pathlib import Path

from google.antigravity import LocalAgentConfig, LocalOpenAIAgentConfig

from src.config import Config
from src.runtime import build_provider_config
from src.tools.local_security import _mask_match, scan_project_security
from src.tools.plan_approve import (
    apply_approved_gitignore_fix,
    approve_remediation_plan,
    create_davinci_patch_ticket,
    create_remediation_plan,
    verify_remediation_plan,
)
from src.tools.reporting import generate_unified_security_report
from src.tools.sns_security import _mask_pii


def test_secret_and_pii_masking():
    """탐지된 시크릿과 개인정보가 원문 노출 없이 마스킹되는지 검증합니다."""
    fake_token = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    masked = _mask_match(fake_token)
    assert "****" in masked
    assert fake_token not in masked

    masked_email = _mask_pii("security_user@domain.co.kr")
    assert masked_email.startswith("se***@domain.co.kr")


def test_local_scanner_detects_env_without_gitignore_and_hardcoded_secret(tmp_path):
    """로컬 스캐너가 .gitignore 누락 및 하드코딩 키를 탐지하고 마스킹하는지 검증합니다."""
    proj = tmp_path / "sample_project"
    proj.mkdir()
    (proj / ".env").write_text("SECRET=hello\n", encoding="utf-8")

    # 실키 형식 문자열을 동적으로 조합해 코드 내 테스트 탐지 검증
    fake_aws = "AKIA" + "IOSFODNN7REALKEY"
    (proj / "app.py").write_text(
        f'KEY = "{fake_aws}"\nimport subprocess\nsubprocess.run("ls", shell=True)\n',
        encoding="utf-8",
    )

    result = json.loads(scan_project_security(str(proj), include_code_risks=True))
    assert result["summary"]["CRITICAL"] >= 1
    assert result["summary"]["HIGH"] >= 2
    # 원문 키가 결과 JSON에 절대 그대로 남지 않아야 함
    assert fake_aws not in json.dumps(result)


def test_plan_and_approve_detects_file_tampering_and_applies_safely(tmp_path, monkeypatch):
    """Plan & Approve가 파일 변경 시 자동 무효화하고, 정상 승인 시에만 .gitignore를 보완하는지 검증합니다."""
    monkeypatch.setattr(Config, "WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr(Config, "PLANS_DIR", str(tmp_path / "plans"))
    monkeypatch.setattr(Config, "REPORTS_DIR", str(tmp_path / "reports"))

    gitignore = tmp_path / ".gitignore"
    gitignore.write_text("node_modules/\n", encoding="utf-8")

    # 1. 계획 생성 후 파일이 변경되면 검증 실패해야 함
    created = json.loads(
        create_remediation_plan("gitignore_fix", str(gitignore), "보안 규칙 추가", "+ .env")
    )
    plan_id = created["plan"]["plan_id"]
    gitignore.write_text("node_modules/\ndist/\n", encoding="utf-8")

    tampered = json.loads(verify_remediation_plan(plan_id))
    assert tampered["valid"] is False
    assert "변경" in tampered["reason"]

    # 2. 새 계획 생성 -> 미승인 시 거부 -> 승인 시 정상 적용 및 백업 생성
    created2 = json.loads(
        create_remediation_plan("gitignore_fix", str(gitignore), "보안 규칙 추가", "+ .env")
    )
    plan_id2 = created2["plan"]["plan_id"]

    denied = json.loads(apply_approved_gitignore_fix(plan_id2, approved=False))
    assert denied["applied"] is False
    assert not json.loads(apply_approved_gitignore_fix(plan_id2, approved=True))["applied"]
    approval = json.loads(approve_remediation_plan(plan_id2, created2["plan"]["digest"]))
    assert approval["approved"] is True

    applied = json.loads(apply_approved_gitignore_fix(plan_id2, approved=True))
    assert applied["applied"] is True
    assert ".env" in gitignore.read_text(encoding="utf-8")
    backup = Path(applied["backup_path"])
    assert plan_id2 in backup.name
    assert backup.read_text(encoding="utf-8") == "node_modules/\ndist/\n"


def test_reporting_and_davinci_ticket_creation(tmp_path, monkeypatch):
    """통합 리포트 및 Davinci 개발실 패치 티켓 생성이 정상 작동하고 키를 마스킹하는지 검증합니다."""
    monkeypatch.setattr(Config, "REPORTS_DIR", str(tmp_path / "reports"))
    Config.ensure_directories()

    fake_gemini = "AIza" + "SyA1234567890abcdefghijklmnopqrstuvwx"
    rep = json.loads(
        generate_unified_security_report(local_summary=f"테스트 요약 {fake_gemini}")
    )
    assert rep["report_created"] is True
    report_text = Path(rep["report_path"]).read_text(encoding="utf-8")
    assert fake_gemini not in report_text
    assert "[REDACTED_SECRET]" in report_text

    ticket = json.loads(
        create_davinci_patch_ticket("샘플 패치", "demo", "이슈 요약", "환경변수 분리")
    )
    assert ticket["ticket_created"] is True
    assert Path(ticket["ticket_path"]).exists()


def test_provider_config_factory_supports_local_llm():
    """CyberPetrol도 Gemini와 로컬 Ollama 백엔드를 전환할 수 있는지 검증합니다."""
    assert isinstance(build_provider_config({}, provider="gemini"), LocalAgentConfig)
    assert isinstance(
        build_provider_config({}, provider="ollama", model="qwen2.5-coder:14b"),
        LocalOpenAIAgentConfig,
    )
