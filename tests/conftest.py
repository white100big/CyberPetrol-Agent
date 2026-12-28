"""검사 실행별로 테스트에서 생성하는 자료를 분리합니다."""

import pytest

from src.config import Config


@pytest.fixture(autouse=True)
def isolated_runtime(tmp_path, monkeypatch):
    for name, path in {
        "SESSION_SAVE_DIR": "sessions", "PLANS_DIR": "plans", "REPORTS_DIR": "reports",
        "APP_DATA_DIR": "data", "AUDIT_LOG_FILE": "logs/audit.jsonl",
        "SNS_TARGETS_FILE": "sns_targets.json", "WORKSPACE_ROOT": "workspace",
    }.items():
        monkeypatch.setattr(Config, name, str(tmp_path / path))
    monkeypatch.setattr(Config, "GITHUB_TOKEN", "")
    monkeypatch.setattr(Config, "GITHUB_USERNAME", "")
