"""사이버수사대 경수(CyberPetrol-Agent) 환경 설정 모듈."""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Config:
    """보안실 에이전트 경로, GitHub/SNS 연동, 멀티 LLM 및 안전 설정."""

    PROJECT_DIR: Path = BASE_DIR
    WORKSPACE_ROOT: str = os.path.abspath(
        os.getenv("WORKSPACE_ROOT", r"D:\Project")
    )

    SESSION_SAVE_DIR: str = os.path.abspath(
        os.getenv("SESSION_SAVE_DIR", str(BASE_DIR / "sessions"))
    )
    APP_DATA_DIR: str = os.path.abspath(
        os.getenv("APP_DATA_DIR", str(BASE_DIR / ".agent_data"))
    )
    REPORTS_DIR: str = os.path.abspath(
        os.getenv("REPORTS_DIR", str(BASE_DIR / "reports"))
    )
    PLANS_DIR: str = os.path.abspath(
        os.getenv("PLANS_DIR", str(BASE_DIR / "plans"))
    )
    AUDIT_LOG_FILE: str = os.path.abspath(
        os.getenv("AUDIT_LOG_FILE", str(BASE_DIR / "reports" / "audit_log.jsonl"))
    )

    # 멀티 LLM 백엔드 설정 (gemini | ollama | lmstudio | litert)
    AGENT_PROVIDER: str = os.getenv("AGENT_PROVIDER", "gemini").strip().lower()
    MODEL_NAME: str = os.getenv("AGENT_MODEL", "").strip()
    LOCAL_LLM_BASE_URL: str = os.getenv(
        "LOCAL_LLM_BASE_URL", "http://localhost:11434/v1"
    ).strip()
    LOCAL_LLM_MODEL: str = os.getenv("LOCAL_LLM_MODEL", "qwen2.5-coder:14b").strip()
    LITERT_MODEL_PATH: str = os.getenv("LITERT_MODEL_PATH", "").strip()

    # GitHub / SNS 점검 설정
    GITHUB_USERNAME: str = os.getenv("GITHUB_USERNAME", "white100big").strip()
    GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "").strip()
    SNS_TARGETS_FILE: str = os.path.abspath(
        os.getenv("SNS_TARGETS_FILE", str(BASE_DIR / "sns_targets.json"))
    )

    # 보안 정책 상수
    MAX_TOOL_CALLS_PER_MIN: int = int(os.getenv("MAX_TOOL_CALLS_PER_MIN", "40"))
    PLAN_TTL_MINUTES: int = int(os.getenv("PLAN_TTL_MINUTES", "30"))
    SESSION_RETENTION_DAYS: int = int(os.getenv("SESSION_RETENTION_DAYS", "14"))

    @classmethod
    def ensure_directories(cls) -> None:
        """필수 런타임 디렉토리가 없으면 생성합니다."""
        for directory in (
            cls.SESSION_SAVE_DIR,
            cls.APP_DATA_DIR,
            cls.REPORTS_DIR,
            cls.PLANS_DIR,
        ):
            os.makedirs(directory, exist_ok=True)
