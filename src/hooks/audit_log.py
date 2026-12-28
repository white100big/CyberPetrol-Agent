"""보안 감사 로그 미들웨어 (민감 정보 마스킹 및 JSONL 영구 기록)."""

from datetime import datetime
import json
import os
import re
from google.antigravity import hooks, types

from src.config import Config

_MASK_PATTERNS = [
    re.compile(r"(AIza[0-9A-Za-z\-_]{35})"),
    re.compile(r"(sk-[A-Za-z0-9\-_]{20,})"),
    re.compile(r"((?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,})"),
    re.compile(r"((?:live|test)_(?:sk|ck)_[A-Za-z0-9]{16,})"),
    re.compile(r"(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9\-\._~+/]+=*)", re.IGNORECASE),
]


def mask_text_secrets(text: str) -> str:
    """문자열 내 민감 키와 토큰을 마스킹합니다."""
    masked = text
    for pattern in _MASK_PATTERNS:
        masked = pattern.sub("[REDACTED_SECRET]", masked)
    return masked


class AuditLogHook(hooks.PostToolCallHook):
    """모든 보안 감사 도구 호출 이력을 마스킹하여 JSONL 파일에 기록합니다."""

    def __init__(self, log_file: str | None = None):
        self.log: list[dict] = []
        self.log_file = log_file or Config.AUDIT_LOG_FILE

    async def run(self, context: hooks.HookContext, data: types.ToolResult) -> None:
        entry = {
            "timestamp": datetime.now().isoformat(),
            "tool": str(data.name),
            "result_preview": mask_text_secrets(str(data.result))[:300] if data.result else None,
            "error": mask_text_secrets(str(data.error))[:300] if data.error else None,
        }
        self.log.append(entry)
        try:
            os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
