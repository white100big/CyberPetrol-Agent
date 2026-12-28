"""감사 이벤트에 도구 실행 정보만 남기고 외부 출력의 민감정보를 가립니다."""

from datetime import datetime, timezone
from functools import wraps
import hashlib
import json
from pathlib import Path
import re
import sys
from uuid import uuid4
from google.antigravity import hooks, types

from src.config import Config

_HEX_LENGTHS = {
    "digest": 64, "target_sha256": 64, "result_sha256": 64, "target_id": 64, "file_id": 64,
    "issue_id": 24, "scope": 24, "run_id": 32,
}

_MASK_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"(?i)\b[\w+.-]+://[^\s/@]+:[^\s/@]+@"),
    re.compile(r"(?i)(?:xox[baprs]-[\w-]+|https://discord\.com/api/webhooks/[^\s]+)"),
    re.compile(r"(?i)\b(?:password|passwd|access_token|api_key|secret|token)\s*[:=]\s*[^\s&]+"),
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
    masked = re.sub(r"(?i)(https?://[^\s?#]+)[?#][^\s]+", r"\1[비공개]", masked)
    masked = re.sub(r"[\w.%+-]+@[\w.-]+\.[a-zA-Z]{2,}", "[이메일]", masked)
    masked = re.sub(r"(?<!\d)(?:01[016789][ .-]?\d{3,4}[ .-]?\d{4}|\d{6}-[1-4]\d{6})(?!\d)", "[개인정보]", masked)
    return masked


def location_id(value: str) -> str:
    """원문을 저장하지 않고 마스킹 후에도 같은 위치를 구분합니다."""
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def sanitize(value):
    """문자열을 가리고 JSON 구조와 집계 값은 유지합니다."""
    if isinstance(value, dict):
        safe = {}
        for key, entry in value.items():
            length = _HEX_LENGTHS.get(key)
            if key == "ticket_id" and isinstance(entry, str) and re.fullmatch(r"CP-[0-9a-f]{16}", entry):
                safe[key] = entry
            elif length and isinstance(entry, str) and len(entry) == length and re.fullmatch(r"[a-f0-9]+", entry):
                safe[key] = entry
            else:
                safe[mask_text_secrets(key)] = sanitize(entry)
        # 표시 문자열이 달라지는 위치에만 식별자를 추가해 기존 이력과 연결합니다.
        for field, marker in (("path", "project"), ("url", "status"),
                              ("repository", "status"), ("file", "category"), ("file", "status")):
            raw = value.get(field)
            if marker in value and isinstance(raw, str) and raw != safe.get(field):
                safe["file_id" if field == "file" else "target_id"] = location_id(raw)
                break
        return safe
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    return mask_text_secrets(value) if isinstance(value, str) else value


def record_event(tool, outcome, run_id=None, log_file=None):
    """원문 인자와 응답, 오류 내용은 기록하지 않습니다."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id or uuid4().hex,
        "tool": mask_text_secrets(str(tool))[:96],
        "status": mask_text_secrets(str(outcome))[:64],
    }
    try:
        path = Path(log_file or Config.AUDIT_LOG_FILE)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return True
    except OSError:
        print("감사 로그 저장 실패. 저장소와 권한을 확인하세요.", file=sys.stderr)
        return False


def audited(func):
    """모든 진입점에서 같은 방식으로 마스킹하고 감사 기록을 남깁니다."""
    @wraps(func)
    def call(*args, **kwargs):
        try:
            data = sanitize(json.loads(func(*args, **kwargs)))
            status = data.get("status") or ("failed" if "error" in data else "complete")
            for key in ("applied", "valid", "created", "approved", "report_created", "ticket_created"):
                if key in data:
                    status = key if data[key] else "denied"
                    break
        except Exception as exc:
            data = {"status": "failed", "error": f"도구 실행 실패 ({type(exc).__name__})"}
            status = "failed"
        if not record_event(func.__name__, status, data.get("run_id")):
            data["audit_warning"] = "감사 로그 기록 실패"
        return json.dumps(data, ensure_ascii=False, indent=2)
    return call


class AuditLogHook(hooks.PostToolCallHook):
    """SDK 기본 도구도 응답 내용 없이 기록합니다."""

    def __init__(self, log_file: str | None = None):
        self.log_file = log_file

    async def run(self, context: hooks.HookContext, data: types.ToolResult) -> None:
        record_event(f"sdk.{data.name}", "failed" if data.error else "returned", log_file=self.log_file)
