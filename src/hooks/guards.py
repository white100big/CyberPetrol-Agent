"""속도 제한 및 에러 복구 미들웨어."""

import time
from google.antigravity import hooks, types


class RateLimitHook(hooks.PreToolCallDecideHook):
    """외부 API 및 스캔 도구 과호출을 방지합니다."""

    def __init__(self, max_calls: int = 40, window_sec: float = 60.0):
        self.max_calls = max_calls
        self.window_sec = window_sec
        self._calls: dict[str, list[float]] = {}

    async def run(self, context: hooks.HookContext, data: types.ToolCall) -> types.HookResult:
        now = time.monotonic()
        tool_name = str(data.name)
        history = self._calls.setdefault(tool_name, [])
        history[:] = [t for t in history if now - t < self.window_sec]

        if len(history) >= self.max_calls:
            return types.HookResult(
                allow=False,
                message=f"속도 제한 초과: {tool_name} (최대 {self.max_calls}회/{int(self.window_sec)}초)",
            )
        history.append(now)
        return types.HookResult(allow=True)


@hooks.on_tool_error
async def security_error_handler(data: Exception) -> str | None:
    """보안 점검 도구 오류 발생 시 안전한 복구 가이드를 제공합니다."""
    from src.hooks.audit_log import mask_text_secrets
    msg = mask_text_secrets(str(data))
    if "403" in msg or "rate limit" in msg.lower():
        return "[외부 API 제한] GitHub 또는 대상 사이트 요청 한도에 도달했습니다. 잠시 후 재시도하거나 gh CLI 인증을 확인하세요."
    if "Permission" in msg or "WinError 5" in msg:
        return "[권한 오류] 대상 파일 접근 권한이 부족합니다. 해당 파일은 수동 점검 대상으로 기록하세요."
    return f"[보안 도구 오류] {msg} — 원인을 기록하고 다른 점검 항목을 계속 진행하세요."
