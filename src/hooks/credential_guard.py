"""Credential 유출 및 실결제 키 차단 미들웨어."""

import json
import re
from google.antigravity import hooks, types


class CredentialGuardHook(hooks.PreToolCallDecideHook):
    """도구 인자에 시크릿 원문이나 실결제 키가 포함되면 실행을 차단합니다."""

    PATTERNS = [
        (r"AIza[0-9A-Za-z\-_]{35}", "Google/Gemini API 키"),
        (r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}", "GitHub Personal Access Token"),
        (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
        (r"sk_live_[A-Za-z0-9]{16,}|live_sk_[A-Za-z0-9]{16,}", "실결제(Live) 시크릿 키"),
        (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "개인 키(Private Key)"),
    ]

    async def run(self, context: hooks.HookContext, data: types.ToolCall) -> types.HookResult:
        args_str = json.dumps(data.args, ensure_ascii=False)
        for pattern, label in self.PATTERNS:
            if re.search(pattern, args_str):
                return types.HookResult(
                    allow=False,
                    message=(
                        f"[보안 차단] 도구({data.name}) 인자에 실제 민감 정보({label})가 감지되었습니다. "
                        "키 원문은 도구 인자나 채팅에 직접 전달하지 마세요."
                    ),
                )
        return types.HookResult(allow=True)
