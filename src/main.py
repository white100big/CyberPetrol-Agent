"""사이버수사대 경수(CyberPetrol) 2.0 — Google Antigravity SDK 메인 진입점."""

import argparse
import asyncio
import sys

from google.antigravity import Agent, types
from google.antigravity.utils import interactive

from src.config import Config
from src.hooks.audit_log import AuditLogHook
from src.hooks.credential_guard import CredentialGuardHook
from src.hooks.guards import RateLimitHook, security_error_handler
from src.policies import build_policies
from src.runtime import build_provider_config
from src.subagents.investigators import (
    external_exposure_analyst,
    local_code_investigator,
    remediation_planner,
)
from src.system_instructions import build_system_instructions
from src.tools.github_security import audit_github_account, audit_github_repository
from src.tools.local_security import scan_all_workspace_projects, scan_project_security
from src.tools.plan_approve import (
    apply_approved_gitignore_fix,
    create_davinci_patch_ticket,
    create_remediation_plan,
    verify_remediation_plan,
)
from src.tools.reporting import generate_unified_security_report
from src.tools.sns_security import audit_all_sns_targets, audit_sns_profile, load_sns_targets


def get_agent_config(
    is_web: bool = False,
    conversation_id: str | None = None,
    provider: str | None = None,
    model: str | None = None,
):
    """사이버수사대 경수 2.0 에이전트 설정 객체를 생성해 반환합니다 (Gemini/로컬LLM 공용)."""
    Config.ensure_directories()

    hooks_list = [
        RateLimitHook(max_calls=Config.MAX_TOOL_CALLS_PER_MIN, window_sec=60.0),
        CredentialGuardHook(),
        security_error_handler,
        AuditLogHook(),
    ]
    if not is_web:
        hooks_list.append(interactive.AskQuestionHook())

    base_kwargs = {
        "system_instructions": build_system_instructions(),
        "tools": [
            scan_project_security,
            scan_all_workspace_projects,
            audit_github_account,
            audit_github_repository,
            load_sns_targets,
            audit_sns_profile,
            audit_all_sns_targets,
            generate_unified_security_report,
            create_remediation_plan,
            verify_remediation_plan,
            apply_approved_gitignore_fix,
            create_davinci_patch_ticket,
        ],
        "subagents": [
            local_code_investigator,
            external_exposure_analyst,
            remediation_planner,
        ],
        "capabilities": types.CapabilitiesConfig(
            enable_subagents=True,
            agent_behavior=types.AgentBehavior.INTERACTIVE,
        ),
        "policies": build_policies(),
        "hooks": hooks_list,
        "save_dir": Config.SESSION_SAVE_DIR,
        "app_data_dir": Config.APP_DATA_DIR,
        "workspaces": [Config.WORKSPACE_ROOT],
    }

    if conversation_id:
        base_kwargs["conversation_id"] = conversation_id

    return build_provider_config(base_kwargs, provider=provider, model=model)


async def run_once(prompt: str, provider: str | None, model: str | None) -> None:
    """단일 보안 감사 요청을 1회 실행하고 결과를 스트리밍 출력합니다."""
    config = get_agent_config(is_web=True, provider=provider, model=model)
    async with Agent(config) as agent:
        response = await agent.chat(prompt)
        async for token in response:
            print(token, end="", flush=True)
        print()


async def run_interactive(provider: str | None, model: str | None) -> None:
    """대화형 CLI 루프로 사이버수사대 경수 2.0을 실행합니다."""
    config = get_agent_config(is_web=False, provider=provider, model=model)
    active_provider = provider or Config.AGENT_PROVIDER
    print(
        f"🛡️ 사이버수사대 경수(CyberPetrol 2.0) 출동 "
        f"(백엔드: {active_provider}, 감시구역: {Config.WORKSPACE_ROOT})"
    )
    await interactive.run_interactive_loop(config)


def main() -> None:
    """CLI 인자를 파싱하여 대화형 또는 단발성 모드로 실행합니다."""
    parser = argparse.ArgumentParser(description="사이버수사대 경수(CyberPetrol) 2.0 통합 보안 에이전트")
    parser.add_argument(
        "--provider",
        choices=["gemini", "ollama", "lmstudio", "litert"],
        default=None,
        help="실행 LLM 백엔드 오버라이드",
    )
    parser.add_argument("--model", default=None, help="사용할 모델명 오버라이드")
    parser.add_argument("--prompt", default=None, help="단일 감사 지시를 1회 실행 후 종료")
    args = parser.parse_args()

    try:
        if args.prompt:
            asyncio.run(run_once(args.prompt, args.provider, args.model))
        else:
            asyncio.run(run_interactive(args.provider, args.model))
    except KeyboardInterrupt:
        print("\n🛡️ 사이버수사대 경수 순찰을 종료합니다.")
        sys.exit(0)


if __name__ == "__main__":
    main()
