"""사이버수사대 경수 표준 MCP 서버 (Antigravity · Codex · Claude Code · LM Studio 공용)."""

try:
    # mcp 2.x 표준 서버 클래스
    from mcp.server.mcpserver import MCPServer
except ImportError:
    # mcp 1.x 하위 호환
    from mcp.server.fastmcp import FastMCP as MCPServer

from src.operations import audit_github_account, audit_github_repository
from src.operations import scan_all_workspace_projects, scan_project_security
from src.operations import (
    get_history,
    issue_ticket,
    export_dashboard,
    scan_dependencies,
    create_davinci_patch_ticket,
    create_remediation_plan,
    verify_remediation_plan,
)
from src.operations import generate_unified_security_report
from src.operations import audit_all_sns_targets, audit_sns_profile, load_sns_targets

# MCP 서버 인스턴스 생성
mcp = MCPServer("cyberpetrol-agent")


@mcp.tool()
def cyberpetrol_audit_dependencies(project: str, advisory_file: str = "") -> str:
    """로컬 의존성 목록과 보안 공지 JSON을 대조합니다."""
    return scan_dependencies(project, advisory_file)


@mcp.tool()
def cyberpetrol_dashboard() -> str:
    """최신 이력으로 로컬 관제판을 다시 만듭니다."""
    return export_dashboard()


@mcp.tool()
def cyberpetrol_ticket_for_issue(issue_id: str) -> str:
    """정밀 재검증 가능한 경보를 개발실 티켓으로 연결합니다."""
    return issue_ticket(issue_id)


@mcp.tool()
def cyberpetrol_history(state: str = "open", limit: int = 100) -> str:
    """최근 순찰 및 경보 이력을 조회합니다."""
    return get_history(state, limit)


@mcp.tool()
def cyberpetrol_scan_project(project_name_or_path: str, include_code_risks: bool = True, mode: str = "quick") -> str:
    """단일 로컬 프로젝트의 시크릿 노출, .env 보호 누락, 위험 코드 패턴을 정밀 스캔합니다."""
    return scan_project_security(project_name_or_path, include_code_risks=include_code_risks, mode=mode)


@mcp.tool()
def cyberpetrol_scan_all_projects(workspace_root: str = "", mode: str = "quick") -> str:
    """D:\\Project 전체 프로젝트를 순찰하여 시크릿 및 .env 보안 위험을 전수 집계합니다."""
    return scan_all_workspace_projects(workspace_root, mode=mode, include_code_risks=mode != "quick")


@mcp.tool()
def cyberpetrol_audit_github_account(username: str = "", deep: bool = False) -> str:
    """GitHub 계정의 공개/비공개 저장소 현황과 보안 경고를 점검합니다."""
    return audit_github_account(username, limit=0, deep=deep)


@mcp.tool()
def cyberpetrol_audit_github_repo(owner: str, repo: str) -> str:
    """특정 GitHub 저장소의 민감 파일 노출, 브랜치 보호, Dependabot, Actions 실패를 감사합니다."""
    return audit_github_repository(owner, repo)


@mcp.tool()
def cyberpetrol_audit_sns_profile(url: str, platform: str = "web", check_links: bool = False) -> str:
    """공개 SNS/웹 프로필 URL의 개인정보 노출과 위험 외부 링크를 점검합니다."""
    return audit_sns_profile(url, platform=platform, check_links=check_links)


@mcp.tool()
def cyberpetrol_audit_all_sns(targets_file: str = "") -> str:
    """등록된 모든 SNS 대상(sns_targets.json)을 일괄 보안 점검합니다."""
    return audit_all_sns_targets(targets_file)


@mcp.tool()
def cyberpetrol_generate_report(
    local_summary: str = "",
    github_summary: str = "",
    sns_summary: str = "",
    report_title: str = "정기 통합 보안 순찰 리포트",
) -> str:
    """로컬·GitHub·SNS 감사 결과를 마크다운 통합 보안 리포트로 저장합니다."""
    return generate_unified_security_report(local_summary, github_summary, sns_summary, report_title)


@mcp.tool()
def cyberpetrol_create_plan(
    action_type: str, target_path: str, description: str, changes_preview: str
) -> str:
    """보안 보완 실행 전 30분 만료·SHA-256 해시 기반 승인 계획서를 생성합니다."""
    return create_remediation_plan(action_type, target_path, description, changes_preview)


@mcp.tool()
def cyberpetrol_verify_plan(plan_id: str) -> str:
    """승인 계획서의 만료 및 대상 파일 무결성을 검증합니다."""
    return verify_remediation_plan(plan_id)


@mcp.tool()
def cyberpetrol_create_davinci_ticket(
    title: str, target_project: str, findings_summary: str, recommended_fixes: str
) -> str:
    """코드 수정이 필요한 취약점을 개발실(Davinci-Agent)에 전달할 공식 패치 티켓으로 발행합니다."""
    return create_davinci_patch_ticket(title, target_project, findings_summary, recommended_fixes)


if __name__ == "__main__":
    mcp.run()
