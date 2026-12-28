"""사이버수사대 경수 2.0 순수 CLI (LLM 비용 0원 정기 순찰 및 즉시 보안 점검용)."""

import argparse
import json
import sys

from src.tools.github_security import audit_github_account, audit_github_repository
from src.tools.local_security import scan_all_workspace_projects, scan_project_security
from src.tools.plan_approve import (
    apply_approved_gitignore_fix,
    create_remediation_plan,
    verify_remediation_plan,
)
from src.tools.reporting import generate_unified_security_report
from src.tools.sns_security import audit_all_sns_targets, audit_sns_profile


def _format_local_md(local_data: dict) -> str:
    """로컬 전수 스캔 JSON을 리포트용 마크다운 요약으로 변환합니다."""
    if "error" in local_data:
        return f"- 오류: {local_data['error']}"
    s = local_data.get("total_summary", {})
    lines = [
        f"- **점검 프로젝트 수**: {local_data.get('total_projects', 0)}개 "
        f"(안전: {local_data.get('clean_projects', 0)}개 / 주의 필요: {local_data.get('risky_projects_count', 0)}개)",
        f"- **심각도 집계**: CRITICAL `{s.get('CRITICAL', 0)}` · HIGH `{s.get('HIGH', 0)}` · "
        f"MEDIUM `{s.get('MEDIUM', 0)}` · LOW `{s.get('LOW', 0)}`",
        "",
    ]
    risky = local_data.get("risky_projects", [])
    if risky:
        lines.append("### 주의 필요 프로젝트 (상위 15개)")
        lines.append("| 프로젝트 | CRITICAL | HIGH | MEDIUM | 대표 이슈 |")
        lines.append("| :--- | :---: | :---: | :---: | :--- |")
        for proj in risky[:15]:
            ps = proj["summary"]
            top = proj["top_findings"][0]["rule"] if proj.get("top_findings") else "-"
            lines.append(
                f"| `{proj['project']}` | {ps['CRITICAL']} | {ps['HIGH']} | {ps['MEDIUM']} | {top} |"
            )
    else:
        lines.append("- 탐지된 주요 로컬 보안 위험이 없습니다.")
    return "\n".join(lines)


def _format_github_md(gh_data: dict) -> str:
    """GitHub 감사 JSON을 리포트용 마크다운 요약으로 변환합니다."""
    if "error" in gh_data:
        return f"- 점검 실패/인증 필요: {gh_data['error']}\n- 권고: {gh_data.get('recommendation', '')}"
    lines = [
        f"- **계정**: `{gh_data.get('username')}` (인증 방식: `{gh_data.get('auth_mode')}`)",
        f"- **조회된 저장소**: {gh_data.get('checked_repos', 0)}개 "
        f"(공개: {gh_data.get('public_repos', 0)}개 / 비공개: {gh_data.get('private_repos', 0)}개)",
    ]
    warnings = gh_data.get("warnings", [])
    if warnings:
        lines.append("\n### 주요 경고")
        for w in warnings[:10]:
            lines.append(f"- {w}")
    return "\n".join(lines)


def _format_sns_md(sns_data: dict) -> str:
    """SNS 점검 JSON을 리포트용 마크다운 요약으로 변환합니다."""
    if "error" in sns_data:
        return f"- 설정 오류: {sns_data['error']}"
    lines = [
        f"- **대상 설정 파일**: `{sns_data.get('loaded_from')}`",
        f"- **점검 대상 수**: {sns_data.get('total_targets', 0)}개",
        "",
    ]
    for item in sns_data.get("results", []):
        status = item.get("status", "unknown")
        name = item.get("target_name", item.get("url"))
        count = item.get("total_findings", 0)
        lines.append(f"- **{name}** (`{item.get('url')}`) — 상태: `{status}`, 탐지 이슈: `{count}건`")
        for f in item.get("findings", [])[:5]:
            lines.append(f"  - [{f.get('severity')}] {f.get('rule')}: `{f.get('evidence')}`")
    return "\n".join(lines)


def main() -> None:
    """사이버수사대 경수 보안 도구를 서브커맨드로 즉시 실행합니다."""
    parser = argparse.ArgumentParser(
        prog="cyberpetrol-cli",
        description="사이버수사대 경수 2.0 순수 CLI 보안 감사 도구 (정기 순찰 · Codex · Antigravity 공용)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_proj = sub.add_parser("scan-project", help="단일 프로젝트 심층 보안 스캔")
    p_proj.add_argument("project", help="프로젝트명 또는 절대 경로")
    p_proj.add_argument("--no-code-risks", action="store_true", help="코드 패턴 위험 검사 생략")

    p_all = sub.add_parser("scan-all", help="D:\\Project 전체 프로젝트 전수 보안 순찰")
    p_all.add_argument("--root", default="", help="작업 공간 루트 경로")
    p_all.add_argument("--include-code-risks", action="store_true", help="코드 패턴 위험도 함께 스캔")

    p_gh = sub.add_parser("audit-github", help="GitHub 계정 전체 저장소 보안 감사")
    p_gh.add_argument("--username", default="", help="GitHub 사용자명")

    p_repo = sub.add_parser("audit-repo", help="특정 GitHub 저장소 정밀 보안 감사")
    p_repo.add_argument("owner", help="저장소 소유자")
    p_repo.add_argument("repo", help="저장소명")

    p_sns = sub.add_parser("audit-sns", help="단일 SNS/공개 프로필 URL 보안 점검")
    p_sns.add_argument("url", help="점검할 공개 프로필 URL")
    p_sns.add_argument("--platform", default="web", help="플랫폼 유형 (github/youtube/instagram/x/blog)")

    p_sns_all = sub.add_parser("audit-sns-all", help="등록된 모든 SNS 대상 일괄 보안 점검")
    p_sns_all.add_argument("--file", default="", help="SNS 대상 JSON 파일 경로")

    p_patrol = sub.add_parser("full-patrol", help="로컬 전체 + GitHub + SNS 통합 순찰 및 마크다운 리포트 생성")
    p_patrol.add_argument("--username", default="", help="GitHub 사용자명")
    p_patrol.add_argument("--title", default="사이버수사대 경수 정기 통합 보안 순찰 리포트", help="리포트 제목")

    p_verify = sub.add_parser("plan-verify", help="승인 계획서(plan_id) 유효성 검증")
    p_verify.add_argument("plan_id", help="검증할 plan_id")

    p_apply = sub.add_parser("plan-apply-gitignore", help="승인된 .gitignore 보안 보완 계획 적용")
    p_apply.add_argument("plan_id", help="적용할 plan_id")
    p_apply.add_argument("--approve", action="store_true", help="사용자 명시적 승인 플래그")

    args = parser.parse_args()

    if args.command == "scan-project":
        print(scan_project_security(args.project, include_code_risks=not args.no_code_risks))
    elif args.command == "scan-all":
        print(scan_all_workspace_projects(args.root, include_code_risks=args.include_code_risks))
    elif args.command == "audit-github":
        print(audit_github_account(args.username))
    elif args.command == "audit-repo":
        print(audit_github_repository(args.owner, args.repo))
    elif args.command == "audit-sns":
        print(audit_sns_profile(args.url, platform=args.platform))
    elif args.command == "audit-sns-all":
        print(audit_all_sns_targets(args.file))
    elif args.command == "full-patrol":
        local_data = json.loads(scan_all_workspace_projects())
        gh_data = json.loads(audit_github_account(args.username))
        sns_data = json.loads(audit_all_sns_targets())
        report_res = generate_unified_security_report(
            local_summary=_format_local_md(local_data),
            github_summary=_format_github_md(gh_data),
            sns_summary=_format_sns_md(sns_data),
            report_title=args.title,
        )
        print(report_res)
    elif args.command == "plan-verify":
        print(verify_remediation_plan(args.plan_id))
    elif args.command == "plan-apply-gitignore":
        print(apply_approved_gitignore_fix(args.plan_id, approved=args.approve))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
