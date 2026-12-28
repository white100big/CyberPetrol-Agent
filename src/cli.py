"""사이버수사대 경수 순수 CLI (LLM 비용 0원 정기 순찰 및 즉시 보안 점검용)."""

import argparse
import json
import sys

from src.operations import audit_github_account, audit_github_repository
from src.operations import scan_all_workspace_projects, scan_project_security
from src.operations import (
    get_history,
    export_dashboard,
    issue_ticket,
    mark_ready,
    scan_dependencies,
    approve_remediation_plan,
    apply_approved_gitignore_fix,
    create_remediation_plan,
    verify_remediation_plan,
)
from src.operations import audit_all_sns_targets, audit_sns_profile
from src import __version__
from src.patrol import run_patrol


def _finish(value):
    data = json.loads(value) if isinstance(value, str) else value
    print(json.dumps(data, ensure_ascii=False, indent=2))
    if data.get("status") == "not_configured":
        raise SystemExit(2)
    if data.get("error") or data.get("status") == "failed":
        raise SystemExit(1)
    if any(data.get(key) is False for key in ("created", "applied", "valid")) or (
        data.get("approved") is False and "valid" not in data
    ):
        raise SystemExit(1)
    if data.get("audit_warning") or data.get("partial") or data.get("status") in {
        "partial", "manual_check_required", "not_configured", "unreachable"
    }:
        raise SystemExit(2)


def _ticket_result(raw):
    data = json.loads(raw)
    if "error" not in data:
        exported = json.loads(export_dashboard())
        if "error" in exported:
            data.update(status="partial", dashboard_warning="관제판 갱신 실패")
        else:
            data.update(exported)
    return data


def main() -> None:
    """사이버수사대 경수 보안 도구를 서브커맨드로 즉시 실행합니다."""
    parser = argparse.ArgumentParser(
        prog="cyberpetrol-cli",
        description="사이버수사대 경수 순수 CLI 보안 감사 도구 (정기 순찰 · Codex · Antigravity 공용)",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("dashboard", help="오프라인 HTML 관제판과 관제실 요약 JSON 갱신")
    p_ticket = sub.add_parser("ticket-create", help="미해결 경보에 대한 개발실 티켓 발행")
    p_ticket.add_argument("issue_id")
    p_ready = sub.add_parser("ticket-ready", help="수정한 티켓을 재검증 대기로 변경")
    p_ready.add_argument("ticket_id")
    p_watch = sub.add_parser("watch", help="작업 공간을 감시하고 변경 시 로컬 순찰")
    p_watch.add_argument("--root", default="")
    p_watch.add_argument("--interval", type=float, default=5, help="변경 확인 간격(초)")
    p_watch.add_argument("--cycles", type=int, default=0, help="확인 횟수, 0이면 계속 실행")
    p_watch.add_argument("--deep-every", type=float, default=86400, help="정밀 재검사 간격(초), 0이면 끔")
    p_deps = sub.add_parser("audit-deps", help="로컬 의존성 목록을 보안 공지와 대조")
    p_deps.add_argument("project")
    p_deps.add_argument("--advisories", default="", help="로컬 OSV 공지 JSON 파일")
    p_history = sub.add_parser("history", help="경보 상태와 최근 순찰 이력 조회")
    p_history.add_argument("--state", choices=("all", "open", "resolved"), default="open")
    p_history.add_argument("--limit", type=int, default=100)

    p_proj = sub.add_parser("scan-project", help="단일 프로젝트 심층 보안 스캔")
    p_proj.add_argument("project", help="프로젝트명 또는 절대 경로")
    p_proj.add_argument("--no-code-risks", action="store_true", help="코드 패턴 위험 검사 생략")

    p_all = sub.add_parser("scan-all", help="D:\\Project 전체 프로젝트 전수 보안 순찰")
    p_all.add_argument("--root", default="", help="작업 공간 루트 경로")
    p_all.add_argument("--include-code-risks", action="store_true", help="코드 패턴 위험도 함께 스캔")

    p_gh = sub.add_parser("audit-github", help="GitHub 계정 전체 저장소 보안 감사")
    p_gh.add_argument("--username", default="", help="GitHub 사용자명")

    p_gh.add_argument("--limit", type=int, default=0, help="목록 상한, 0이면 전체 페이지")
    p_gh.add_argument("--deep", action="store_true", help="저장소마다 세부 설정 조회")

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

    p_patrol.add_argument("--dependencies", action="store_true", help="프로젝트별 의존성 공지 대조")
    p_patrol.add_argument("--advisories", default="", help="공통 로컬 OSV 공지 JSON 절대 경로")
    p_patrol.add_argument("--root", default="")
    p_patrol.add_argument("--local-only", action="store_true", help="외부 요청 없이 로컬만 검사")
    p_create = sub.add_parser("plan-create", help=".gitignore 보완 계획 생성")
    p_create.add_argument("target")
    p_approve = sub.add_parser("plan-approve", help="검토한 변경의 식별값을 확인하고 한 번만 승인")
    p_approve.add_argument("plan_id")
    p_approve.add_argument("digest")
    p_approve.add_argument("--office-handoff", action="store_true", help="별도 승인 기록 후 관제실 적용 대기")

    p_verify = sub.add_parser("plan-verify", help="승인 계획서(plan_id) 유효성 검증")
    p_verify.add_argument("plan_id", help="검증할 plan_id")

    p_apply = sub.add_parser("plan-apply-gitignore", help="승인된 .gitignore 보안 보완 계획 적용")
    p_apply.add_argument("plan_id", help="적용할 plan_id")
    p_apply.add_argument("--approve", action="store_true", help="사용자 명시적 승인 플래그")

    for command in (p_proj, p_all, p_patrol):
        command.add_argument("--mode", choices=("quick", "incremental", "deep"), default="quick")
        command.add_argument("--max-files", type=int, default=400 if command == p_proj else 150)

    args = parser.parse_args()

    if args.command == "watch":
        from src.watcher import watch
        last = None
        try:
            for last in watch(args.root, args.interval, args.cycles, args.deep_every):
                print(json.dumps(last, ensure_ascii=False), flush=True)
        except KeyboardInterrupt:
            return
        except ValueError as exc:
            parser.error(str(exc))
        if last and last["status"] != "complete":
            raise SystemExit(1 if last["status"] == "failed" else 2)
    elif args.command == "ticket-create":
        _finish(_ticket_result(issue_ticket(args.issue_id)))
    elif args.command == "ticket-ready":
        _finish(_ticket_result(mark_ready(args.ticket_id)))
    elif args.command == "dashboard":
        _finish(export_dashboard())
    elif args.command == "audit-deps":
        _finish(scan_dependencies(args.project, args.advisories))
    elif args.command == "history":
        _finish(get_history(args.state, args.limit))
    elif args.command == "scan-project":
        _finish(scan_project_security(args.project, args.max_files, not args.no_code_risks, mode=args.mode))
    elif args.command == "scan-all":
        _finish(scan_all_workspace_projects(args.root, args.max_files,
                                            args.include_code_risks or args.mode != "quick", mode=args.mode))
    elif args.command == "audit-github":
        _finish(audit_github_account(args.username, args.limit, args.deep))
    elif args.command == "audit-repo":
        _finish(audit_github_repository(args.owner, args.repo))
    elif args.command == "audit-sns":
        _finish(audit_sns_profile(args.url, platform=args.platform))
    elif args.command == "audit-sns-all":
        _finish(audit_all_sns_targets(args.file))
    elif args.command == "full-patrol":
        _finish(run_patrol(args.root, args.username, args.local_only, args.title,
                           mode=args.mode, max_files_per_project=args.max_files,
                           dependencies=args.dependencies, advisories=args.advisories))
    elif args.command == "plan-create":
        _finish(create_remediation_plan("gitignore_fix", args.target, "환경 파일 보호", ""))
    elif args.command == "plan-approve":
        _finish(approve_remediation_plan(args.plan_id, args.digest, args.office_handoff))
    elif args.command == "plan-verify":
        _finish(verify_remediation_plan(args.plan_id))
    elif args.command == "plan-apply-gitignore":
        _finish(apply_approved_gitignore_fix(args.plan_id, approved=args.approve))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
