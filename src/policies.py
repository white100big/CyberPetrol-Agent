"""사이버수사대 경수 최소 권한(Least Privilege) 보안 정책."""

from google.antigravity.hooks import policy


def build_policies() -> list:
    """기본 읽기 전용(Read-Only) + 검증된 보안 감사/Plan & Approve 도구만 허용합니다."""
    return [
        # 기본 전체 차단 (Deny by default)
        policy.deny_all(),
        # 일반 쉘 명령 및 임의 파일 쓰기는 보안실에서 원천 차단 (직무 분리 및 최소 권한)
        policy.deny("run_command", name="deny-arbitrary-shell"),
        policy.deny("edit_file", name="deny-arbitrary-edit"),
        policy.deny("write_to_file", name="deny-arbitrary-write"),
        policy.deny("create_file", name="deny-arbitrary-create"),
        # 읽기 전용 파일 탐색 도구 허용 (D:\Project로 제한)
        policy.allow("view_file", name="allow-view-file"),
        policy.allow("read_file", name="allow-read-file"),
        policy.allow("list_dir", name="allow-list-dir"),
        policy.allow("grep_search", name="allow-grep-search"),
        policy.allow("search_directory", name="allow-search-directory"),
        # 로컬 프로젝트 보안 스캔 도구 허용
        policy.allow("scan_project_security", name="allow-scan-project"),
        policy.allow("scan_all_workspace_projects", name="allow-scan-all"),
        policy.allow("scan_dependencies", name="allow-dependency-scan"),
        policy.allow("create_ticket", name="allow-tracked-ticket"),
        policy.allow("publish_dashboard", name="allow-dashboard"),
        policy.allow("history", name="allow-history"),
        # GitHub 보안 감사 도구 허용
        policy.allow("audit_github_account", name="allow-audit-gh-account"),
        policy.allow("audit_github_repository", name="allow-audit-gh-repo"),
        # SNS 보안 감사 도구 허용
        policy.allow("load_sns_targets", name="allow-load-sns"),
        policy.allow("audit_sns_profile", name="allow-audit-sns-profile"),
        policy.allow("audit_all_sns_targets", name="allow-audit-all-sns"),
        # 리포트 발행 및 Plan & Approve 보완 도구 허용
        policy.allow("generate_unified_security_report", name="allow-report"),
        policy.allow("create_remediation_plan", name="allow-create-plan"),
        policy.allow("verify_remediation_plan", name="allow-verify-plan"),
        policy.allow("create_davinci_patch_ticket", name="allow-patch-ticket"),
    ]
