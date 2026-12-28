"""CLI, MCP, SDK에 노출하는 공통 감사 경계입니다."""

from src.hooks.audit_log import audited
from src import history, desk
from src.tools import dependencies, github_security, local_security, plan_approve, reporting, sns_security

issue_ticket = audited(desk.create_ticket)
mark_ready = audited(desk.ticket_ready)
export_dashboard = audited(desk.publish_dashboard)
scan_dependencies = audited(dependencies.scan_dependencies)
get_history = audited(history.history)
scan_project_security = audited(local_security.scan_project_security)
scan_all_workspace_projects = audited(local_security.scan_all_workspace_projects)
audit_github_account = audited(github_security.audit_github_account)
audit_github_repository = audited(github_security.audit_github_repository)
load_sns_targets = audited(sns_security.load_sns_targets)
audit_sns_profile = audited(sns_security.audit_sns_profile)
audit_all_sns_targets = audited(sns_security.audit_all_sns_targets)
generate_unified_security_report = audited(reporting.generate_unified_security_report)
create_davinci_patch_ticket = audited(plan_approve.create_davinci_patch_ticket)
create_remediation_plan = audited(plan_approve.create_remediation_plan)
verify_remediation_plan = audited(plan_approve.verify_remediation_plan)
approve_remediation_plan = audited(plan_approve.approve_remediation_plan)
apply_approved_gitignore_fix = audited(plan_approve.apply_approved_gitignore_fix)
