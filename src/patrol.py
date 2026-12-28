"""영역별 결과와 실행 상태를 모아 한 번의 순찰로 기록합니다."""

import json
import sqlite3
from pathlib import Path
from uuid import uuid4

from src import __version__, operations
from src.hooks.audit_log import sanitize, record_event
from src.history import record_run


def _local(data):
    counts = data.get("total_summary", {})
    c = data.get("coverage", {})
    lines = [
        f"- 작업 공간 `{data.get('workspace_root', '-')}`",
        f"- 프로젝트 {data.get('total_projects', 0)}개 중 완료 {data.get('complete_projects', 0)}개, "
        f"부분 {data.get('partial_projects', 0)}개, 실패 {data.get('failed_projects', 0)}개",
        f"- 파일 검사 {c.get('scanned', 0)}개 / 대상 {c.get('eligible', 0)}개, "
        f"한도 초과 {c.get('remaining', 0)}개, 건너뜀 {c.get('skipped', 0)}개, 오류 {c.get('failed', 0)}건",
        f"- 검사 방식 {data.get('settings', {}).get('mode', 'quick')} · 이전 결과 재사용 {c.get('reused', 0)}개",
        "- 비활성 규칙 " + (", ".join(data.get("disabled_rules", [])) or "없음"),
        "- 관측된 위험 " + " · ".join(f"{key} {value}" for key, value in counts.items()),
    ]
    for project in data.get("projects", []):
        if project["status"] != "complete":
            lines.append(f"- {project['project']} · {project['status']} · {project['coverage']['reasons']}")
    for p in data.get("risky_projects", []):
        top = p["top_findings"][0]
        lines.append(f"- {p['project']} · {top['severity']} · {top['rule']}")
    for p in data.get("projects", []):
        for item in p["findings"]:
            if item["severity"] == "CRITICAL":
                lines.append(f"- **긴급** {item['rule']} · `{item['file']}` {item['line']}행")
    return "\n".join(lines)


def _github(data):
    lines = [f"- 계정 `{data.get('username', '-')}` · 목록 {data.get('checked_repos', 0)}개 · "
             f"정밀 검사 {data.get('inspected_repos', 0)}개"]
    lines.append(f"- 조회 범위 {data.get('access_scope', '-')} · 목록 잘림 {data.get('truncated', False)}")
    for audit in data.get("repository_audits", []):
        lines.append(f"- {audit.get('repository', '-')} · {audit.get('status', 'failed')}")
        for item in audit.get("findings", []):
            lines.append(f"  - {item['severity']} · {item['rule']}")
    lines.extend(f"- {w}" for w in data.get("warnings", []))
    return "\n".join(lines)


def _sns(data):
    lines = [f"- 등록 대상 {data.get('total_targets', 0)}개"]
    for item in data.get("results", []):
        count = f"{item['total_findings']}건" if item.get("status") == "audited" else "미산정"
        lines.append(f"- {item.get('target_name', '-')} · {item.get('status')} · {count}")
        lines.extend(f"  - {issue['severity']} · {issue['rule']}" for issue in item.get("findings", []))
    return "\n".join(lines)


def _section(data, formatter):
    if data.get("status") == "not_requested":
        return "이번 순찰 범위에서 제외"
    status = data.get("status", "failed")
    summary = f"**{status}**"
    if data.get("error"):
        summary += f" · {data['error']}"
    if status not in ("failed", "not_configured"):
        summary += "\n" + formatter(data)
    return summary


def run_patrol(root="", username="", local_only=False, title="정기 통합 보안 순찰", **options):
    """한 영역의 오류가 다른 영역의 보고서를 막지 않게 합니다."""
    run_id = uuid4().hex
    mode = options.get("mode", "quick")
    options.setdefault("include_code_risks", mode in {"deep", "incremental"})
    local = json.loads(operations.scan_all_workspace_projects(root, **options))
    github = sns = {"status": "not_requested"}
    if not local_only:
        github = json.loads(operations.audit_github_account(username, limit=0, deep=mode == "deep"))
        github.setdefault("status", "failed")
        sns = json.loads(operations.audit_all_sns_targets())
    sources = {"local": local, "github": github, "sns": sns}
    states = {name: item.get("status", "failed") for name, item in sources.items()}
    active = [s for s in states.values() if s != "not_requested"]
    status = "complete" if all(s == "complete" for s in active) else "partial"
    if not any(s in ("complete", "partial") for s in active):
        status = "failed"
    if any("audit_warning" in s for s in sources.values()) and status == "complete":
        status = "partial"
    result = {"run_id": run_id, "version": __version__, "status": status, "sources": states}
    result["local_coverage"] = local.get("coverage", {})
    result["mode"] = mode
    try:
        changes = record_run(result, sources, mode)
        result["changes"] = changes
        change_line = (f"이번 순찰의 경보 묶음 · 신규 {changes['new']} · 지속 {changes['ongoing']} · "
                       f"재발 {changes['reopened']} · 재검증 종결 {changes['resolved']}")
    except (sqlite3.Error, OSError):
        change_line = "이력 저장 실패 · 이전 경보의 상태를 확인하세요."
        result["history_warning"] = change_line
        if status == "complete":
            result["status"] = status = "partial"
    report = json.loads(operations.generate_unified_security_report(
        local_summary=change_line + "\n\n" + _section(local, _local), github_summary=_section(github, _github),
        sns_summary=_section(sns, _sns), report_title=f"[{status}] {title}",
    ))
    result.update(report)
    if report.get("report_created"):
        try:
            path = Path(report["report_path"]).with_suffix(".json")
            path.write_text(json.dumps(sanitize({**result, "details": sources}), ensure_ascii=False,
                                       indent=2), encoding="utf-8")
            result["details_path"] = str(path)
        except OSError:
            result.update(status="failed", error="상세 결과 저장 실패")
    else:
        result["status"] = "failed"
    if not record_event("full-patrol", result["status"], run_id):
        result["audit_warning"] = "감사 로그 기록 실패"
    return result
