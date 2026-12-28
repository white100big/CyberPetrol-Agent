"""영역별 결과와 실행 상태를 모아 한 번의 순찰로 기록합니다."""

import json
import sqlite3
from pathlib import Path
from uuid import uuid4

from src import __version__, operations
from src.config import Config
from src.hooks.audit_log import location_id, sanitize, record_event
from src.history import finish_run, record_run, unique_sns_results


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
    results = unique_sns_results(data.get("results", []))
    lines = [f"- 등록 대상 {data.get('total_targets', 0)}개 · 중복 제외 {len(results)}개"]
    for item in results:
        count = f"{len(item.get('findings', []))}건" if item.get("status") == "audited" else "미산정"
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


def _dependencies(local, feed, root=""):
    """목록이 있는 프로젝트만 공통 공지와 대조합니다."""
    configured = Path(feed) if feed else Path(Config.APP_DATA_DIR) / "advisories.json"
    if not configured.is_absolute() or not configured.is_file():
        return {"status": "not_configured", "projects": [], "error": "공통 보안 공지의 절대 경로를 확인하세요."}
    results = []
    paths = None
    for p in local.get("projects", []):
        if p["status"] == "failed":
            continue
        folder = Path(p["path"])
        info = {"project": p["project"], "path": p["path"]}
        if "target_id" in p:
            # 표시용으로 가린 경로를 실제 파일 조회에 사용하지 않습니다.
            if paths is None:
                try:
                    workspace = Path(root or Config.WORKSPACE_ROOT).absolute()
                    paths = {location_id(str(entry)): entry for entry in workspace.iterdir()}
                except OSError:
                    paths = {}
            info["target_id"] = p["target_id"]
            folder = paths.get(p["target_id"])
            if not folder:
                results.append(dict(info, status="failed", error="프로젝트 위치를 다시 확인할 수 없습니다."))
                continue
        if not any((folder / f).is_file() for f in ("uv.lock", "pyproject.toml", "package-lock.json", "requirements.txt")):
            continue
        check = json.loads(operations.scan_dependencies(str(folder), str(configured)))
        results.append(dict(check, **info))
    complete = bool(results) and all(p["status"] == "complete" for p in results)
    return {"status": "complete" if complete else "partial", "projects": results}


def _dependency_summary(data):
    lines = ["### 의존성 점검", data["status"]]
    if data.get("error"):
        lines.append(data["error"])
    if not data.get("projects"):
        lines.append("점검한 의존성 목록이 없습니다.")
    for p in data.get("projects", []):
        lines.append(f"- {p['project']} · {p['status']} · 패키지 {p.get('checked_packages', 0)} / "
                     f"{p.get('total_packages', 0)}개 대조")
        lines.extend(f"  - {item['severity']} · {item['rule']} · {item['evidence']}" for item in p.get("findings", []))
    return "\n".join(lines)


def run_patrol(root="", username="", local_only=False, title="정기 통합 보안 순찰",
               dependencies=False, advisories="", **options):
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
    deps_text = ""
    if dependencies or advisories:
        sources["dependencies"] = _dependencies(local, advisories, root)
        deps_text = "\n\n" + _dependency_summary(sources["dependencies"])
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
        # 산출물을 쓰는 중 프로세스가 종료돼도 실행이 완료된 것으로 기록하지 않습니다.
        changes = record_run(dict(result, status="report_pending"), sources, mode)
        result["changes"] = changes
        change_line = (f"이번 순찰의 경보 묶음 · 신규 {changes['new']} · 지속 {changes['ongoing']} · "
                       f"재발 {changes['reopened']} · 재검증 종결 {changes['resolved']}")
    except (sqlite3.Error, OSError):
        change_line = "이력 저장 실패 · 이전 경보의 상태를 확인하세요."
        result["history_warning"] = change_line
        if status == "complete":
            result["status"] = status = "partial"
    try:
        report = json.loads(operations.generate_unified_security_report(
            local_summary=change_line + "\n\n" + _section(local, _local) + deps_text, github_summary=_section(github, _github),
            sns_summary=_section(sns, _sns), report_title=f"[{status}] {title}",
        ))
    except (OSError, ValueError):
        report = {"report_created": False, "error": "보고서 저장 실패"}
    result.update(report)
    if report.get("report_created"):
        try:
            path = Path(Config.REPORTS_DIR) / Path(report["report_path"]).with_suffix(".json").name
            path.write_text(json.dumps(sanitize({**result, "details": sources}), ensure_ascii=False,
                                       indent=2), encoding="utf-8")
            result["details_path"] = sanitize(str(path))
        except OSError:
            result.update(status="failed", error="상세 결과 저장 실패")
    else:
        result["status"] = "failed"
    if not record_event("full-patrol", result["status"], run_id):
        result["audit_warning"] = "감사 로그 기록 실패"
    if result.get("audit_warning") and result["status"] == "complete":
        result["status"] = "partial"
    if "changes" in result:
        try:
            finish_run(run_id, result["status"])
            dashboard = json.loads(operations.export_dashboard())
            if "error" in dashboard or dashboard.get("audit_warning"):
                result["dashboard_warning"] = "관제판 또는 감사 기록 저장 실패"
                if result["status"] == "complete":
                    result["status"] = "partial"
                    finish_run(run_id, "partial")
            else:
                result.update(dashboard)
        except (sqlite3.Error, OSError):
            result["history_warning"] = "이력의 최종 실행 상태 저장 실패"
            if result["status"] == "complete":
                result["status"] = "partial"
    return result
