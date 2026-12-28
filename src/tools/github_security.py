"""GitHub 계정 및 저장소 보안 감사 도구 (gh CLI 우선 + GitHub REST API 폴백)."""

import json
import re
import shutil
import subprocess
from urllib.parse import quote

import httpx

from src.config import Config

# 저장소 루트/하위에 커밋되면 위험한 민감 파일명 패턴
SENSITIVE_REPO_FILES = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "serviceaccountkey.json",
    "firebase-adminsdk.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
}


def _gh_api_json(endpoint: str) -> tuple[bool, dict | list | str]:
    """gh CLI 인증 세션을 사용해 GitHub API를 호출합니다."""
    if not shutil.which("gh"):
        return False, "gh CLI 미설치"
    try:
        proc = subprocess.run(
            ["gh", "api", "--hostname", "github.com", endpoint],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return True, json.loads(proc.stdout)
        return False, "gh API 조회 실패"
    except (OSError, subprocess.SubprocessError, ValueError):
        return False, "gh 응답 처리 실패"


def _http_api_json(endpoint: str) -> tuple[bool, dict | list | str]:
    """httpx를 사용해 GitHub REST API를 호출합니다 (GITHUB_TOKEN 선택적 사용)."""
    url = f"https://api.github.com/{endpoint.lstrip('/')}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CyberPetrol-Agent",
    }
    if Config.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {Config.GITHUB_TOKEN}"
    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(url, headers=headers)
            if resp.status_code == 200:
                return True, resp.json()
            return False, f"HTTP {resp.status_code}"
    except (httpx.HTTPError, ValueError):
        return False, "REST 응답 처리 실패"


def _github_get(endpoint: str) -> tuple[bool, dict | list | str, str]:
    """gh CLI 우선, 실패 시 REST API로 폴백해 GitHub 데이터를 조회합니다."""
    ok, data = _gh_api_json(endpoint)
    if ok:
        return True, data, "gh_cli"
    ok2, data2 = _http_api_json(endpoint)
    if ok2:
        mode = "rest_api_token" if Config.GITHUB_TOKEN else "rest_api_public"
        return True, data2, mode
    return False, f"gh 오류({data}) / REST 오류({data2})", "failed"


def _valid_slug(owner: str, name: str) -> bool:
    return bool(
        re.fullmatch(r"[a-zA-Z0-9_-]+", owner)
        and re.fullmatch(r"[a-zA-Z0-9._-]+", name)
        and name not in (".", "..")
    )


def _owned_name(data: dict, target: str) -> str | None:
    """응답의 전체 이름과 소유자를 요청한 계정에 대조합니다."""
    if not isinstance(data, dict) or not isinstance(data.get("full_name"), str):
        return None
    owner, _, name = data["full_name"].partition("/")
    details = data.get("owner", {})
    if not isinstance(details, dict) or not _valid_slug(owner, name):
        return None
    if owner.lower() != target.lower() or str(details.get("login", owner)).lower() != target.lower():
        return None
    if str(data.get("name", name)).lower() != name.lower():
        return None
    return name


def _list_owned(target: str, limit: int, result: dict) -> None:
    """인증 계정이 대상과 같을 때만 본인 목록을 사용하고, 조회 한도와 실패를 표시합니다."""
    ok, identity, session = _github_get("user")
    owned = bool(
        ok and isinstance(identity, dict) and session != "rest_api_public"
        and str(identity.get("login", "")).lower() == target.lower()
    )
    page_size = min(100, limit + 1) if limit else 100
    page = 1
    seen = set()
    repos = result["repositories"]
    warnings = result["warnings"]
    while True:
        base = "user/repos?affiliation=owner" if owned else f"users/{target}/repos?type=owner"
        endpoint = f"{base}&sort=updated&per_page={page_size}&page={page}"
        ok, items, mode = _github_get(endpoint)
        if not ok or not isinstance(items, list) or (owned and mode != session):
            if page == 1 and owned:
                owned = False
                continue
            if page == 1:
                result.update(status="failed", error="GitHub 저장소 목록을 조회하지 못했습니다.")
            else:
                result.update(status="partial", truncated=True)
                warnings.append(f"{page}번째 목록을 조회하지 못해 이전 페이지까지만 집계했습니다.")
            return
        if page == 1:
            result.update(auth_mode=mode, access_scope="owned" if owned else "public_only")
            if not owned:
                warnings.append("대상 계정의 공개 저장소만 확인했습니다. 비공개 저장소는 미확인입니다.")
                result["status"] = "partial"
            elif isinstance(identity.get("owned_private_repos"), int):
                result["expected_private_repos"] = identity["owned_private_repos"]

        before = len(repos)
        for item in items:
            name = _owned_name(item, target)
            if (not name or name.lower() in seen or not isinstance(item.get("private"), bool)
                    or (item["private"] and not owned)):
                result["status"] = "partial"
                result["excluded_repos"] += 1
                continue
            if limit and len(repos) >= limit:
                result.update(status="partial", truncated=True)
                warnings.append(f"조회 한도 {limit}개에 도달했습니다. 전체 페이지는 limit=0을 사용하세요.")
                return
            seen.add(name.lower())
            visibility = "private" if item["private"] else "public"
            result[f"{visibility}_repos"] += 1
            repos.append({
                "full_name": item["full_name"],
                "visibility": visibility,
                "default_branch": item.get("default_branch"),
                "archived": bool(item.get("archived")),
                "updated_at": item.get("updated_at"),
                "open_issues_count": item.get("open_issues_count"),
                "url": item.get("html_url"),
            })
            if not item["private"] and not item.get("archived") and item.get("has_wiki"):
                warnings.append(f"[LOW] 공개 저장소 {item['full_name']}의 Wiki 기능이 활성화되어 있습니다.")

        if len(items) < page_size:
            return
        if len(repos) == before:
            result.update(status="partial", truncated=True)
            warnings.append("목록에 새로운 대상이 없어 페이지 조회를 중단했습니다.")
            return
        page += 1


def audit_github_account(username: str = "", limit: int = 30, deep: bool = False) -> str:
    """대상 계정 소유 저장소를 조회합니다. limit=0은 전체 페이지, deep은 개별 정밀 검사입니다."""
    target = (username or Config.GITHUB_USERNAME).strip()
    result = {
        "username": target, "status": "complete", "auth_mode": None, "access_scope": None,
        "limit": limit, "deep": deep, "truncated": False, "excluded_repos": 0,
        "checked_repos": 0, "inspected_repos": 0, "public_repos": 0, "private_repos": 0,
        "repositories": [], "repository_audits": [], "warnings": [],
    }
    if not target:
        result.update(status="not_configured", error="GITHUB_USERNAME이 설정되지 않았습니다.")
    elif not _valid_slug(target, "repo") or type(limit) is not int or limit < 0:
        result.update(status="failed", error="GitHub 계정명과 조회 한도(0 이상)를 확인하세요.")
    else:
        _list_owned(target, limit, result)
        result["checked_repos"] = len(result["repositories"])
        if result["excluded_repos"]:
            result["warnings"].append("대상 불일치, 중복 또는 불완전한 저장소 항목은 제외했습니다.")
        if result.get("expected_private_repos", 0) > result["private_repos"] and not result["truncated"]:
            result["status"] = "partial"
            result["warnings"].append("확인 가능한 비공개 저장소가 계정의 보유 수보다 적습니다.")
        if deep:
            for info in result["repositories"]:
                owner, name = info["full_name"].split("/")
                audit = json.loads(audit_github_repository(owner, name))
                result["repository_audits"].append(audit)
                if audit.get("status") in ("complete", "partial"):
                    result["inspected_repos"] += 1
                if audit.get("status") != "complete":
                    result["status"] = "partial"
    return json.dumps(result, ensure_ascii=False, indent=2)


def _directory(path: str) -> dict[str, str] | None:
    """불완전한 목록만 보고 파일이 없다고 판정하지 않습니다."""
    ok, items, _ = _github_get(path)
    if not ok or not isinstance(items, list) or len(items) >= 1000:
        return None
    entries = {}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            return None
        entries[item["name"]] = item.get("type", "file")
    return entries


def _security_policy(base: str, root: dict) -> bool | None:
    """저장소 자체의 정책 문서 위치를 확인합니다. 계정 공통 정책은 별개입니다."""
    unknown = False
    for folder in ("", ".github", "docs"):
        if folder and root.get(folder) != "dir":
            continue
        entries = _directory(f"{base}/contents/{folder}") if folder else root
        if entries is None:
            unknown = True
        elif any(name.lower() == "security.md" and kind == "file" for name, kind in entries.items()):
            return True
    return None if unknown else False


def audit_github_repository(owner: str, repo: str) -> str:
    """저장소 루트, 보안 업데이트, 기본 브랜치 보호, 최근 Actions 결과를 독립적으로 검사합니다."""
    slug = f"{owner}/{repo}"
    base = f"repos/{slug}"
    if not _valid_slug(owner, repo):
        return json.dumps({"status": "failed", "error": "저장소 이름을 확인하세요."}, ensure_ascii=False)
    ok, meta, mode = _github_get(base)
    if (not ok or (_owned_name(meta, owner) or "").lower() != repo.lower()
            or not isinstance(meta.get("private"), bool)):
        return json.dumps({
            "status": "failed", "repository": slug, "error": "요청한 저장소의 정보를 확인할 수 없습니다.",
        }, ensure_ascii=False)

    branch = meta.get("default_branch")
    findings = []
    unknown = []

    def record(severity, rule, evidence, recommendation):
        findings.append({
            "severity": severity, "rule": rule,
            "evidence": evidence, "recommendation": recommendation,
        })

    root = _directory(f"{base}/contents")
    policy = None
    if root is None:
        unknown.append("root_contents")
    else:
        for filename, kind in root.items():
            name = filename.lower()
            if kind == "file" and (name in SENSITIVE_REPO_FILES or name.endswith((".pem", ".key", ".p12"))):
                record("CRITICAL", "저장소 루트에 민감 파일명 발견", filename,
                       "내용을 안전하게 확인하고 노출된 자격 증명을 교체하세요.")
        if root.get(".gitignore") != "file":
            record("HIGH", "루트 .gitignore 파일 누락", "루트 목록에서 미확인",
                   "민감 파일의 Git 제외 정책을 확인하세요.")
        if not meta["private"]:
            policy = _security_policy(base, root)
            if policy is None:
                unknown.append("security_policy")
            elif not policy:
                record("LOW", "저장소 내 SECURITY.md 없음", "루트, .github, docs 위치 확인",
                       "계정 공통 정책 또는 저장소 제보 절차를 확인하세요.")

    # 자동 보안 업데이트와 버전 업데이트 설정 파일은 서로 독립적입니다.
    ok, updates, _ = _github_get(f"{base}/automated-security-fixes")
    update_state = None
    if ok and isinstance(updates, dict):
        if updates.get("enabled") is False:
            update_state = "disabled"
        elif updates.get("enabled") is True and isinstance(updates.get("paused"), bool):
            update_state = "paused" if updates["paused"] else "enabled"
    if update_state is None:
        unknown.append("dependabot_security_updates")
    elif update_state != "enabled":
        reason = "일시 중지" if update_state == "paused" else "비활성화"
        record("MEDIUM", f"Dependabot 보안 업데이트 {reason}", reason,
               "저장소의 보안 업데이트 설정을 확인하세요.")

    protected = None
    if isinstance(branch, str) and branch and branch not in (".", ".."):
        ok, protection, _ = _github_get(f"{base}/branches/{quote(branch, safe='')}")
        if ok and isinstance(protection, dict) and protection.get("name", branch) == branch:
            if isinstance(protection.get("protected"), bool):
                protected = protection["protected"]
    if protected is None:
        unknown.append("branch_protection")
    elif not protected:
        record("MEDIUM", "기본 브랜치 보호 미적용", branch, "기본 브랜치 보호 규칙을 검토하세요.")

    ok, actions, _ = _github_get(f"{base}/actions/runs?per_page=5")
    runs = actions.get("workflow_runs") if ok and isinstance(actions, dict) else None
    failures = None
    if not isinstance(runs, list) or not all(isinstance(run, dict) and "conclusion" in run for run in runs):
        unknown.append("actions")
    else:
        failures = [
            {key: run.get(key) for key in ("name", "conclusion", "created_at", "html_url")}
            for run in runs if run.get("conclusion") in ("failure", "timed_out")
        ]
        if failures:
            record("MEDIUM", "최근 Actions 워크플로우 실패", f"{len(failures)}건",
                   "실패 또는 시간 초과된 워크플로우를 확인하세요.")

    return json.dumps({
        "status": "partial" if unknown else "complete", "unknown_checks": unknown,
        "repository": slug, "visibility": "private" if meta["private"] else "public",
        "default_branch": branch, "branch_protected": protected,
        "dependabot_security_updates": update_state, "repository_security_policy": policy,
        "auth_mode": mode, "failed_workflow_runs": failures,
        "total_findings": len(findings), "findings": findings,
    }, ensure_ascii=False, indent=2)
