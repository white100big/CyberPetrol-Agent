"""GitHub 계정 및 저장소 보안 감사 도구 (gh CLI 우선 + GitHub REST API 폴백)."""

import json
import shutil
import subprocess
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
            ["gh", "api", endpoint],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return True, json.loads(proc.stdout)
        return False, (proc.stderr or proc.stdout or "gh api 실패").strip()
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return False, str(exc)


def _http_api_json(endpoint: str) -> tuple[bool, dict | list | str]:
    """httpx를 사용해 GitHub REST API를 호출합니다 (GITHUB_TOKEN 선택적 사용)."""
    url = f"https://api.github.com/{endpoint.lstrip('/')}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CyberPetrol-Agent/2.0",
    }
    if Config.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {Config.GITHUB_TOKEN}"
    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(url, headers=headers)
            if resp.status_code == 200:
                return True, resp.json()
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
    except httpx.HTTPError as exc:
        return False, str(exc)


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


def audit_github_account(username: str = "", limit: int = 30) -> str:
    """GitHub 계정의 전체 저장소 공개/비공개 현황과 기본 보안 상태를 감사합니다."""
    target_user = (username or Config.GITHUB_USERNAME).strip()
    if not target_user:
        return json.dumps({"error": "GITHUB_USERNAME이 설정되지 않았습니다."}, ensure_ascii=False)

    # gh CLI 인증 시 본인 비공개 저장소까지 포함(/user/repos), 아니면 공개 저장소(/users/{user}/repos)
    ok, data, auth_mode = _github_get(f"user/repos?per_page={limit}&sort=updated")
    if not ok or not isinstance(data, list):
        ok, data, auth_mode = _github_get(f"users/{target_user}/repos?per_page={limit}&sort=updated")

    if not ok or not isinstance(data, list):
        return json.dumps(
            {
                "username": target_user,
                "auth_mode": auth_mode,
                "error": str(data),
                "recommendation": "`gh auth login`으로 로그인하거나 .env에 읽기 전용 GITHUB_TOKEN을 설정하세요.",
            },
            indent=2,
            ensure_ascii=False,
        )

    repos_summary: list[dict] = []
    public_count = 0
    private_count = 0
    warnings: list[str] = []

    for repo in data:
        is_private = bool(repo.get("private", False))
        if is_private:
            private_count += 1
        else:
            public_count += 1

        full_name = repo.get("full_name", "")
        default_branch = repo.get("default_branch", "main")
        has_wiki = bool(repo.get("has_wiki", False))
        archived = bool(repo.get("archived", False))

        repos_summary.append({
            "full_name": full_name,
            "visibility": "private" if is_private else "public",
            "default_branch": default_branch,
            "archived": archived,
            "updated_at": repo.get("updated_at"),
            "open_issues_count": repo.get("open_issues_count", 0),
            "url": repo.get("html_url"),
        })

        if not is_private and not archived and has_wiki:
            warnings.append(f"[LOW] 공개 저장소 `{full_name}`의 Wiki 기능이 활성화되어 있습니다.")

    result = {
        "username": target_user,
        "auth_mode": auth_mode,
        "checked_repos": len(repos_summary),
        "public_repos": public_count,
        "private_repos": private_count,
        "warnings": warnings[:20],
        "repositories": repos_summary,
    }
    return json.dumps(result, indent=2, ensure_ascii=False)


def audit_github_repository(owner: str, repo: str) -> str:
    """특정 GitHub 저장소의 민감 파일 노출, 보안 설정(Dependabot/CI/브랜치보호), 최근 Actions 실패를 정밀 감사합니다."""
    repo_slug = f"{owner}/{repo}"
    ok, meta, auth_mode = _github_get(f"repos/{repo_slug}")
    if not ok or not isinstance(meta, dict):
        return json.dumps({"repository": repo_slug, "error": str(meta)}, ensure_ascii=False)

    default_branch = meta.get("default_branch", "main")
    is_private = bool(meta.get("private", False))
    findings: list[dict] = []

    # 1. 저장소 루트 파일 목록 점검
    ok_contents, contents, _ = _github_get(f"repos/{repo_slug}/contents")
    root_names: set[str] = set()
    if ok_contents and isinstance(contents, list):
        for item in contents:
            name = str(item.get("name", ""))
            lower = name.lower()
            root_names.add(lower)
            if lower in SENSITIVE_REPO_FILES or lower.endswith((".pem", ".key", ".p12")):
                findings.append({
                    "severity": "CRITICAL",
                    "rule": "저장소 루트에 민감 파일이 커밋되어 있음",
                    "evidence": name,
                    "recommendation": "즉시 해당 파일의 키/자격증명을 폐기·재발급하고 Git 이력에서 제거하세요.",
                })

    if ".gitignore" not in root_names:
        findings.append({
            "severity": "HIGH",
            "rule": ".gitignore 파일 누락",
            "evidence": "루트에 .gitignore 없음",
            "recommendation": "언어/프레임워크에 맞는 .gitignore와 .env 차단 규칙을 추가하세요.",
        })
    if "security.md" not in root_names and not is_private:
        findings.append({
            "severity": "LOW",
            "rule": "공개 저장소에 SECURITY.md 보안 정책 누락",
            "evidence": "SECURITY.md 없음",
            "recommendation": "취약점 제보 절차를 담은 SECURITY.md 추가를 권장합니다.",
        })

    # 2. .github 하위 보안 자동화(dependabot.yml, workflows) 확인
    ok_gh_dir, gh_items, _ = _github_get(f"repos/{repo_slug}/contents/.github")
    gh_names = {str(i.get("name", "")).lower() for i in gh_items} if ok_gh_dir and isinstance(gh_items, list) else set()
    if "dependabot.yml" not in gh_names and "dependabot.yaml" not in gh_names:
        findings.append({
            "severity": "MEDIUM",
            "rule": "Dependabot 자동 보안 업데이트 미설정",
            "evidence": ".github/dependabot.yml 없음",
            "recommendation": "의존성 취약점 자동 PR을 위해 .github/dependabot.yml을 구성하세요.",
        })

    # 3. 기본 브랜치 보호 규칙 확인
    ok_prot, prot_data, _ = _github_get(f"repos/{repo_slug}/branches/{default_branch}/protection")
    branch_protected = ok_prot and isinstance(prot_data, dict)
    if not branch_protected:
        findings.append({
            "severity": "MEDIUM",
            "rule": f"기본 브랜치({default_branch}) 보호 규칙 미적용 또는 확인 불가",
            "evidence": str(prot_data)[:120] if not ok_prot else "미보호",
            "recommendation": "강제 푸시 금지 및 PR 리뷰 필수 설정을 권장합니다.",
        })

    # 4. 최근 GitHub Actions 워크플로우 실행 결과 확인
    failed_runs: list[dict] = []
    ok_runs, runs_data, _ = _github_get(f"repos/{repo_slug}/actions/runs?per_page=5")
    if ok_runs and isinstance(runs_data, dict):
        for run in runs_data.get("workflow_runs", []):
            if run.get("conclusion") in ("failure", "timed_out"):
                failed_runs.append({
                    "name": run.get("name"),
                    "conclusion": run.get("conclusion"),
                    "created_at": run.get("created_at"),
                    "html_url": run.get("html_url"),
                })
        if failed_runs:
            findings.append({
                "severity": "MEDIUM",
                "rule": "최근 GitHub Actions 워크플로우 실패 감지",
                "evidence": f"{len(failed_runs)}건 실패 ({failed_runs[0]['name']})",
                "recommendation": "실패한 CI/배포 로그를 점검하고 수정하세요.",
            })

    result = {
        "repository": repo_slug,
        "visibility": "private" if is_private else "public",
        "default_branch": default_branch,
        "branch_protected": branch_protected,
        "auth_mode": auth_mode,
        "failed_workflow_runs": failed_runs,
        "total_findings": len(findings),
        "findings": findings,
    }
    return json.dumps(result, indent=2, ensure_ascii=False)
