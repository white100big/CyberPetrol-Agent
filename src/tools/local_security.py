"""D:\\Project 로컬 프로젝트 보안 전수 스캐너 (시크릿 · .env · 위험 코드 패턴)."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess

from src.config import Config

# 스캔 제외 디렉토리 (속도 및 노이즈 방지)
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "target",
    ".agent_data",
    "sessions",
    "reports",
    "plans",
    "models",
    "Library",
    "Temp",
    "obj",
}

# 텍스트 스캔 대상 확장자
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".html", ".htm", ".vue", ".svelte", ".sh", ".ps1",
    ".sql", ".md", ".txt", ".tf", ".properties",
}

# 최대 스캔 파일 크기 (256KB)
MAX_FILE_BYTES = 256 * 1024

# 시크릿 탐지 규칙: (심각도, 규칙명, 정규식)
SECRET_RULES: list[tuple[str, str, re.Pattern]] = [
    ("CRITICAL", "Google/Gemini API 키 노출", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("CRITICAL", "OpenAI API 키 노출", re.compile(r"sk-(?:proj-)?[A-Za-z0-9\-_]{32,}")),
    ("CRITICAL", "GitHub PAT 토큰 노출", re.compile(r"(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})")),
    ("CRITICAL", "AWS Access Key 노출", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("CRITICAL", "실결제(Live) 시크릿 키 노출", re.compile(r"(?:sk_live_[A-Za-z0-9]{16,}|live_sk_[A-Za-z0-9]{16,})")),
    ("CRITICAL", "개인 키(Private Key) 파일/문자열 노출", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("HIGH", "Slack/Discord 웹훅 또는 토큰 노출", re.compile(r"(?:xox[baprs]-[0-9A-Za-z\-]{10,}|https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+)")),
    ("HIGH", "DB 연결 문자열 비밀번호 포함", re.compile(r"(?:postgres|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"`]+:[^@\s'\"`]{6,}@")),
]

# 위험 코드 패턴 규칙: (심각도, 규칙명, 정규식, 대상 확장자 집합)
CODE_RISK_RULES: list[tuple[str, str, re.Pattern, set[str]]] = [
    ("HIGH", "Python subprocess shell=True 사용 (명령어 인젝션 위험)", re.compile(r"subprocess\.\w+\([^\)]*shell\s*=\s*True"), {".py"}),
    ("HIGH", "동적 코드 실행 eval()/exec() 사용", re.compile(r"\b(?:eval|exec)\s*\("), {".py", ".js", ".ts", ".tsx", ".jsx"}),
    ("MEDIUM", "SSL 인증서 검증 비활성화 (verify=False)", re.compile(r"verify\s*=\s*False"), {".py"}),
    ("MEDIUM", "프론트엔드 XSS 위험 (dangerouslySetInnerHTML / innerHTML)", re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=)"), {".js", ".ts", ".tsx", ".jsx", ".html"}),
    ("LOW", "모든 네트워크 인터페이스 바인딩 (0.0.0.0)", re.compile(r"['\"]0\.0\.0\.0['\"]"), {".py", ".js", ".ts", ".yaml", ".yml"}),
]

# 플레이스홀더(예시 키) 오탐 방지용 키워드
PLACEHOLDER_HINTS = ("example", "your_", "your-", "dummy", "fake", "placeholder", "xxxx", "1234567890", "redacted")


def _mask_match(secret_value: str) -> str:
    """탐지된 시크릿 원문을 앞 4자리·뒤 4자리만 남기고 안전하게 마스킹합니다."""
    if len(secret_value) <= 10:
        return "[REDACTED]"
    return f"{secret_value[:4]}****...****{secret_value[-4:]}"


def _is_placeholder(line: str, match_text: str) -> bool:
    """예시/문서용 가짜 키나 정규식 패턴 정의 자체를 오탐에서 제외합니다."""
    lower_val = match_text.lower()
    if any(hint in lower_val for hint in PLACEHOLDER_HINTS):
        return True
    return False


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
CERT_EXTENSIONS = {".pem", ".key", ".p12", ".pfx"}


def _linked(info: os.stat_result) -> bool:
    """윈도우 정션을 포함한 재분석 지점과 심볼릭 링크는 따라가지 않습니다."""
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _check_root(path: Path) -> None:
    """진입 경로의 상위 폴더까지 순서대로 확인합니다."""
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if _linked(info) or not stat.S_ISDIR(info.st_mode):
            raise NotADirectoryError


def _coverage() -> dict:
    return {
        "eligible": 0, "scanned": 0, "skipped": 0, "failed": 0, "remaining": 0,
        "excluded": 0, "reasons": {},
    }


def _record(coverage: dict, outcome: str, reason: str) -> None:
    coverage[outcome] += 1
    reasons = coverage["reasons"]
    reasons[reason] = reasons.get(reason, 0) + 1


def _check_env_protection(project_dir: Path, env_files: list[Path], coverage: dict) -> list[dict]:
    """.env 파일의 .gitignore 등록 여부 및 Git 추적 여부를 검사합니다."""
    findings: list[dict] = []
    if not env_files:
        return findings

    gitignore_path = project_dir / ".gitignore"
    gitignore_text = ""
    try:
        info = gitignore_path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if _linked(info) or not stat.S_ISREG(info.st_mode):
            raise OSError
        gitignore_text = gitignore_path.read_text(encoding="utf-8")

    has_env_ignore = any(
        line.strip() in (".env", ".env*", ".env.*", "*.env")
        for line in gitignore_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )

    if info is None:
        findings.append({
            "severity": "HIGH",
            "category": "env_protection",
            "rule": ".env 파일 존재하나 .gitignore 파일 없음",
            "file": str(project_dir / ".env"),
            "line": 0,
            "evidence": ", ".join(p.name for p in env_files),
            "recommendation": "Plan & Approve 도구로 .gitignore를 생성하고 .env를 차단하세요.",
        })
    elif not has_env_ignore:
        findings.append({
            "severity": "HIGH",
            "category": "env_protection",
            "rule": ".gitignore에 .env 차단 규칙 누락",
            "file": str(gitignore_path),
            "line": 0,
            "evidence": ", ".join(p.name for p in env_files),
            "recommendation": ".gitignore에 `.env` 및 `.env.*` 규칙을 추가하세요.",
        })

    # Git 저장소라면 실제 .env가 Git에 추적(커밋)되고 있는지 검사
    git_path = project_dir / ".git"
    try:
        git_info = git_path.lstat()
    except FileNotFoundError:
        git_info = None
    if git_info is not None and _linked(git_info):
        raise OSError
    if git_info is not None:
        for ef in env_files:
            try:
                proc = subprocess.run(
                    ["git", "-C", str(project_dir), "ls-files", "--error-unmatch", ef.name],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0:
                    findings.append({
                        "severity": "CRITICAL",
                        "category": "env_git_tracked",
                        "rule": "민감 환경변수 파일이 Git에 추적(커밋)되고 있음",
                        "file": str(ef),
                        "line": 0,
                        "evidence": ef.name,
                        "recommendation": "즉시 키를 재발급(Rotate)하고 `git rm --cached` 및 이력 정리를 검토하세요.",
                    })
                if proc.returncode not in (0, 1):
                    _record(coverage, "failed", "git_query")
                    continue
            except (OSError, UnicodeError, subprocess.SubprocessError):
                _record(coverage, "failed", "git_query")
                continue
            coverage["scanned"] += 1
    else:
        coverage["scanned"] += len(env_files)

    return findings


def _scan_content(file_path: Path, content: str, include_code_risks: bool) -> list[dict]:
    """한 파일에서 민감한 원문을 제외한 탐지 결과를 수집합니다."""
    findings: list[dict] = []
    lower_name = file_path.name.lower()
    is_test_file = "test_" in lower_name or ".test." in lower_name or ".spec." in lower_name

    for line_no, line in enumerate(content.splitlines(), start=1):
        # 1. 시크릿 노출 스캔
        for severity, rule_name, pattern in SECRET_RULES:
            for match in pattern.finditer(line):
                if _is_placeholder(line, match.group(0)):
                    continue
                findings.append({
                    "severity": severity,
                    "category": "hardcoded_secret",
                    "rule": rule_name,
                    "file": str(file_path),
                    "line": line_no,
                    "evidence": _mask_match(match.group(0)),
                    "recommendation": "하드코딩된 키를 즉시 제거하고 .env 환경 변수로 분리한 뒤 키를 재발급하세요.",
                })

        # 2. 위험 코드 패턴 스캔
        if include_code_risks and not is_test_file:
            ext = file_path.suffix.lower()
            for severity, rule_name, pattern, exts in CODE_RISK_RULES:
                if ext in exts and pattern.search(line):
                    findings.append({
                        "severity": severity,
                        "category": "code_risk",
                        "rule": rule_name,
                        "file": str(file_path),
                        "line": line_no,
                        "evidence": "위험 코드 패턴 일치 (원문은 민감 정보 보호를 위해 생략)",
                        "recommendation": "안전한 파라미터화/대체 API로 리팩토링을 검토하세요.",
                    })
    return findings


def _inventory(target: Path, coverage: dict):
    """파일 수 한도에 도달해도 나머지 검사 대상 수를 파악합니다."""
    def walk_error(_exc: OSError) -> None:
        _record(coverage, "failed", "directory_read")

    for root, dirs, files in os.walk(target, onerror=walk_error, followlinks=False):
        allowed = []
        for name in sorted(dirs, key=str.casefold):
            if name in SKIP_DIRS or name.startswith(".venv"):
                _record(coverage, "excluded", "excluded_directory")
                continue
            try:
                if _linked((Path(root) / name).lstat()):
                    _record(coverage, "excluded", "link")
                    continue
            except OSError:
                _record(coverage, "failed", "directory_stat")
                continue
            allowed.append(name)
        dirs[:] = allowed

        for name in sorted(files, key=str.casefold):
            path = Path(root) / name
            lower = name.lower()
            env = lower == ".env" or lower.startswith(".env.")
            if env and lower.endswith(".example"):
                _record(coverage, "excluded", "env_example")
                continue
            if not env and path.suffix.lower() not in SCAN_EXTENSIONS | CERT_EXTENSIONS:
                _record(coverage, "excluded", "unsupported_type")
                continue
            try:
                info = path.lstat()
            except OSError:
                coverage["eligible"] += 1
                _record(coverage, "failed", "file_stat")
                continue
            if _linked(info) or not stat.S_ISREG(info.st_mode):
                _record(coverage, "excluded", "link" if _linked(info) else "special_file")
                continue
            coverage["eligible"] += 1
            yield path, info.st_size, env


def _inspect_project(target: Path, coverage: dict, findings: list, limit: int, code: bool) -> None:
    env_files: list[Path] = []
    text_scanned = 0
    for path, size, is_env in _inventory(target, coverage):
        if is_env:
            if path.parent == target:
                env_files.append(path)
            else:
                _record(coverage, "skipped", "nested_env")
            continue

        if path.suffix.lower() in CERT_EXTENSIONS:
            findings.append({
                "severity": "HIGH",
                "category": "sensitive_file",
                "rule": "민감 키/인증서 파일 감지",
                "file": str(path),
                "line": 0,
                "evidence": path.name,
                "recommendation": "키의 용도와 추적 여부를 확인하고 안전한 저장소로 옮기세요.",
            })
            coverage["scanned"] += 1
            continue

        if size > MAX_FILE_BYTES:
            _record(coverage, "skipped", "oversized")
            continue
        if text_scanned >= limit:
            _record(coverage, "remaining", "file_limit")
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeError:
            _record(coverage, "failed", "decode")
            continue
        except OSError:
            _record(coverage, "failed", "file_read")
            continue
        findings.extend(_scan_content(path, content, code))
        text_scanned += 1
        coverage["scanned"] += 1

    try:
        findings.extend(_check_env_protection(target, env_files, coverage))
    except (OSError, UnicodeError):
        for _ in env_files:
            _record(coverage, "failed", "env_protection")


def _run_project(target: Path, limit: int, code: bool) -> dict:
    coverage = _coverage()
    findings = []
    result = {
        "project": target.name, "path": str(target),
        "settings": {"max_files": limit, "max_file_bytes": MAX_FILE_BYTES, "include_code_risks": code},
        "disabled_rules": [] if code else ["code_risk"],
        "coverage": coverage,
    }
    if type(limit) is not int or limit < 1:
        result["error"] = "파일 수 한도는 양의 정수여야 합니다."
        _record(coverage, "failed", "invalid_limit")
    else:
        try:
            _check_root(target)
            _inspect_project(target, coverage, findings, limit, code)
        except (OSError, ValueError):
            result["error"] = "대상 경로를 확인할 수 없거나 지원하지 않는 링크 경로입니다."
            _record(coverage, "failed", "project_path")

    counts = dict.fromkeys(SEVERITIES, 0)
    for item in findings:
        counts[item["severity"]] += 1
    findings.sort(key=lambda item: (SEVERITIES.index(item["severity"]), item["file"], item["line"]))

    if coverage["failed"] and not coverage["scanned"]:
        status = "failed"
    elif not coverage["scanned"] or any(coverage[k] for k in ("skipped", "failed", "remaining")):
        status = "partial"
        if not coverage["eligible"]:
            coverage["reasons"]["no_eligible_files"] = 1
    else:
        status = "complete"
    result.update(
        status=status, scanned_files=coverage["scanned"], summary=counts,
        total_findings=len(findings), findings=findings,
    )
    return result


def scan_project_security(
    project_name_or_path: str,
    max_files: int = 400,
    include_code_risks: bool = True,
) -> str:
    """단일 프로젝트를 검사하고 전체 탐지 결과와 검사 범위를 반환합니다."""
    target = Path(Config.WORKSPACE_ROOT) / project_name_or_path
    result = _run_project(target, max_files, include_code_risks)
    return json.dumps(result, indent=2, ensure_ascii=False)


def scan_all_workspace_projects(
    workspace_root: str = "",
    max_files_per_project: int = 150,
    include_code_risks: bool = False,
) -> str:
    """프로젝트별 탐지 결과와 검사 완료 여부를 독립적으로 집계합니다."""
    root = Path(workspace_root or Config.WORKSPACE_ROOT).absolute()
    coverage = _coverage()
    projects = []
    output = {
        "workspace_root": str(root),
        "settings": {"max_files_per_project": max_files_per_project, "max_file_bytes": MAX_FILE_BYTES,
                     "include_code_risks": include_code_risks},
        "disabled_rules": [] if include_code_risks else ["code_risk"],
        "coverage": coverage,
        "projects": projects,
    }
    try:
        _check_root(root)
        entries = sorted(root.iterdir(), key=lambda p: p.name.casefold())
    except (OSError, ValueError):
        output["error"] = "작업 공간을 열 수 없거나 지원하지 않는 링크 경로입니다."
        _record(coverage, "failed", "workspace_path")
        entries = []

    for path in entries:
        if path.name.startswith("."):
            continue
        try:
            info = path.lstat()
        except OSError:
            _record(coverage, "failed", "project_stat")
            continue
        if _linked(info):
            _record(coverage, "excluded", "link")
        elif stat.S_ISDIR(info.st_mode):
            projects.append(_run_project(path, max_files_per_project, include_code_risks))

    counts = dict.fromkeys(SEVERITIES, 0)
    risky = []
    for data in projects:
        for key in coverage:
            if key != "reasons":
                coverage[key] += data["coverage"][key]
        for reason, number in data["coverage"]["reasons"].items():
            coverage["reasons"][reason] = coverage["reasons"].get(reason, 0) + number
        for sev in SEVERITIES:
            counts[sev] += data["summary"][sev]
        if data["total_findings"]:
            risky.append({
                **{k: data[k] for k in ("project", "path", "scanned_files", "summary", "status")},
                "top_findings": data["findings"][:5],
            })

    risky.sort(key=lambda p: tuple(-p["summary"][s] for s in SEVERITIES))
    complete = sum(p["status"] == "complete" for p in projects)
    failed = sum(p["status"] == "failed" for p in projects)
    if not projects or failed == len(projects):
        status = "failed"
        if not projects and "error" not in output:
            output["error"] = "검사할 프로젝트를 찾지 못했습니다."
            coverage["reasons"]["no_projects"] = 1
    elif complete != len(projects) or coverage["failed"]:
        status = "partial"
    else:
        status = "complete"

    output.update(
        status=status, total_projects=len(projects), complete_projects=complete,
        partial_projects=len(projects) - complete - failed, failed_projects=failed,
        clean_projects=sum(p["status"] == "complete" and not p["total_findings"] for p in projects),
        risky_projects_count=len(risky), total_summary=counts, risky_projects=risky,
    )
    return json.dumps(output, indent=2, ensure_ascii=False)
