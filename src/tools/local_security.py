"""D:\\Project 로컬 프로젝트 보안 전수 스캐너 (시크릿 · .env · 위험 코드 패턴)."""

import json
import os
from pathlib import Path
import re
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


def _safe_is_file(path: Path) -> bool:
    """Windows/WSL 깨진 심볼릭 링크(WinError 1920 등)에서 예외 없이 파일 여부를 판별합니다."""
    try:
        return not path.is_symlink() and path.is_file()
    except OSError:
        return False


def _check_env_protection(project_dir: Path) -> list[dict]:
    """.env 파일의 .gitignore 등록 여부 및 Git 추적 여부를 검사합니다."""
    findings: list[dict] = []
    try:
        entries = list(project_dir.iterdir())
    except OSError:
        return findings

    env_files = [
        p for p in entries
        if (p.name == ".env" or p.name.startswith(".env."))
        and not p.name.endswith(".example")
        and _safe_is_file(p)
    ]
    if not env_files:
        return findings

    gitignore_path = project_dir / ".gitignore"
    gitignore_text = ""
    if gitignore_path.exists():
        gitignore_text = gitignore_path.read_text(encoding="utf-8", errors="ignore")

    has_env_ignore = any(
        line.strip() in (".env", ".env*", ".env.*", "*.env")
        for line in gitignore_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )

    if not gitignore_path.exists():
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
    if (project_dir / ".git").exists():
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
            except (OSError, subprocess.SubprocessError):
                pass

    return findings


def _resolve_project(project_name_or_path: str) -> Path:
    """프로젝트명 또는 경로를 실제 Path 객체로 변환합니다."""
    p = Path(project_name_or_path)
    if p.is_absolute() and p.exists():
        return p
    return Path(Config.WORKSPACE_ROOT) / project_name_or_path


def scan_project_security(
    project_name_or_path: str,
    max_files: int = 400,
    include_code_risks: bool = True,
) -> str:
    """단일 프로젝트의 시크릿 노출, .env 보호 상태, 위험 코드 패턴을 스캔해 JSON으로 반환합니다."""
    target = _resolve_project(project_name_or_path)
    if not target.exists() or not target.is_dir():
        return json.dumps({"error": f"대상 프로젝트 경로가 존재하지 않습니다: {target}"}, ensure_ascii=False)

    findings: list[dict] = []
    findings.extend(_check_env_protection(target))

    scanned_files = 0
    for root, dirs, files in os.walk(target):
        # 제외 디렉토리 및 .venv* 가상환경 폴더 필터링
        dirs[:] = [
            d for d in dirs
            if d not in SKIP_DIRS and not d.startswith(".venv")
        ]

        for filename in files:
            if scanned_files >= max_files:
                break
            file_path = Path(root) / filename

            # 테스트 파일 및 예제 파일은 시크릿 오탐 방지를 위해 별도 표시
            lower_name = filename.lower()
            if lower_name.endswith((".pem", ".key", ".p12", ".pfx")):
                findings.append({
                    "severity": "HIGH",
                    "category": "sensitive_file",
                    "rule": "민감 키/인증서 파일 감지",
                    "file": str(file_path),
                    "line": 0,
                    "evidence": filename,
                    "recommendation": "프로젝트 내부에 보관하지 말고 안전한 금고로 이동하거나 .gitignore에 등록하세요.",
                })
                continue

            if file_path.suffix.lower() not in SCAN_EXTENSIONS:
                continue
            # .env 자체는 시크릿 저장소가 정상이므로 코드 시크릿 스캔에서 제외 (보호 여부는 위에서 검사)
            if lower_name == ".env" or lower_name.startswith(".env."):
                continue

            try:
                if file_path.stat().st_size > MAX_FILE_BYTES:
                    continue
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            scanned_files += 1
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

        if scanned_files >= max_files:
            break

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in findings:
        sev = item.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1

    result = {
        "project": target.name,
        "path": str(target),
        "scanned_files": scanned_files,
        "summary": counts,
        "total_findings": len(findings),
        "findings": findings[:80],
    }
    return json.dumps(result, indent=2, ensure_ascii=False)


def scan_all_workspace_projects(
    workspace_root: str = "",
    max_files_per_project: int = 150,
    include_code_risks: bool = False,
) -> str:
    """D:\\Project 전체 하위 프로젝트를 순찰해 시크릿·.env 위험 현황을 집계합니다."""
    root = Path(workspace_root or Config.WORKSPACE_ROOT)
    if not root.exists():
        return json.dumps({"error": f"작업 공간이 존재하지 않습니다: {root}"}, ensure_ascii=False)

    project_dirs = sorted(
        [p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")],
        key=lambda p: p.name.lower(),
    )

    total_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    risky_projects: list[dict] = []
    clean_count = 0

    for proj in project_dirs:
        raw = scan_project_security(
            str(proj),
            max_files=max_files_per_project,
            include_code_risks=include_code_risks,
        )
        data = json.loads(raw)
        if "error" in data:
            continue

        for sev, cnt in data["summary"].items():
            total_counts[sev] = total_counts.get(sev, 0) + cnt

        if data["total_findings"] > 0:
            risky_projects.append({
                "project": data["project"],
                "path": data["path"],
                "scanned_files": data["scanned_files"],
                "summary": data["summary"],
                "top_findings": data["findings"][:5],
            })
        else:
            clean_count += 1

    # 심각도가 높은 프로젝트 순으로 정렬
    risky_projects.sort(
        key=lambda x: (x["summary"]["CRITICAL"], x["summary"]["HIGH"], x["summary"]["MEDIUM"]),
        reverse=True,
    )

    output = {
        "workspace_root": str(root),
        "total_projects": len(project_dirs),
        "clean_projects": clean_count,
        "risky_projects_count": len(risky_projects),
        "total_summary": total_counts,
        "risky_projects": risky_projects,
    }
    return json.dumps(output, indent=2, ensure_ascii=False)
