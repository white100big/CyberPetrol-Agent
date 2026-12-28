"""D:\\Project 로컬 프로젝트 보안 전수 스캐너 (시크릿 · .env · 위험 코드 패턴)."""

from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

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
        "excluded": 0, "reused": 0, "reasons": {},
    }


def _record(coverage: dict, outcome: str, reason: str) -> None:
    coverage[outcome] += 1
    reasons = coverage["reasons"]
    reasons[reason] = reasons.get(reason, 0) + 1


def _nearest_repository(project: Path, path: Path) -> Path | None:
    """검사 범위 안에서 환경 파일을 소유한 가장 가까운 저장소를 찾습니다."""
    for directory in path.parents:
        try:
            info = (directory / ".git").lstat()
        except FileNotFoundError:
            if directory == project:
                break
            continue
        if _linked(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise OSError
        return directory
    return None


def _git_files(repo: Path, names: list[str]) -> tuple[set[Path], set[Path]]:
    """경로를 널 문자로 구분해 한 저장소에 두 번만 질의합니다."""
    base = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repo)]

    def query(args, data=None):
        proc = subprocess.run(
            [*base, *args], input=data, capture_output=True, timeout=10, check=False,
        )
        if proc.returncode != 0 and not (args[0] == "check-ignore" and proc.returncode == 1):
            raise OSError
        return {Path(item.decode("utf-8")) for item in proc.stdout.split(b"\0") if item}

    tracked = query(["ls-files", "--cached", "-z", "--", ":(glob,icase)**/.env*"])
    ignored = query(["check-ignore", "--stdin", "-z"], ("\0".join(names) + "\0").encode("utf-8"))
    return tracked, ignored


def _ignore_hint(project: Path, path: Path) -> bool:
    """저장소가 없으면 단순 파일 패턴만 참고하고 실제 Git 보호로 판정하지 않습니다."""
    matched = False
    for parent in reversed(path.relative_to(project).parents):
        directory = project / parent
        ignore = directory / ".gitignore"
        try:
            info = ignore.lstat()
        except FileNotFoundError:
            continue
        if _linked(info) or not stat.S_ISREG(info.st_mode):
            raise OSError
        for line in ignore.read_text(encoding="utf-8").splitlines():
            pattern = line.strip()
            if not pattern or pattern.startswith("#"):
                continue
            exclude = not pattern.startswith("!")
            pattern = pattern.removeprefix("!")
            if "/" in pattern:
                matches = path.relative_to(directory).as_posix() == pattern.removeprefix("/")
            else:
                matches = fnmatchcase(path.name, pattern)
            if matches:
                matched = exclude
    return matched


def _check_env_protection(project: Path, files: list[Path], coverage: dict, checks: list) -> list[dict]:
    """환경 파일의 내용은 열지 않고 추적 여부와 무시 여부만 확인합니다."""
    findings = []
    groups = {}

    def record(path, status):
        checks.append({"file": str(path), "status": status})
        if status == "unknown":
            _record(coverage, "failed", "git_query")
            return
        coverage["scanned"] += 1
        if status in ("ignored", "pattern_only"):
            return
        tracked = status == "tracked"
        findings.append({
            "severity": "CRITICAL" if tracked else "HIGH",
            "category": "env_git_tracked" if tracked else "env_protection",
            "rule": "환경 파일이 Git 추적 대상임" if tracked else "환경 파일의 Git 제외 규칙 누락",
            "file": str(path), "line": 0, "evidence": path.name,
            "recommendation": ("키 노출 범위와 재발급 필요성을 검토하고 추적을 해제하세요." if tracked
                               else "해당 파일에 적용되는 .gitignore 규칙을 추가하세요."),
        })

    for path in files:
        try:
            repository = _nearest_repository(project, path)
            if repository is None:
                record(path, "pattern_only" if _ignore_hint(project, path) else "no_ignore_pattern")
            else:
                groups.setdefault(repository, []).append(path)
        except (OSError, UnicodeError):
            record(path, "unknown")

    for repo, paths in groups.items():
        names = [path.relative_to(repo).as_posix() for path in paths]
        try:
            tracked, ignored = _git_files(repo, names)
        except (OSError, UnicodeError, subprocess.SubprocessError):
            for path in paths:
                record(path, "unknown")
            continue
        for path in paths:
            relative = path.relative_to(repo)
            record(path, "tracked" if relative in tracked else "ignored" if relative in ignored else "unprotected")
    return findings


def _scan_lines(path: Path, lines, code: bool) -> list:
    """캐시에 원문이나 파일명을 남기지 않도록 규칙 번호와 행 번호만 수집합니다."""
    lower = path.name.lower()
    extension = path.suffix.lower()
    check_code = code and not any(hint in lower for hint in ("test_", ".test.", ".spec."))
    risks = [(i, pattern) for i, (_, _, pattern, extensions) in enumerate(CODE_RISK_RULES, len(SECRET_RULES))
             if check_code and extension in extensions]
    matches = []
    for line_no, line in enumerate(lines, start=1):
        for i, (_, _, pattern) in enumerate(SECRET_RULES):
            for match in pattern.finditer(line):
                if not _is_placeholder(line, match.group(0)):
                    matches.append([i, line_no])
        for i, pattern in risks:
            if pattern.search(line):
                matches.append([i, line_no])
    return matches


def _finding(path: Path, index: int, line: int) -> dict:
    secret = index < len(SECRET_RULES)
    rule = SECRET_RULES[index] if secret else CODE_RISK_RULES[index - len(SECRET_RULES)]
    return {
        "severity": rule[0], "category": "hardcoded_secret" if secret else "code_risk",
        "rule": rule[1], "file": str(path), "line": line,
        "evidence": "[REDACTED_SECRET]" if secret else "위험 코드 패턴 일치 (원문 생략)",
        "recommendation": ("하드코딩된 키를 제거하고 안전한 저장소로 분리한 뒤 재발급하세요." if secret
                           else "안전한 파라미터화와 대체 API 적용을 검토하세요."),
    }


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def _rules_digest(code: bool) -> str:
    """탐지 규칙·예외·설정 또는 판정 방식이 바뀌면 이전 결과를 폐기합니다."""
    signature = [
        "2.2.1", code, PLACEHOLDER_HINTS,
        [(s, n, p.pattern, p.flags) for s, n, p in SECRET_RULES],
        [(s, n, p.pattern, p.flags, sorted(ext)) for s, n, p, ext in CODE_RISK_RULES],
    ]
    return _digest(json.dumps(signature))


def _cache_path(project: Path) -> Path:
    folder = Path(Config.APP_DATA_DIR).absolute() / "scan-cache"
    for path in (*reversed(folder.parents), folder):
        try:
            info = path.lstat()
        except FileNotFoundError:
            path.mkdir(exist_ok=True)
            info = path.lstat()
        if _linked(info) or not stat.S_ISDIR(info.st_mode):
            raise OSError
    return folder / (_digest(str(project.absolute())) + ".json")


def _load_cache(path: Path, signature: str) -> dict:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    if _linked(info) or not stat.S_ISREG(info.st_mode):
        raise OSError
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        return {}
    if isinstance(data, dict) and data.get("rules") == signature and isinstance(data.get("files"), dict):
        return data["files"]
    return {}


def _write_cache(path: Path, signature: str, entries: dict) -> None:
    """검사 중 오류가 난 파일과 삭제된 파일을 빼고 완성된 결과로 교체합니다."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(json.dumps({"rules": signature, "files": entries}).encode("utf-8"))
            stream.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def _cached_rows(entry, digest: str) -> list | None:
    """손상된 캐시를 실제 탐지 결과로 사용하지 않습니다."""
    if not isinstance(entry, dict) or entry.get("digest") != digest:
        return None
    rows = entry.get("matches")
    if not isinstance(rows, list):
        return None
    for row in rows:
        if not isinstance(row, list) or len(row) != 2 or any(type(i) is not int for i in row):
            return None
        if not 0 <= row[0] < len(SECRET_RULES) + len(CODE_RISK_RULES) or row[1] < 1:
            return None
    if entry.get("checksum") != _digest(digest + json.dumps(rows)):
        return None
    return rows


def _inventory(target: Path, coverage: dict):
    """파일 수 한도에 도달해도 나머지 검사 대상 수를 파악합니다."""
    def walk_error(_exc: OSError) -> None:
        _record(coverage, "failed", "directory_read")

    for root, dirs, files in os.walk(target, onerror=walk_error, followlinks=False):
        allowed = []
        for name in sorted(dirs, key=str.casefold):
            if (name in SKIP_DIRS or name.startswith((".venv", ".security-test-", ".security-verify-"))
                    or Path(root) / name == Path(Config.APP_DATA_DIR).absolute()):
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


def _inspect_project(target: Path, result: dict, limit: int, code: bool, mode: str) -> list:
    coverage = result["coverage"]
    findings = []
    env_files = []
    text_scanned = 0
    previous, entries = {}, {}
    cache = None
    signature = _rules_digest(code)
    if mode == "incremental":
        try:
            cache = _cache_path(target)
            previous = _load_cache(cache, signature)
        except OSError:
            cache = None
            result["cache_warning"] = "증분 캐시 경로에 접근할 수 없어 이번 검사 결과를 저장하지 않습니다."

    for path, size, is_env in _inventory(target, coverage):
        if is_env:
            env_files.append(path)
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

        if mode != "deep" and size > MAX_FILE_BYTES:
            _record(coverage, "skipped", "oversized")
            continue
        key = _digest(path.relative_to(target).as_posix()) if mode == "incremental" else ""
        full = mode != "deep" and text_scanned >= limit
        if full and key not in previous:
            _record(coverage, "remaining", "file_limit")
            continue

        try:
            if mode == "deep":
                with path.open(encoding="utf-8") as stream:
                    rows = _scan_lines(path, stream, code)
            elif mode == "quick":
                rows = _scan_lines(path, path.read_text(encoding="utf-8").splitlines(), code)
            else:
                content = path.read_bytes()
                digest = hashlib.sha256(content).hexdigest()
                rows = _cached_rows(previous.get(key), digest)
                if rows is not None:
                    coverage["reused"] += 1
                elif full:
                    _record(coverage, "remaining", "file_limit")
                    continue
                else:
                    rows = _scan_lines(path, content.decode("utf-8").splitlines(), code)
                    text_scanned += 1
                entries[key] = {
                    "digest": digest, "matches": rows, "checksum": _digest(digest + json.dumps(rows)),
                }
        except UnicodeError:
            _record(coverage, "failed", "decode")
            continue
        except OSError:
            _record(coverage, "failed", "file_read")
            continue
        findings.extend(_finding(path, index, line) for index, line in rows)
        if mode == "quick":
            text_scanned += 1
        coverage["scanned"] += 1

    findings.extend(_check_env_protection(target, env_files, coverage, result["env_checks"]))
    if cache is not None:
        try:
            _write_cache(cache, signature, entries)
        except OSError:
            result["cache_warning"] = "증분 캐시를 저장할 수 없어 다음 검사에서 다시 확인합니다."
    return findings


def _run_project(target: Path, limit: int, code: bool, mode: str) -> dict:
    coverage = _coverage()
    findings = []
    result = {
        "project": target.name, "path": str(target),
        "env_checks": [],
        "settings": {"mode": mode, "max_files": None if mode == "deep" else limit,
                     "max_file_bytes": None if mode == "deep" else MAX_FILE_BYTES, "include_code_risks": code},
        "disabled_rules": [] if code else ["code_risk"],
        "coverage": coverage,
    }
    if mode not in ("quick", "deep", "incremental"):
        result["error"] = "지원하지 않는 검사 모드입니다."
        _record(coverage, "failed", "invalid_mode")
    elif mode != "deep" and (type(limit) is not int or limit < 1):
        result["error"] = "파일 수 한도는 양의 정수여야 합니다."
        _record(coverage, "failed", "invalid_limit")
    else:
        try:
            _check_root(target)
            findings = _inspect_project(target, result, limit, code, mode)
        except (OSError, ValueError):
            result["error"] = "대상 경로를 확인할 수 없거나 지원하지 않는 링크 경로입니다."
            _record(coverage, "failed", "project_path")

    counts = dict.fromkeys(SEVERITIES, 0)
    for item in findings:
        counts[item["severity"]] += 1
    findings.sort(key=lambda item: (SEVERITIES.index(item["severity"]), item["file"], item["line"]))

    if coverage["failed"] and not coverage["scanned"]:
        status = "failed"
    elif "cache_warning" in result or not coverage["scanned"] or any(coverage[k] for k in ("skipped", "failed", "remaining")):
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
    mode: str = "quick",
) -> str:
    """단일 프로젝트를 검사하고 전체 탐지 결과와 검사 범위를 반환합니다."""
    target = Path(Config.WORKSPACE_ROOT) / project_name_or_path
    result = _run_project(target, max_files, include_code_risks, mode)
    return json.dumps(result, indent=2, ensure_ascii=False)


def scan_all_workspace_projects(
    workspace_root: str = "",
    max_files_per_project: int = 150,
    include_code_risks: bool = False,
    mode: str = "quick",
) -> str:
    """프로젝트별 탐지 결과와 검사 완료 여부를 독립적으로 집계합니다."""
    root = Path(workspace_root or Config.WORKSPACE_ROOT).absolute()
    coverage = _coverage()
    projects = []
    output = {
        "workspace_root": str(root),
        "settings": {"mode": mode, "max_files_per_project": None if mode == "deep" else max_files_per_project,
                     "max_file_bytes": None if mode == "deep" else MAX_FILE_BYTES,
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
        if path.name.startswith(".") or path == Path(Config.APP_DATA_DIR).absolute():
            continue
        try:
            info = path.lstat()
        except OSError:
            _record(coverage, "failed", "project_stat")
            continue
        if _linked(info):
            _record(coverage, "excluded", "link")
        elif stat.S_ISDIR(info.st_mode):
            projects.append(_run_project(path, max_files_per_project, include_code_risks, mode))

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
