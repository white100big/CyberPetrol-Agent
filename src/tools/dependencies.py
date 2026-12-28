"""프로젝트 루트의 의존성 목록과 로컬 OSV 공지를 대조합니다. 설치와 통신은 하지 않습니다."""

import json
from pathlib import Path
import re
import stat

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from src.config import Config
from src.hooks.audit_log import sanitize
from src.tools.local_security import _check_root, _linked


_MANIFESTS = ("uv.lock", "requirements.txt", "pyproject.toml", "package-lock.json")
_MANIFEST_LIMIT = 8 * 1024 * 1024
_FEED_LIMIT = 16 * 1024 * 1024
_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError)
_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_SEMVER = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def _local(path: Path, *roots: Path) -> Path:
    """상위 디렉터리, 네트워크 경로, 작업 공간 바깥의 파일 접근을 막습니다."""
    if (".." in path.parts or path.drive.startswith("\\") or ":" in str(path)[len(path.drive):]
            or not any(path.is_relative_to(root) for root in roots)):
        raise ValueError
    return path


def _read(path: Path, limit: int) -> str:
    _check_root(path.parent)
    info = path.lstat()
    if _linked(info) or not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError
    return data.decode("utf-8-sig")


def _name(ecosystem, value):
    if not isinstance(value, str) or len(value) > 214:
        raise ValueError
    if ecosystem == "PyPI":
        return canonicalize_name(value, validate=True)
    if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", value, re.ASCII):
        raise ValueError
    return value.lower()


def _version(ecosystem, text):
    """PyPI는 PEP 440, npm은 정규 SemVer만 비교합니다."""
    if not isinstance(text, str) or len(text) > 128:
        raise ValueError
    if ecosystem == "PyPI":
        return Version(text)
    match = _SEMVER.fullmatch(text)
    if not match:
        raise ValueError
    pre = match[4]
    labels = []
    for part in pre.split(".") if pre else ():
        if part.isdigit() and len(part) > 1 and part[0] == "0":
            raise ValueError
        labels.append((0, int(part)) if part.isdigit() else (1, part))
    return (int(match[1]), int(match[2]), int(match[3]), pre is None, tuple(labels))


def _requirements(text):
    for line, raw in enumerate(text.splitlines(), 1):
        raw = re.split(r"\s+#|\s+--hash=", raw, maxsplit=1)[0].strip()
        if raw and not raw.startswith(("#", "--hash=")):
            yield line, raw.removesuffix("\\").strip()


def _declared(data):
    project = data.get("project", {})
    groups = [project.get("dependencies", [])]
    groups.extend(project.get("optional-dependencies", {}).values())
    groups.extend(data.get("dependency-groups", {}).values())
    if "dependencies" in project.get("dynamic", []) or data.get("tool", {}).get("poetry"):
        yield None, None
    for group in groups:
        if not isinstance(group, list):
            raise ValueError
        for item in group:
            if isinstance(item, dict) and "include-group" in item:
                continue
            yield None, item


def _npm(data):
    if isinstance(data.get("packages"), dict):
        for path, package in data["packages"].items():
            if path and "node_modules/" in path:
                yield package.get("name", path.rsplit("node_modules/", 1)[-1]), package.get("version")
    else:
        pending = list(data["dependencies"].items())
        while pending:
            name, package = pending.pop()
            yield name, package.get("version")
            pending.extend(package.get("dependencies", {}).items())


def _inventory(project, result):
    packages = {}
    locked = {}
    for file in _MANIFESTS:
        try:
            text = _read(project / file, _MANIFEST_LIMIT)
            if file == "uv.lock":
                records = tomllib.loads(text)["package"]
                if not isinstance(records, list):
                    raise ValueError
                items = ((item["name"], item.get("version")) for item in records
                         if not {"editable", "virtual"}.intersection(item.get("source", {})))
            elif file == "package-lock.json":
                items = _npm(json.loads(text))
            else:
                items = _requirements(text) if file == "requirements.txt" else _declared(tomllib.loads(text))
            for first, second in items:
                try:
                    line = None
                    ecosystem = "npm" if file == "package-lock.json" else "PyPI"
                    if file in {"uv.lock", "package-lock.json"}:
                        name = _name(ecosystem, first)
                        version = second
                    else:
                        line = first
                        req = Requirement(second)
                        name = _name(ecosystem, req.name)
                        specs = list(req.specifier)
                        version = specs[0].version if len(specs) == 1 and specs[0].operator == "==" else None
                        if file == "pyproject.toml" and not req.url and not version and any(
                            req.specifier.contains(v, prereleases=True) for v in locked.get(name, ())
                        ):
                            continue
                    if version:
                        try:
                            _version(ecosystem, version)
                        except ValueError:
                            version = None
                    if version and file == "uv.lock":
                        locked.setdefault(name, set()).add(version)
                    packages.setdefault((ecosystem, name, version or None), (file, line))
                except _ERRORS:
                    result["issues"].add(f"{file} 일부 의존성 형식 판정 불가")
            result["manifests"].append(file)
        except FileNotFoundError:
            continue
        except _ERRORS:
            result["issues"].add(f"{file} 읽기 실패 또는 크기·경로·형식 제한")
    return packages


def _index(data, result):
    if isinstance(data, dict):
        data = data.get("vulns", data.get("advisories", [data]))
    if not isinstance(data, list) or not data:
        raise ValueError
    index = {}
    for entry in data:
        try:
            if entry.get("withdrawn"):
                continue
            if not re.fullmatch(r"[A-Za-z0-9._:-]{1,120}", entry["id"]) or not isinstance(entry["affected"], list):
                raise ValueError
            for scope in entry["affected"]:
                package = scope["package"]
                ecosystem = package["ecosystem"]
                if ecosystem in {"PyPI", "npm"}:
                    key = (ecosystem, _name(ecosystem, package["name"]))
                    index.setdefault(key, []).append((entry, scope))
            result["advisories"] += 1
        except _ERRORS:
            result["issues"].add("일부 공지 형식 판정 불가")
    if not index:
        raise ValueError
    return index


def _range_matches(ecosystem, version, interval):
    """시작은 포함하고 수정 버전은 제외합니다. 복잡하거나 불완전한 범위는 보류합니다."""
    if interval["type"] not in ({"ECOSYSTEM"} if ecosystem == "PyPI" else {"SEMVER", "ECOSYSTEM"}):
        raise ValueError
    events = interval["events"]
    if not isinstance(events, list) or not events:
        raise ValueError
    opened = found = after_start = False
    previous = None
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            raise ValueError
        kind, boundary = next(iter(event.items()))
        if kind == "introduced" and not opened:
            if boundary == "0" and previous is None:
                after_start = True
            else:
                start = _version(ecosystem, boundary)
                if previous is not None and start < previous:
                    raise ValueError
                previous = start
                after_start = start <= version
            opened = True
        elif opened and kind in {"fixed", "last_affected", "limit"}:
            end = _version(ecosystem, boundary)
            if previous is not None and end < previous:
                raise ValueError
            previous = end
            found |= after_start and (version <= end if kind == "last_affected" else version < end)
            opened = False
        else:
            raise ValueError
    return found or (opened and after_start)


def _match(ecosystem, raw, scope):
    version = _version(ecosystem, raw)
    versions = scope.get("versions", [])
    ranges = scope.get("ranges", [])
    if not isinstance(versions, list) or not isinstance(ranges, list) or not (versions or ranges):
        return None
    unknown = False
    for explicit in versions:
        try:
            if _version(ecosystem, explicit) == version:
                return True
        except _ERRORS:
            unknown = True
    for interval in ranges:
        try:
            if _range_matches(ecosystem, version, interval):
                return True
        except _ERRORS:
            unknown = True
    return None if unknown else False


def _severity(entry, scope):
    for source in (scope, entry):
        database = source.get("database_specific")
        label = database.get("severity") if isinstance(database, dict) else None
        if isinstance(label, str):
            label = label.upper()
            if label == "MODERATE":
                return "MEDIUM"
            if label in _LEVELS:
                return label
    return "UNKNOWN"


def _check_packages(packages, index, result):
    seen = set()
    for (eco, name, version), (file, line) in packages.items():
        unresolved = not version
        for entry, scope in index.get((eco, name), ()) if version else ():
            matched = _match(eco, version, scope)
            if matched is None:
                unresolved = True
            key = (eco, name, version, entry["id"])
            if not matched or key in seen:
                continue
            seen.add(key)
            severity = _severity(entry, scope)
            result["summary"][severity] += 1
            result["findings"].append({
                "severity": severity, "category": "dependency", "rule": f"의존성 보안 공지 {entry['id']}",
                "file": file, "line": line, "evidence": f"{eco} {name} {version}",
                "recommendation": "공식 공지에서 적용 조건과 수정 버전을 확인한 뒤 업데이트를 검토하세요.",
            })
        if unresolved:
            result["unresolved"].append({
                "file": file, "line": line, "package": name, "ecosystem": eco,
                "reason": "버전이 확정되지 않음" if not version else "지원하지 않거나 불명확한 공지 범위",
            })
        else:
            result["checked_packages"] += 1


def scan_dependencies(project_name_or_path: str, advisory_file: str = "") -> str:
    """작업 공간 프로젝트의 의존성을 로컬 OSV JSON과 대조합니다. 상대 공지 경로는 프로젝트 기준입니다."""
    result = {
        "status": "failed", "manifests": [], "advisories": 0, "total_packages": 0,
        "checked_packages": 0, "unresolved": [], "issues": set(), "findings": [],
        "total_findings": 0, "summary": dict.fromkeys(_LEVELS, 0),
    }
    reading_default_feed = False
    try:
        root = Path(Config.WORKSPACE_ROOT).absolute()
        project = _local(root / project_name_or_path, root)
        _check_root(project)
        packages = _inventory(project, result)
        result["total_packages"] = len(packages)
        data_dir = Path(Config.APP_DATA_DIR).absolute()
        path = project / advisory_file if advisory_file else data_dir / "advisories.json"
        if path.suffix.lower() != ".json":
            raise ValueError
        reading_default_feed = not advisory_file
        text = _read(_local(path, data_dir, root), _FEED_LIMIT)
        index = _index(json.loads(text), result)
        if not result["manifests"]:
            result["issues"].add("지원되는 의존성 목록을 읽지 못했습니다.")
        else:
            _check_packages(packages, index, result)
            result["status"] = "partial" if result["issues"] or result["unresolved"] else "complete"
    except FileNotFoundError:
        if reading_default_feed:
            result["status"] = "not_configured"
            result["issues"].add("기본 보안 공지 파일이 설정되지 않았습니다.")
        else:
            result["issues"].add("프로젝트 또는 지정한 공지 파일을 찾지 못했습니다.")
    except _ERRORS:
        result["issues"].add("프로젝트 또는 공지의 경로·크기·형식·지원 생태계를 확인하세요.")
    result["issues"] = sorted(result["issues"])
    result["total_findings"] = len(result["findings"])
    return json.dumps(sanitize(result), ensure_ascii=False, indent=2)
