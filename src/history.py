"""마스킹된 순찰 이력과 확인된 조치 상태를 저장합니다."""

from contextlib import contextmanager, closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3

from src.config import Config
from src.hooks.audit_log import sanitize


@contextmanager
def database():
    """실행과 경보 이력은 한 트랜잭션으로 반영합니다."""
    folder = Path(Config.APP_DATA_DIR)
    folder.mkdir(exist_ok=True, parents=True)
    with closing(sqlite3.connect(folder / "patrol.sqlite3", timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS runs(
                run_id TEXT PRIMARY KEY, at TEXT, status TEXT, mode TEXT,
                sources TEXT, coverage TEXT, changes TEXT
            );
            CREATE TABLE IF NOT EXISTS issues(
                issue_id TEXT PRIMARY KEY, source TEXT, scope TEXT, project TEXT,
                file TEXT, category TEXT, rule TEXT, severity TEXT, lines TEXT,
                state TEXT, first_seen TEXT, last_seen TEXT, resolved_at TEXT,
                reopened INTEGER DEFAULT 0, occurrences INTEGER DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS scope_state ON issues(scope, state);
            CREATE TABLE IF NOT EXISTS tickets(
                ticket_id TEXT PRIMARY KEY, issue_id TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT, updated_at TEXT, last_run TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS active_ticket ON tickets(issue_id) WHERE status!='verified';
            CREATE TABLE IF NOT EXISTS events(
                run_id TEXT, issue_id TEXT, event TEXT, at TEXT,
                PRIMARY KEY(run_id, issue_id)
            );
        """)
        with db:
            yield db


def _identity(*parts):
    return hashlib.sha256(json.dumps(parts, ensure_ascii=False).encode()).hexdigest()[:24]


def unique_sns_results(results):
    """중복 등록된 동일 URL은 한 대상으로 보고 서로 다른 경보는 보존합니다."""
    unique = {}
    for index, item in enumerate(results):
        key = item.get("target_id") or item.get("url") or index
        if key not in unique or unique[key].get("status") != "audited":
            unique[key] = dict(item, findings=list(item.get("findings", [])))
        elif item.get("status") == "audited":
            previous = unique[key]
            seen = {json.dumps(issue, sort_keys=True) for issue in previous["findings"]}
            previous["findings"].extend(issue for issue in item.get("findings", [])
                                        if json.dumps(issue, sort_keys=True) not in seen)
            previous["total_findings"] = len(previous["findings"])
    return list(unique.values())


def _targets(sources, mode):
    """완전하게 재검사한 범위만 종결 후보로 사용합니다."""
    for project in sources["local"].get("projects", []):
        full = (mode == "deep" and project["status"] == "complete" and
                not project.get("disabled_rules") and not project["coverage"]["reasons"].get("link"))
        yield ("local", project, project["path"], project["project"], full)
    for repo in sources.get("github", {}).get("repository_audits", []):
        name = repo.get("repository")
        if name:
            yield ("github", repo, name, name,
                   mode == "deep" and repo.get("status") == "complete")
    for p in sources.get("dependencies", {}).get("projects", []):
        # 공지 자체의 변경으로 경보가 사라질 수 있으므로 단순 미탐지를 종결 근거로 쓰지 않습니다.
        yield ("dependencies", p, p["path"], p["project"], False)
    for item in unique_sns_results(sources.get("sns", {}).get("results", [])):
        if item.get("status") == "audited" and item.get("url"):
            # 프로필 본문과 링크 수에는 상한이 있으므로 자동 종결하지 않습니다.
            yield ("sns", item, item["url"], item.get("target_name", "SNS"), False)


def _file(source, target, item):
    file = item.get("file", "")
    if file and source in {"local", "dependencies"}:
        try:
            file = Path(file).relative_to(target).as_posix()
        except ValueError:
            file = Path(file).name
    return file, item.get("file_id", file)


def _groups(source, target, target_key, findings):
    groups = {}
    for item in findings:
        file, file_key = _file(source, target, item)
        category = item.get("category", source)
        issue_id = _identity(source, target_key, file_key, category, item["rule"])
        group = groups.setdefault(issue_id, {
            "file": file, "rule": item["rule"], "severity": item["severity"],
            "category": category, "lines": [],
        })
        group["lines"].append(item.get("line", 0))
    return groups


def record_run(result, sources, mode):
    """동일 파일의 같은 규칙은 한 건으로 묶고 모든 탐지 위치를 보존합니다."""
    now = datetime.now(timezone.utc).isoformat()
    run_id = result["run_id"]
    changes = dict.fromkeys(("new", "ongoing", "reopened", "resolved"), 0)
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute("SELECT changes FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if previous:
            return json.loads(previous["changes"])
        for source, item, target, project, full in _targets(sanitize(sources), mode):
            target_key = item.get("target_id", target)
            scope = _identity(source, target_key)
            existing = {r["issue_id"]: r for r in db.execute(
                "SELECT issue_id, state, category, rule FROM issues WHERE scope=?", (scope,)
            )}
            for issue_id, group in _groups(source, target, target_key, item.get("findings", [])).items():
                old = existing.pop(issue_id, None)
                event = "new" if old is None else "reopened" if old["state"] == "resolved" else "ongoing"
                changes[event] += 1
                db.execute("""
                    INSERT INTO issues(issue_id,source,scope,project,file,category,rule,severity,
                                       lines,state,first_seen,last_seen)
                    VALUES(?,?,?,?,?,?,?,?,?,'open',?,?)
                    ON CONFLICT(issue_id) DO UPDATE SET state='open', last_seen=excluded.last_seen,
                        resolved_at=NULL, reopened=reopened+(state='resolved'), severity=excluded.severity,
                        lines=excluded.lines, occurrences=occurrences+1
                """, (issue_id, source, scope, project, group["file"], group["category"], group["rule"],
                      group["severity"], json.dumps(group["lines"]), now, now))
                db.execute("INSERT INTO events VALUES(?,?,?,?)", (run_id, issue_id, event, now))
                if full:
                    db.execute("""UPDATE tickets SET status='pending',updated_at=?,last_run=?
                                  WHERE issue_id=? AND status='ready'""", (now, run_id, issue_id))
            if full:
                # 디스크에서 사라진 파일도 Git 인덱스에 남아 있을 수 있습니다.
                # 해당 경로에서 Git이 추적 해제를 확인한 경우에만 이 경보를 닫습니다.
                tracked_rules = {r["rule"] for r in existing.values() if r["category"] == "env_git_tracked"}
                untracked = {
                    _identity(source, target_key, _file(source, target, check)[1], "env_git_tracked", rule)
                    for check in item.get("env_checks", [])
                    if check.get("status") in {"ignored", "unprotected"}
                    for rule in tracked_rules
                }
                for issue_id, row in existing.items():
                    if row["state"] != "open" or (row["category"] == "env_git_tracked" and issue_id not in untracked):
                        continue
                    db.execute("UPDATE issues SET state='resolved', resolved_at=? WHERE issue_id=?",
                               (now, issue_id))
                    db.execute("INSERT INTO events VALUES(?,?,?,?)", (run_id, issue_id, "resolved", now))
                    db.execute("""UPDATE tickets SET status='verified',updated_at=?,last_run=?
                                  WHERE issue_id=? AND status!='verified'""", (now, run_id, issue_id))
                    changes["resolved"] += 1
        db.execute("INSERT INTO runs VALUES(?,?,?,?,?,?,?)", (
            run_id, now, result["status"], mode, json.dumps(result["sources"]),
            json.dumps(sources["local"].get("coverage", {})), json.dumps(changes),
        ))
    return changes


def finish_run(run_id: str, status: str) -> None:
    """보고서와 상세 내역의 저장 결과를 해당 실행에 반영합니다."""
    with database() as db:
        db.execute("UPDATE runs SET status=? WHERE run_id=?", (status, run_id))


def history(state: str = "open", limit: int = 100) -> str:
    """최근 실행, 미해결 또는 종결한 경보 묶음과 상태 변경을 반환합니다."""
    if state not in {"all", "open", "resolved"} or not 1 <= limit <= 1000:
        return json.dumps({"error": "상태 또는 조회 개수를 확인하세요."}, ensure_ascii=False)
    with database() as db:
        runs = [dict(r) for r in db.execute("SELECT * FROM runs ORDER BY rowid DESC LIMIT ?", (limit,))]
        issues = [dict(r) for r in db.execute("""
            SELECT * FROM issues WHERE state=? OR ?='all'
            ORDER BY CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
                                   WHEN 'MEDIUM' THEN 3 ELSE 4 END, last_seen DESC LIMIT ?
        """, (state, state, limit))]
        events = [dict(r) for r in db.execute("SELECT * FROM events ORDER BY rowid DESC LIMIT ?", (limit,))]
        tickets = [dict(r) for r in db.execute("SELECT * FROM tickets ORDER BY created_at DESC LIMIT ?", (limit,))]
        totals = dict(db.execute("SELECT state, count(*) FROM issues GROUP BY state"))
    for run in runs:
        for key in ("coverage", "changes", "sources"):
            run[key] = json.loads(run[key])
    for issue in issues:
        issue["lines"] = json.loads(issue["lines"])
    return json.dumps(sanitize(dict(runs=runs, issues=issues, events=events, totals=totals, tickets=tickets)), ensure_ascii=False)
