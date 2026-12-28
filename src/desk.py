"""로컬 개발실 티켓을 관리하고 관제판과 연동 파일을 발행합니다."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
from uuid import uuid4

from src.config import Config
from src.dashboard import render_dashboard
from src.history import database, history
from src.hooks.audit_log import sanitize, mask_text_secrets


def _write(name, text):
    """생성 파일은 같은 폴더에서 완성한 뒤 한 번에 교체합니다."""
    root = Path(Config.REPORTS_DIR)
    root.mkdir(parents=True, exist_ok=True)
    output = root / name
    with tempfile.NamedTemporaryFile("w", dir=root, encoding="utf-8", delete=False) as pending:
        path = Path(pending.name)
        try:
            pending.write(text)
        except OSError:
            pending.close()
            path.unlink(missing_ok=True)
            raise
    try:
        os.replace(path, output)
    finally:
        path.unlink(missing_ok=True)
    return str(output)


def _ticket_document(row):
    """관제실의 patch_ticket_*.md 목록에 반영할 상태표입니다."""
    ticket = row["ticket_id"]
    if not re.fullmatch(r"CP-[0-9a-f]{16}", ticket):
        raise ValueError("잘못된 티켓 식별자입니다.")
    state = {"pending": "조치 대기", "ready": "재검증 대기", "verified": "재검증 완료"}[row["status"]]
    lines = ", ".join(str(line) for line in json.loads(row["lines"]) if line) or "파일 전체"
    text = f"""# [{state}] {ticket} · {row['project']}

- 경보 ID `{row['issue_id']}`
- 등급 {row['severity']} · {row['rule']}
- 대상 `{row['file'] or row['project']}` · {lines}
- 발행 {row['created_at']}
- 최근 확인 {row['updated_at']}

## 개발실 처리

원인과 영향 범위를 검토한 뒤 수정하고 테스트하세요. 민감한 원문은 티켓에 남기지 마세요.
수정을 마치면 `ticket-ready {ticket}`로 재검증을 요청하세요.
정밀 순찰로 해당 경보가 사라진 사실을 확인해야 종결됩니다.
이 파일은 순찰 때 갱신되는 상태표입니다. 별도 작업 기록은 개발실에서 관리하세요.
"""
    name = f"patch_ticket_{ticket}.md"
    path = Path(Config.REPORTS_DIR) / name
    safe = mask_text_secrets(text)
    if path.is_file() and not path.is_symlink() and path.read_text(encoding="utf-8") == safe:
        return str(path)
    return _write(name, safe)


def _rows(db, where="", params=()):
    return db.execute("""
        SELECT t.*, i.project, i.file, i.lines, i.severity, i.rule
        FROM tickets AS t JOIN issues AS i USING(issue_id)
    """ + where + " ORDER BY t.created_at DESC", params)


def create_ticket(issue_id: str) -> str:
    """열린 경보로 개발실 티켓을 발행합니다. 같은 경보의 활성 티켓은 재사용합니다."""
    now = datetime.now(timezone.utc).isoformat()
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        issue = db.execute("SELECT * FROM issues WHERE issue_id=? AND state='open'", (issue_id,)).fetchone()
        if not issue or issue["source"] not in {"local", "github"}:
            return json.dumps({"error": "정밀 재검증할 수 있는 열린 로컬 또는 GitHub 경보가 필요합니다."}, ensure_ascii=False)
        prior = db.execute("SELECT ticket_id FROM tickets WHERE issue_id=? AND status!='verified'", (issue_id,)).fetchone()
        key = prior[0] if prior else "CP-" + uuid4().hex[:16]
        if not prior:
            db.execute("INSERT INTO tickets VALUES(?,?,'pending',?,?,NULL)", (key, issue_id, now, now))
        ticket = _rows(db, "WHERE t.ticket_id=?", (key,)).fetchone()
        location = _ticket_document(ticket)
    return json.dumps(dict(ticket_id=key, issued=not prior, path=location, status=ticket["status"]), ensure_ascii=False)


def ticket_ready(ticket_id: str) -> str:
    """개발실의 수정 완료는 재검증 대기로만 전환합니다."""
    now = datetime.now(timezone.utc).isoformat()
    with database() as db:
        changed = db.execute("UPDATE tickets SET status='ready',updated_at=? WHERE ticket_id=? AND status='pending'",
                             (now, ticket_id)).rowcount
        if not changed:
            return json.dumps({"error": "조치 대기 중인 티켓이 아닙니다."}, ensure_ascii=False)
        _ticket_document(_rows(db, "WHERE t.ticket_id=?", (ticket_id,)).fetchone())
    return json.dumps(dict(ticket_id=ticket_id, status="ready"))


def publish_dashboard() -> str:
    """관제실이 읽을 수 있는 로컬 HTML 및 요약 JSON을 발행합니다."""
    data = json.loads(history("open", 1000))
    with database() as db:
        tickets = [dict(row) for row in _rows(db)]
        for ticket in tickets:
            _ticket_document(ticket)
    data["tickets"] = sanitize(tickets)
    path = _write("patrol_dashboard.html", render_dashboard(data))
    latest = data["runs"][0] if data["runs"] else None
    snapshot = {"schema": 1, "latest": latest, "totals": data["totals"], "tickets": data["tickets"]}
    summary = _write("office_status.json", json.dumps(snapshot, ensure_ascii=False, indent=2))
    return json.dumps(dict(dashboard_path=path, summary_path=summary, ticket_count=len(tickets)), ensure_ascii=False)
