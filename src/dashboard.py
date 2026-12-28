"""순찰 이력을 읽기 전용 독립 HTML로 표시합니다."""

from datetime import datetime
from html import escape


# 시본 화이트그리드 스타일과 딥 팔레트를 적용한 독립 문서입니다.
_STYLE = """
:root{--ink:#162637;--muted:#526477;--line:#d9e1ea;--blue:#345b9a;--teal:#146653;
--red:#ab3844;--ochre:#8b5015;--paper:#fff;--back:#f3f6fa}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:var(--back);font:15px/1.6 "Noto Sans KR","Malgun Gothic",sans-serif;
font-variant-numeric:tabular-nums;overflow-wrap:anywhere;word-break:keep-all}
header{background:#14263d;color:white}
nav,main,footer{width:min(1180px,92%);margin:auto}
nav,.row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
nav{min-height:64px;padding:12px 0}
nav a{color:#e3ecfa;text-decoration:none;font-size:14px;padding:5px 0}
a:focus-visible,summary:focus-visible{outline:3px solid #55a868;outline-offset:4px}
a:hover{text-decoration:underline}
.brand{display:flex;align-items:center;gap:10px;letter-spacing:.02em;font-weight:800;font-size:18px}
.brand:before{content:"";width:16px;height:18px;border:3px solid #80d4bb;border-radius:4px 4px 12px 12px}
.links{display:flex;gap:24px}
main{padding:34px 0 12px}
h1,h2,p{margin:0}
h1{font-size:clamp(26px,3.6vw,36px);line-height:1.3;letter-spacing:-.055em}
h2{font-size:20px;letter-spacing:-.04em}
p,small,.note{color:var(--muted);font-size:13px}
small{display:block;margin-top:4px}
code{font:13px/1.55 Consolas,monospace;overflow-wrap:anywhere}
.intro{margin-bottom:20px}
.intro p{font-size:14px;margin-top:8px}
.tag{display:inline-block;padding:3px 10px;border-radius:7px;background:#eaf0f6;color:#45586e;
font-size:13px;font-weight:700;line-height:1.6}
.good{color:var(--teal);background:#e0f3ed}
.risk{color:var(--red);background:#fce7e9}
.warn{color:var(--ochre);background:#fff0dd}
.info{color:var(--blue);background:#e7eefa}
.panel,.metrics{border:1px solid var(--line);border-radius:16px;background:var(--paper);margin:16px 0;
box-shadow:0 2px 5px #10243c05;overflow:hidden}
.metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr))}
.metric{padding:18px 21px;border-right:1px solid var(--line)}
.metric:last-child{border:none}
.metric strong{display:block;font-size:34px;line-height:1.25;margin-top:6px;letter-spacing:-.025em}
.metric b{font-size:14px}
.metric:nth-child(2) strong{color:var(--red)}
.metric:nth-child(3) strong,.metric:nth-child(4) strong{color:var(--ochre)}
.scope{display:grid;grid-template-columns:1fr 1fr;gap:24px;padding:20px 24px}
.scope>div{min-width:0}
.scope>div+div{border-left:1px solid var(--line);padding-left:24px}
.scope h2{font-size:16px}
.scope p{margin-top:10px}
.channels{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.scope strong{font-size:24px}
.heading{padding:18px 22px}
.heading p{margin-top:3px}
table{border-collapse:collapse;width:100%;text-align:left;table-layout:fixed}
th,td{border-top:1px solid var(--line);padding:14px 20px;vertical-align:top}
th{background:#f6f8fb;color:var(--muted);font-size:13px;padding-block:10px}
td{font-size:14px}
td b{font-size:15px}
td code{color:#45586e}
tbody tr:hover{background:#f7faff}
.issues th:first-child{width:13%}
.issues th:nth-child(2){width:37%}
.issues th:nth-child(3){width:31%}
.issues th:last-child{width:19%}
.history th:first-child{width:30%}
.history th:nth-child(2){width:16%}
.history th:last-child{width:31%}
.stack{display:flex;flex-wrap:wrap;gap:5px;margin:5px 0}
.empty{padding:24px;border-top:1px solid var(--line);font-size:15px;background:#fafcfe}
details{border-top:1px solid var(--line)}
summary{cursor:pointer;font-weight:700;color:var(--blue);padding:14px 22px}
footer{padding:0 0 32px;font-size:13px;color:var(--muted)}
@media(max-width:900px){
.metrics{grid-template-columns:repeat(3,minmax(0,1fr))}
.metric{padding:15px;border-bottom:1px solid var(--line)}
.metric:nth-child(3){border-right:0}
.metric:nth-child(4){border-bottom:0}
.metric:last-child{grid-column:span 2}
th,td{padding:12px}
}
@media(max-width:730px){
main{padding-top:22px}
.scope{grid-template-columns:1fr;gap:14px;padding:16px}
.scope>div+div{padding:14px 0 0;border-left:0;border-top:1px solid var(--line)}
.heading{padding:16px}
.metric{padding:12px}
.metric strong{font-size:27px}
.metric small{font-size:12px}
table,tbody,tr,td{display:block;width:100%}
thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
tr{border-top:1px solid var(--line);padding:10px 16px}
td{border:none;display:grid;grid-template-columns:80px minmax(0,1fr);gap:8px;padding:6px 0}
td:before{content:attr(data-label);font-size:13px;font-weight:600;color:var(--muted)}
.links{gap:16px}
}
@media print{
body{background:white;font-size:11pt}
nav,.links,summary{display:none}
main,footer{width:100%}
.panel,.metrics{box-shadow:none;overflow:visible}
tr,.scope,.metrics{break-inside:avoid}
}
"""

_STATES = {
    "complete": ("완료", "good"), "partial": ("부분 검사", "warn"),
    "failed": ("실패", "risk"), "not_requested": ("범위 제외", ""),
    "not_configured": ("미설정", "warn"), "pending": ("대기", "warn"),
    "ready": ("재검증 대기", "info"), "verified": ("검증 완료", "good"),
    "CRITICAL": ("긴급", "risk"), "HIGH": ("높음", "warn"),
    "report_pending": ("저장 중", "warn"), "UNKNOWN": ("등급 미확인", ""),
    "MEDIUM": ("보통", "info"), "LOW": ("낮음", ""),
}
_MODES = {"quick": "빠른 검사", "deep": "정밀 검사", "incremental": "증분 검사"}
_SOURCES = {"local": "로컬", "github": "GitHub", "sns": "SNS", "dependencies": "의존성"}
_LEVELS = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _text(value) -> str:
    return escape(str(value), quote=True) if value is not None and value != "" else "—"


def _count(value) -> int:
    return value if type(value) is int and value > 0 else 0


def _when(value) -> str:
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return _text(value)
    stamp = dt.isoformat(sep=" ", timespec="seconds")
    return _text(stamp.replace("+00:00", " UTC"))


def _badge(value, prefix="") -> str:
    label, tone = _STATES.get(value, (value or "미확인", ""))
    return f'<span class="tag {tone}">{escape(prefix)}{_text(label)}</span>'


def _table(kind, columns, rows, empty):
    if not rows:
        return f'<p class="empty">{empty}</p>'
    head = "".join(f"<th scope='col'>{label}</th>" for label in columns)
    body = []
    for row in rows:
        cells = "".join(f'<td data-label="{label}"><div>{value}</div></td>'
                        for label, value in zip(columns, row))
        body.append(f"<tr>{cells}</tr>")
    return f'<table class="{kind}"><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table>'


def _location(item):
    lines = sorted({line for line in item.get("lines", []) if type(line) is int and line > 0})
    position = ", ".join(map(str, lines)) + "행" if lines else ""
    return f'<code>{_text(item.get("file"))}</code><small>{position}</small>'


def _issue_row(item, ticket, unseen):
    severity = item.get("severity")
    source = item.get("source")
    project = _text(item.get("project"))
    source_name = _text(_SOURCES.get(source, source))
    flags = []
    if _count(item.get("reopened")):
        flags.append(f'<span class="tag warn">재발 {item["reopened"]:,}회</span>')
    if unseen:
        flags.append('<span class="tag">미확인</span>')
    task = "연결 없음"
    if ticket:
        task = _badge(ticket.get("status")) + f'<small>{_text(ticket.get("ticket_id"))}</small>'
    return (
        _badge(severity) + f"<small>{_text(severity)}</small>",
        f'<b>{_text(item.get("rule"))}</b><small>{source_name} · {project}</small>'
        f'<small><code>{_text(item.get("issue_id"))}</code></small>'
        f'<div class="stack">{"".join(flags)}</div><small>마지막 탐지 {_when(item.get("last_seen"))}</small>',
        _location(item), task,
    )


def _run_row(run):
    coverage = run.get("coverage") or {}
    changes = run.get("changes") or {}
    mode = run.get("mode")
    counts = " · ".join(f"{name} {_count(changes.get(key)):,}" for key, name in (
        ("new", "신규"), ("ongoing", "지속"), ("reopened", "재발"), ("resolved", "해결"),
    ))
    scanned = f'{_count(coverage.get("scanned")):,} / {_count(coverage.get("eligible")):,}' if coverage else "—"
    return (
        f'<b>{_when(run.get("at"))}</b><small>{_text(_MODES.get(mode, mode))}</small>'
        f'<small><code>{_text(run.get("run_id"))}</code></small>',
        _badge(run.get("status")), scanned, counts,
    )


def render_dashboard(data: dict) -> str:
    """최신 순찰, 열린 이슈, 연결 티켓과 최근 실행을 독립 문서로 렌더링합니다."""
    runs = data.get("runs") or []
    latest = runs[0] if runs else {}
    coverage = latest.get("coverage") or {}
    issues = data.get("issues") or []
    by_id = {item["issue_id"]: item for item in issues if item.get("issue_id")}
    opened = [item for item in issues if item.get("state") == "open"]
    seen = {event.get("issue_id") for event in data.get("events", [])
            if latest.get("run_id") and event.get("run_id") == latest["run_id"]
            and event.get("event") in ("new", "ongoing", "reopened")}

    def unseen(item):
        return (item.get("issue_id") not in seen
                and (not latest.get("at") or item.get("last_seen") != latest["at"]))

    opened.sort(key=lambda item: (
        _LEVELS.get(item.get("severity"), 4), -_count(item.get("reopened")),
        -_count(item.get("occurrences")), str(item.get("project", "")),
    ))
    tickets = sorted(data.get("tickets") or [], key=lambda row: row.get("created_at") or "", reverse=True)
    linked = {}
    ticket_rows = []
    for task in tickets:
        issue_id = task.get("issue_id")
        item = by_id.get(issue_id, task)
        if task.get("status") != "verified":
            linked.setdefault(issue_id, task)
        ticket_rows.append((
            f'<b>{_text(task.get("ticket_id"))}</b><small>{_text(issue_id)}</small>',
            f'{_text(item.get("rule"))}<small>{_text(item.get("project"))}</small>',
            _badge(task.get("status")), _when(task.get("created_at")),
        ))
    pending = sum(task.get("status") != "verified" for task in tickets)
    totals = data.get("totals") or {}
    total_open = max(_count(totals.get("open")), len(opened))
    limited = ""
    if total_open > len(opened):
        limited = (f'<p class="tag warn">미해결 {total_open:,}건 중 {len(opened):,}건을 불러왔습니다. '
                   '긴급, 재발, 미확인은 불러온 이슈 기준입니다.</p>')
    stats = [
        ("미해결", total_open, f'누적 해결 {_count(totals.get("resolved")):,}건'),
        ("긴급", sum(i.get("severity") == "CRITICAL" for i in opened), "미해결 중 긴급"),
        ("재발", sum(bool(_count(i.get("reopened"))) for i in opened), "다시 열린 이슈"),
        ("미확인", sum(unseen(i) for i in opened), "이번에 확인 못함"),
        ("담당 티켓", pending, f"전체 {len(tickets):,}건 중 검증 전"),
    ]
    metrics = "".join(f'<div class="metric"><b>{label}</b><strong>{n:,}</strong><small>{desc}</small></div>'
                      for label, n, desc in stats)
    sources = latest.get("sources") or {}
    channels = "".join(_badge(value, str(_SOURCES.get(key, key)) + " · ") for key, value in sources.items())
    mode = latest.get("mode")
    stamp = f'{_when(latest.get("at"))} · {_text(_MODES.get(mode, mode))}' if runs else "아직 순찰 이력이 없습니다."
    status = _badge(latest.get("status")) if runs else '<span class="tag">실행 전</span>'
    scanned, eligible = _count(coverage.get("scanned")), _count(coverage.get("eligible"))
    volume = f"{scanned:,} / {eligible:,}개" if coverage else "기록 없음"
    remaining = " · ".join(f"{name} {_count(coverage.get(key)):,}" for key, name in (
        ("remaining", "미검사"), ("skipped", "건너뜀"), ("failed", "실패"),
    )) if coverage else "검사 범위 정보가 없습니다."
    columns = ("심각도", "이슈와 프로젝트", "파일 위치", "연결 티켓")
    rows = [_issue_row(i, linked.get(i.get("issue_id")), unseen(i)) for i in opened]
    priority = _table("issues", columns, rows[:8], "표시할 이슈가 없습니다. 최신 검사 범위를 함께 확인하세요.")
    if len(rows) > 8:
        priority += (f'<details><summary>나머지 미해결 이슈 {len(rows)-8:,}건 보기</summary>'
                     + _table("issues", columns, rows[8:], "") + "</details>")
    queue = _table("tasks", ("티켓 번호", "연결 이슈", "진행 상태", "발행 시각"), ticket_rows,
                   "등록된 담당 티켓이 없습니다.")
    history = _table("history", ("실행 시각과 번호", "상태", "검사 파일 / 대상", "이슈 변화"),
                     [_run_row(r) for r in runs[:10]], "첫 순찰을 실행하면 이곳에 결과가 표시됩니다.")
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>보안 순찰 관제판 · CyberPetrol</title><style>{_STYLE}</style></head>
<body><header><nav aria-label="관제판 바로가기"><div class="brand">CyberPetrol</div>
<div class="links"><a href="#issues">우선 조치</a><a href="#tickets">담당 티켓</a>
<a href="#history">실행 이력</a></div></nav></header>
<main><div class="intro row"><div><h1>보안 순찰 관제판</h1><p>최근 실행 · {stamp}</p></div>{status}</div>
{limited}
<section class="metrics" aria-label="조치 현황">{metrics}</section>
<section class="panel scope"><div><div class="row"><h2>로컬 파일 검사</h2><strong>{volume}</strong></div>
<p>{remaining}</p></div><div><h2>영역별 상태</h2>
<div class="channels">{channels or '<p>기록된 영역이 없습니다.</p>'}</div></div></section>
<section class="panel" id="issues"><div class="heading"><h2>우선 조치</h2>
<p>심각도와 재발 횟수가 높은 순입니다. 이번 순찰에서 확인하지 못한 이슈도 미해결로 남습니다.</p></div>
{priority}</section>
<section class="panel" id="tickets"><div class="heading"><h2>담당 티켓</h2>
<p>검증 전 {pending:,}건 · 검증 완료 {len(tickets)-pending:,}건</p></div>{queue}</section>
<section class="panel" id="history"><div class="heading"><h2>실행 이력</h2>
<p>최근 {min(len(runs),10)}회 · 신규, 지속, 재발, 해결은 각 실행 시점의 집계입니다.</p></div>{history}</section>
</main><footer>CyberPetrol · 저장된 순찰 기록을 기준으로 표시합니다.</footer></body></html>"""
