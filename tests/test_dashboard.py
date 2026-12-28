"""화면의 우선순위와 범위 표시 및 HTML 이스케이프를 확인합니다."""

from src.dashboard import render_dashboard


def _history():
    return {
        "runs": [{
            "run_id": "run1", "at": "2026-12-28T10:30:00+00:00", "mode": "deep", "status": "partial",
            "sources": {"local": "partial", "github": "failed", "sns": "not_requested"},
            "coverage": {"eligible": 153, "scanned": 150, "remaining": 2, "skipped": 1, "failed": 0},
            "changes": {"new": 1, "ongoing": 2, "resolved": 3, "reopened": 4},
        }],
        "issues": [
            {"issue_id": "a", "state": "open", "source": "local", "rule": "주의 규칙",
             "severity": "HIGH", "project": "프로젝트", "file": "a.py", "lines": [0, 99, 13, 99]},
            {"issue_id": "b", "state": "open", "source": "github", "rule": "긴급 규칙",
             "severity": "CRITICAL", "project": "저장소", "reopened": 2},
            {"issue_id": "c", "state": "resolved", "rule": "종결한 규칙", "severity": "CRITICAL"},
        ],
        "events": [{"issue_id": "b", "run_id": "run1", "event": "reopened"}],
        "tickets": [{"issue_id": "b", "status": "pending", "ticket_id": "T100"}],
        "totals": {"open": 2, "resolved": 1},
    }


def test_priority_summary_and_ticket():
    html = render_dashboard(_history())
    assert html.index("긴급 규칙") < html.index("주의 규칙")
    assert "종결한 규칙" not in html
    for label in ("미확인", "긴급", "재발", "담당 티켓"):
        assert f"<b>{label}</b><strong>1</strong>" in html
    for mark in ("부분 검사", "GitHub · 실패", "SNS · 범위 제외", "13, 99행", "T100", "재발 2회",
                 "신규 1 · 지속 2 · 재발 4 · 해결 3", "150 / 153개", "미검사 2", "정밀 검사"):
        assert mark in html


def test_all_data_is_displayed_as_plain_text():
    data = _history()
    payload = '"</style><script>alert(1)</script>&'
    data["issues"][0].update(file=payload, project=payload, severity=payload, rule=payload, source=payload)
    data["runs"][0].update(run_id=payload, at=payload, status=payload, mode=payload, sources={payload: payload})
    data["tickets"][0].update(ticket_id=payload, status=payload, created_at=payload)
    html = render_dashboard(data)
    assert "&quot;&lt;/style&gt;&lt;script&gt;alert(1)&lt;/script&gt;&amp;" in html
    assert "<script" not in html and payload not in html
    assert html.count("</style>") == 1 and "default-src 'none'" in html


def test_offline_and_empty_state():
    html = render_dashboard({})
    assert "아직 순찰 이력이 없습니다" in html
    assert "Noto Sans KR" in html and 'lang="ko"' in html and "@media" in html
    assert all(s not in html for s in ("http://", "https://", "<script", "javascript:", " src="))


def test_older_rows_are_accessible_and_limits_visible():
    data = _history()
    data["issues"].extend(dict(data["issues"][0], issue_id=str(i), file=f"file{i}.py") for i in range(10))
    data["totals"]["open"] = 22
    html = render_dashboard(data)
    assert "미해결 22건 중 12건" in html
    assert "<details>" in html and "나머지 미해결 이슈 4건" in html
    assert "file9.py" in html
