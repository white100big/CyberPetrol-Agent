"""가짜 파일 목록·시계·순찰 결과로 변경 감시 동작을 확인합니다."""

from contextlib import nullcontext
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from src import watcher


@pytest.fixture
def patrol(monkeypatch):
    clock = [0]
    calls = []
    events = {}
    responses = []
    root = Path.cwd()
    monkeypatch.setattr(watcher.Config, "WORKSPACE_ROOT", str(root))

    def advance(seconds):
        clock[0] += seconds
        if clock[0] in events:
            events[clock[0]]()

    def fake_patrol(**kwargs):
        assert kwargs["local_only"] is True
        assert kwargs["root"] == str(root)
        calls.append((clock[0], kwargs["mode"]))
        return responses.pop(0) if responses else {"status": "complete"}

    monkeypatch.setattr(watcher, "monotonic", lambda: clock[0])
    monkeypatch.setattr(watcher, "sleep", advance)
    monkeypatch.setattr(watcher, "run_patrol", fake_patrol)
    monkeypatch.setattr(watcher, "scandir", lambda path: pytest.fail("실제 폴더 조회 금지"))
    return SimpleNamespace(root=root, events=events, calls=calls, responses=responses)


def _entry(name, mode=stat.S_IFREG, stamp=1, attributes=0):
    def info(*, follow_symlinks):
        assert not follow_symlinks
        return SimpleNamespace(
            st_mode=mode, st_file_attributes=attributes, st_size=2,
            st_mtime_ns=stamp, st_ctime_ns=1, st_ino=1,
        )

    return SimpleNamespace(name=name, stat=info)


def test_add_modify_delete_and_ignore_runtime_links(monkeypatch, patrol):
    project = patrol.root / "src"
    monkeypatch.setattr(watcher.Config, "REPORTS_DIR", str(project / "custom-output"))
    monkeypatch.setattr(watcher.Config, "AUDIT_LOG_FILE", str(project / "custom-audit.json"))
    files = {"app.py": 1}
    noise = [1]

    def tree(folder):
        if folder == patrol.root:
            return nullcontext([_entry("src", stat.S_IFDIR), _entry(".hidden", stat.S_IFDIR)])
        assert folder == project
        return nullcontext([
            *(_entry(name, stamp=stamp) for name, stamp in files.items()),
            _entry("custom-output", stat.S_IFDIR),
            _entry("reports", stat.S_IFDIR),
            _entry(".agent_data", stat.S_IFDIR),
            _entry(".git", stat.S_IFDIR),
            _entry("custom-audit.json", stamp=noise[0]),
            _entry("linked.py", stat.S_IFLNK, stamp=noise[0]),
            _entry("junction", stat.S_IFDIR, attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT),
        ])

    monkeypatch.setattr(watcher, "scandir", tree)
    patrol.events.update({
        1: lambda: noise.append(noise.pop() + 1),
        2: lambda: files.update({"app.py": 2}),
        3: lambda: files.update({".env": 1, ".gitignore": 1}),
        4: lambda: files.pop("app.py"),
    })
    results = list(watcher.watch(str(patrol.root), interval=1, cycles=6))
    assert len(results) == 4
    assert patrol.calls == [(n, "incremental") for n in (0, 2, 3, 4)]


def test_initial_and_periodic_deep_scan_without_changes(monkeypatch, patrol):
    monkeypatch.setattr(watcher, "_snapshot", lambda root: {})
    list(watcher.watch(interval=2, cycles=6, deep_every=4))
    assert patrol.calls == [(0, "incremental"), (4, "deep"), (8, "deep")]


def test_remaining_files_resume_only_while_making_progress(monkeypatch, patrol):
    monkeypatch.setattr(watcher, "_snapshot", lambda root: {})
    patrol.responses.extend([
        {"status": "partial", "local_coverage": {"remaining": n}} for n in (300, 150, 150, 150)
    ])
    results = list(watcher.watch(interval=5, cycles=24, deep_every=0))
    assert [stamp for stamp, _ in patrol.calls] == [0, 5, 10, 40, 100]
    assert results[-1]["status"] == "complete"


def test_change_during_backoff_still_runs(monkeypatch, patrol):
    current = {}
    monkeypatch.setattr(watcher, "_snapshot", lambda root: current.copy())
    patrol.responses.extend([
        {"status": "failed"}, {"status": "partial", "local_coverage": {"skipped": 1}},
    ])
    patrol.events[5] = lambda: current.update({"edit": 1})
    results = list(watcher.watch(interval=5, cycles=10, deep_every=0))
    assert len(results) == 2
    assert patrol.calls == [(0, "incremental"), (5, "incremental")]


def test_root_link_and_unc_path_are_rejected_before_patrol(monkeypatch, patrol):
    def invalid(root):
        raise NotADirectoryError

    monkeypatch.setattr(watcher, "_check_root", invalid)
    with pytest.raises(ValueError):
        next(watcher.watch(cycles=1))
    monkeypatch.setattr(watcher, "_check_root", lambda root: pytest.fail("원격 경로 접근 금지"))
    with pytest.raises(ValueError):
        next(watcher.watch(root="//server/share", cycles=1))
    assert not patrol.calls


@pytest.mark.parametrize("options", [
    {"cycles": -1}, {"interval": 0}, {"interval": float("nan")}, {"deep_every": -1},
])
def test_invalid_options_fail_before_patrol(patrol, options):
    with pytest.raises(ValueError):
        next(watcher.watch(**options))
    assert not patrol.calls
