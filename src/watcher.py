"""로컬 프로젝트의 변경과 검사 잔여량에 따라 순찰을 실행합니다."""

from math import isfinite
from os import scandir
from pathlib import Path
import stat
from time import monotonic, sleep

from src.config import Config
from src.patrol import run_patrol
from src.tools.local_security import SKIP_DIRS, _check_root, _linked


def _snapshot(root: Path) -> dict:
    """원문을 읽거나 저장하지 않고 파일별 메타데이터만 메모리에서 비교합니다."""
    ignored = {
        Path(path).absolute() for path in (
            Config.APP_DATA_DIR, Config.SESSION_SAVE_DIR, Config.REPORTS_DIR,
            Config.PLANS_DIR, Config.AUDIT_LOG_FILE,
        )
    }
    snapshot = {}
    pending = [root]
    while pending:
        folder = pending.pop()
        try:
            # 목록을 만든 뒤 링크나 정션으로 교체된 폴더는 진입 전 다시 확인합니다.
            if _linked(folder.lstat()):
                continue
            with scandir(folder) as entries:
                for entry in entries:
                    if folder == root and entry.name.startswith("."):
                        continue
                    path = folder / entry.name
                    if path in ignored:
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        snapshot[str(path)] = ("unreadable",)
                        continue
                    if _linked(info):
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if entry.name in SKIP_DIRS or entry.name.startswith((".venv", ".security-test-", ".security-verify-")):
                            continue
                        pending.append(path)
                        # 폴더의 수정 시각은 로그·캐시 기록에도 바뀌므로 비교하지 않습니다.
                        if folder == root:
                            snapshot[str(path)] = ("project",)
                    elif folder != root and stat.S_ISREG(info.st_mode):
                        snapshot[str(path)] = (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino)
        except OSError:
            snapshot[str(folder)] = ("unreadable",)
    return snapshot


def watch(
    root: str = "",
    interval: float = 5,
    cycles: int = 0,
    deep_every: float = 86400,
):
    """첫 검사와 변경 시에는 증분 검사하고 지정한 간격으로 정밀 검사합니다.

    cycles는 실행 횟수가 아닌 확인 횟수이며 0이면 무기한 확인합니다.
    deep_every를 0으로 지정하면 주기적 정밀 검사를 끕니다. 시간 단위는 초입니다.
    """
    if not isfinite(interval) or interval <= 0 or not isfinite(deep_every) or deep_every < 0:
        raise ValueError("확인 간격은 양수, 정밀 검사 간격은 0 이상이어야 합니다.")
    if type(cycles) is not int or cycles < 0:
        raise ValueError("확인 횟수는 0 이상의 정수여야 합니다.")
    selected = str(root or Config.WORKSPACE_ROOT)
    if not selected or selected.replace("\\", "/").startswith("//"):
        raise ValueError("로컬 작업 공간을 지정하세요.")
    workspace = Path(selected).absolute()

    previous = None
    remaining = 0
    backoff = 0
    retry_at = None
    next_deep = monotonic() + deep_every if deep_every else None
    checks = 0
    while not cycles or checks < cycles:
        if checks:
            sleep(interval)
        checks += 1
        try:
            _check_root(workspace)
        except (OSError, ValueError) as exc:
            raise ValueError("로컬 작업 공간이 없거나 링크 또는 정션입니다.") from exc
        current = _snapshot(workspace)
        now = monotonic()
        changed = previous != current
        deep = previous is not None and next_deep is not None and now >= next_deep
        due = retry_at is not None and now >= retry_at
        if not (changed or deep or due):
            continue

        # 실행 중 바뀐 파일은 다음 확인에서 감지하도록 검사 전 상태를 보관합니다.
        previous = current
        result = run_patrol(
            root=str(workspace), local_only=True, mode="deep" if deep else "incremental",
        )
        finished = monotonic()
        if deep:
            next_deep = finished + deep_every
        coverage = result.get("local_coverage") or {}
        pending = coverage.get("remaining", 0)
        if changed or deep or pending < remaining:
            backoff = 0
        if pending > 0 and (changed or deep or pending < remaining):
            # 캐시가 실제로 채워지는 동안은 다음 확인에서 남은 파일을 계속 검사합니다.
            retry_at = finished
        elif pending > 0 or result.get("status") == "failed" or coverage.get("failed", 0):
            # 같은 잔여량이나 오류가 반복되면 30초부터 최대 15분까지 대기합니다.
            backoff = min(900, backoff * 2 or 30)
            retry_at = finished + backoff
        else:
            retry_at = None
            backoff = 0
        remaining = pending
        yield result
