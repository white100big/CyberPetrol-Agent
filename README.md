# CyberPetrol-Agent · 사이버수사대 경수

로컬 프로젝트, 지정한 GitHub 계정과 공개 프로필을 점검하고 한국어 보고서를 생성합니다. CLI는 모델 없이 실행할 수 있습니다. SDK와 MCP 연결 방법은 [호출 지침](SKILL.md), 버전별 변경은 [업그레이드 목록](CHANGELOG.md)을 참고하세요.

## 시작하기

Python 3.10 이상과 uv를 준비합니다. 기존 가상환경이 있다면 그대로 사용합니다. `.env.example`을 참고해 작업 공간과 필요한 계정만 설정합니다. 기본 작업 공간은 `D:\Project`입니다. SNS는 `sns_targets.example.json`의 형식을 참고해 본인이 관리하는 대상만 `sns_targets.json`에 등록합니다.

```powershell
uv sync --extra dev
uv run python -m src.cli --version
uv run python -m src.cli full-patrol --local-only --root D:\Project
uv run python -m src.cli full-patrol
uv run python -m pytest -q
```

통합 순찰은 기본적으로 프로젝트당 150개까지 점검합니다. 단일 검사는 400개까지입니다. 기본 통합 모드에서 코드 패턴 검사는 꺼져 있습니다. `.venv*`, `.security-test-*`, `.security-verify-*` 같은 임시 폴더와 의존성·빌드 출력 폴더 등은 검사 정책에 따라 제외됩니다. 빠른 검사에서 256 KiB 초과 파일, 읽기 실패, 한도 초과는 보고서에서 확인하세요. 결과는 `reports/`의 Markdown과 JSON으로 남습니다. 종료 코드 0은 요청한 검사의 완료, 1은 실패, 2는 부분 완료 또는 추가 확인 필요를 의미합니다. 발견 건수와 검사 완료 여부는 별개입니다.

## v3.0 관제와 재검증

아래 명령은 용도에 따라 개별 실행합니다. `ISSUE_ID`와 `TICKET_ID`에는 각각 이력과 티켓 발행 결과의 식별자를 입력하세요.

```powershell
uv run python -m src.cli watch --root D:\Project --interval 5 --deep-every 86400
uv run python -m src.cli dashboard
uv run python -m src.cli history --state open
uv run python -m src.cli ticket-create ISSUE_ID
uv run python -m src.cli ticket-ready TICKET_ID
uv run python -m src.cli full-patrol --mode deep --local-only
```

- `watch`는 실행 중에만 감시합니다. 처음에는 증분 검사를 실행하고, 이후 파일의 크기와 시간 등 메타데이터가 달라지면 다시 검사합니다. 같은 메타데이터로 바뀐 내용은 정기 정밀 검사로 보완합니다. Ctrl+C로 종료합니다. 한 번 확인할 때는 `--cycles 1`을 붙이세요.
- `full-patrol` 또는 감시 실행 뒤 `reports/patrol_dashboard.html`을 열거나 새로고침하세요. 최근 순찰 10회와 미해결 경보 최대 1,000개를 표시합니다. `reports/office_status.json`은 파일 연동용 최신 집계입니다. 서버와 외부 알림은 자동으로 시작하지 않습니다.
- 로컬 및 GitHub 경보의 ID로 개발실 티켓을 발행합니다. 관제실이 읽는 `reports/patch_ticket_CP-*.md`는 자동으로 갱신되는 파일입니다. 담당자는 코드 수정 뒤 티켓 ID를 사용해 재검증을 요청합니다. 다음 **해당 대상의 정밀 검사**에서 미해결이면 조치 대기로 돌아갑니다. GitHub 재검증은 계정을 지정하고 `--local-only` 없이 실행해야 합니다.
- 대시보드와 티켓에는 프로젝트명과 파일 위치가 포함됩니다. 보고서 폴더와 데이터베이스의 열람 권한을 관리하세요.

## 변경 승인

SDK와 MCP는 계획만 작성할 수 있습니다. 로컬에서 사용자 권한으로 CLI를 실행해 계획의 대상, 변경 내역과 식별값을 확인하세요. 2.0의 대기 계획은 다시 만드세요.

```powershell
uv run python -m src.cli plan-create D:\Project\sample\.gitignore
uv run python -m src.cli plan-verify PLAN_ID
uv run python -m src.cli plan-approve PLAN_ID DIGEST
uv run python -m src.cli plan-apply-gitignore PLAN_ID --approve
```

관제실에서 최종 적용하려면 일반 승인 대신 `plan-approve PLAN_ID DIGEST --office-handoff`를 사용합니다. 별도 승인 기록을 만든 뒤 관제실에서 해당 대기 계획을 확인해 적용합니다. 2.1~2.5가 만든 12자리 접미사 계획은 CLI에서 계속 검증할 수 있습니다. 신규 계획은 기존 관제실 형식에 맞춰 6자리 접미사를 사용합니다.

승인 권한은 로컬 CLI와 계획 저장소 접근 권한에 따릅니다. 같은 운영체제 계정을 공유하는 프로세스 간의 별도 사용자 인증 기능은 없습니다. 에이전트에 임의 셸과 계획 저장소 쓰기 권한을 함께 부여하지 마세요. 예시 설정은 자동 사용하지 않으며 외부 링크 요청은 기본으로 꺼져 있습니다. 탐지 규칙은 후보를 찾습니다. 공유 전에 출력물과 마스킹 범위를 확인하세요.

## 검사 모드

- `quick`은 기본 빠른 검사입니다. `--max-files`로 각 프로젝트의 텍스트 검사 한도를 정합니다.
- `incremental`은 동일한 내용의 이전 검사 결과를 재사용합니다. 한도에 걸린 파일이 남으면 같은 명령을 반복합니다.
- `deep`은 텍스트 검사 한도를 해제합니다. 통합 순찰에서 로컬 코드 패턴 검사와 GitHub 저장소별 정밀 검사를 실행하므로 소요 시간과 요청 수가 늘어납니다.

```powershell
uv run python -m src.cli full-patrol --mode incremental --local-only
uv run python -m src.cli full-patrol --mode deep --local-only
uv run python -m src.cli audit-github --username OWNER --limit 0 --deep
```

읽기 권한이 없는 항목이나 조회에 실패한 설정은 확인 불가로 남깁니다. GitHub 검사 대상은 지정한 소유자의 접근 가능한 저장소입니다.

## 경보 이력

`full-patrol` 실행 후 `uv run python -m src.cli history --state all --limit 100`으로 확인합니다. `.agent_data/patrol.sqlite3`에 실행 이력과 규칙별 경보 묶음, 원본 대신 마스킹된 위치 정보를 저장합니다. 단독 검사 명령은 이력을 변경하지 않습니다.

같은 대상과 파일의 동일 규칙을 한 묶음으로 셉니다. 경보 묶음 수와 개별 탐지 건수는 다릅니다. 완전한 정밀 재검사에서 더 이상 발견되지 않은 묶음을 종결하며, 재등장하면 다시 엽니다. 종결은 검사 규칙에 대한 판정이므로 외부 키의 유효성이나 폐기 여부는 담당자가 별도로 확인하세요. SNS는 검사 범위 제한으로 자동 종결하지 않습니다.

## 의존성 공지 대조

신뢰할 수 있는 OSV 형식 JSON 공지를 `.agent_data/advisories.json`에 준비합니다. 공지 객체 한 개, 배열, `vulns` 또는 `advisories` 배열을 지원합니다. `id`, `affected[].package`, 명시 버전이나 지원 버전 범위가 필요합니다. 공지 최신성은 담당자가 관리합니다. 기본 순찰은 공지 파일을 사용하지 않습니다.

```powershell
uv run python -m src.cli audit-deps sample
uv run python -m src.cli full-patrol --dependencies --mode deep --local-only
```

작업 공간 내부의 프로젝트 루트에 있는 `uv.lock`, `requirements.txt`, `pyproject.toml`, `package-lock.json`을 지원합니다. PyPI의 PEP 440 버전과 npm의 SemVer를 대조하며 미확정 버전·지원하지 않는 범위는 미확인 상태로 둡니다. 목록 파일은 8 MiB, 공지 파일은 16 MiB까지 읽습니다. 패키지 설치와 외부 전송은 수행하지 않습니다. 공지 목록이 달라질 수 있어 경보를 자동 종결하지 않습니다.

SDK는 키 보호, 로컬 코드, 의존성, GitHub, 개인정보, 조치 계획의 여섯 담당자에게 업무를 나눕니다. CLI의 검사와 이력 관리는 모델 없이 실행됩니다.
