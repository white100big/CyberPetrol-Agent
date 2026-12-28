# CyberPetrol-Agent · 사이버수사대 경수

로컬 프로젝트, 지정한 GitHub 계정과 공개 프로필을 점검하고 한국어 보고서를 생성합니다. CLI는 모델 없이 실행할 수 있습니다. SDK와 MCP 연결 방법은 [호출 지침](SKILL.md), 버전별 변경은 [업그레이드 목록](CHANGELOG.md)을 참고하세요.

## 시작하기

Python 3.10 이상과 uv를 준비합니다. 기존 가상환경이 있다면 그대로 사용합니다. `.env.example`을 참고해 작업 공간과 필요한 계정만 설정합니다. SNS는 `sns_targets.example.json`의 형식을 참고해 본인이 관리하는 대상만 `sns_targets.json`에 등록합니다.

```powershell
uv sync --extra dev
uv run python -m src.cli --version
uv run python -m src.cli full-patrol --local-only --root D:\Project
uv run python -m src.cli full-patrol
uv run python -m pytest -q
```

통합 순찰은 기본적으로 프로젝트당 150개까지 점검합니다. 단일 검사는 400개까지입니다. 기본 통합 모드에서 코드 패턴 검사는 꺼져 있습니다. 빠른 검사에서 256 KiB 초과 파일, 읽기 실패, 한도 초과는 보고서에서 확인하세요. 결과는 `reports/`의 Markdown과 JSON으로 남습니다. 종료 코드 0은 요청한 검사의 완료, 1은 실패, 2는 부분 완료 또는 추가 확인 필요를 의미합니다. 발견 건수와 검사 완료 여부는 별개입니다.

## 변경 승인

SDK와 MCP는 계획만 작성할 수 있습니다. 로컬에서 사용자 권한으로 CLI를 실행해 계획의 대상, 변경 내역과 식별값을 확인하세요. 2.0의 대기 계획은 다시 만드세요.

```powershell
uv run python -m src.cli plan-create D:\Project\sample\.gitignore
uv run python -m src.cli plan-verify PLAN_ID
uv run python -m src.cli plan-approve PLAN_ID DIGEST
uv run python -m src.cli plan-apply-gitignore PLAN_ID --approve
```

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
