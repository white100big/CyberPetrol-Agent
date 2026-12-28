# 🛡️ 사이버수사대 경수 (CyberPetrol-Agent 2.0) — 자동화 사무실 보안실

`D:\Project\` 전체 로컬 프로젝트, GitHub 저장소, 공개 SNS 계정의 보안을 독립적으로 감사·리포팅·보완하는 보안 전담 AI 에이전트입니다.

## 핵심 보안 설계 원칙
1. **직무 분리 & 최소 권한 (Read-Only 기본)**: 개발실(`Davinci-Agent`)과 완전 분리되어 임의 쉘 명령과 임의 파일 쓰기를 정책으로 차단합니다.
2. **민감 정보 절대 마스킹**: 탐지된 시크릿·전화번호·이메일은 리포트와 감사 로그에 원문이 절대 노출되지 않습니다.
3. **Plan & Approve (30분 TTL · SHA-256 해시 검증)**: `.gitignore` 보완 등 모든 변경은 계획서 승인 후에만 적용되며, 파일이 바뀌거나 30분이 지나면 자동 무효화됩니다.
4. **개발실 협업 티켓**: 소스 코드 수정이 필요한 취약점은 `reports/patch_ticket_*.md`를 발행해 `Davinci-Agent`가 안전하게 수정하도록 연계합니다.
5. **3계층 100% 호환**: Google Antigravity SDK (Gemini · Ollama · LM Studio · LiteRT) + MCP 서버 (Antigravity · Codex · Claude Code) + 순수 CLI.

## 빠른 시작
1. `.env.example`을 `.env`로, `sns_targets.example.json`을 `sns_targets.json`으로 복사하여 계정을 등록합니다.
2. 통합 보안 순찰 실행: `.\.venv\Scripts\python.exe -m src.cli full-patrol`
3. SDK 대화형 실행: `.\.venv\Scripts\python.exe -m src.main`
4. 테스트 실행: `.\.venv\Scripts\pytest.exe`
