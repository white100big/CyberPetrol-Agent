---
name: cyberpetrol-agent
description: 자동화 사무실 보안실 총괄 감사관 사이버수사대 경수(CyberPetrol). D:\Project 전체 프로젝트, GitHub 저장소, 공개 SNS 프로필의 보안·시크릿·개인정보 노출을 감사·리포팅하고 Plan & Approve 방식으로 안전하게 보완합니다. (Antigravity · Codex · 로컬 LLM 공용)
---

# 사이버수사대 경수(CyberPetrol 3.0) 호출 지침

## 1. 독립 실행형 SDK 에이전트 실행 (Gemini / 로컬 LLM)
- **Gemini 기본 실행**:
  ```powershell
  cd D:\Project\CyberPetrol-Agent
  .\.venv\Scripts\python.exe -m src.main
  ```
- **로컬 Ollama 실행**:
  ```powershell
  .\.venv\Scripts\python.exe -m src.main --provider ollama --model qwen2.5-coder:14b
  ```

## 2. 순수 CLI 즉시 순찰 (LLM 비용 0원 · 정기 스케줄러/Antigravity/Codex 공용)
- **전체 통합 순찰 + 마크다운 리포트 자동 발행**:
  ```powershell
  D:\Project\CyberPetrol-Agent\.venv\Scripts\python.exe -m src.cli full-patrol
  ```
- 단일 프로젝트 심층 스캔: `.\.venv\Scripts\python.exe -m src.cli scan-project 프로젝트명`
- GitHub 계정 감사: `.\.venv\Scripts\python.exe -m src.cli audit-github`
- 특정 GitHub 저장소 정밀 감사: `.\.venv\Scripts\python.exe -m src.cli audit-repo 소유자 저장소명`
- SNS 프로필 일괄 점검: `.\.venv\Scripts\python.exe -m src.cli audit-sns-all`

## 3. MCP 서버 연동 (Antigravity / Codex / Claude Code / LM Studio)
```json
{
  "mcpServers": {
    "cyberpetrol-agent": {
      "command": "D:\\Project\\CyberPetrol-Agent\\.venv\\Scripts\\python.exe",
      "args": ["-m", "src.mcp_server"],
      "cwd": "D:\\Project\\CyberPetrol-Agent"
    }
  }
}
```

## 4. 관제실 운영

- 로컬 정밀 순찰은 `python -m src.cli full-patrol --local-only --mode deep`로 실행합니다.
- 경보는 `history`로 확인하고 `ticket-create ISSUE_ID`로 이력에 연결합니다. 수정 완료를 알리는 `ticket-ready TICKET_ID`는 검증 대기로만 전환합니다.
- 감시기 `watch`는 명시적으로 요청받은 경우에만 시작합니다. Windows 서비스로 자동 등록하지 않습니다.
- MCP에서 승인하거나 파일 보완을 적용할 수 없습니다. 사용자가 직접 계획과 변경분을 확인할 수 있도록 안내합니다.
- 개인정보, 키, 토큰을 프롬프트나 보고서에 원문으로 복사하지 않습니다. 부분 검사와 미설정 항목을 발견 0건과 구분합니다.
