---
name: cyberpetrol-agent
description: 자동화 사무실 보안실 총괄 감사관 사이버수사대 경수(CyberPetrol) 2.0. D:\Project 전체 프로젝트, GitHub 저장소, 공개 SNS 프로필의 보안·시크릿·개인정보 노출을 감사·리포팅하고 Plan & Approve 방식으로 안전하게 보완합니다. (Antigravity · Codex · 로컬 LLM 공용)
---

# 사이버수사대 경수(CyberPetrol 2.0) 호출 지침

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
- 특정 GitHub 저장소 정밀 감사: `.\.venv\Scripts\python.exe -m src.cli audit-repo white100big 저장소명`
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
