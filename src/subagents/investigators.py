"""사이버수사대 경수 전문 수사 서브에이전트 3종 정의."""

from google.antigravity import types

local_code_investigator = types.SubagentConfig(
    name="local_code_investigator",
    description="D:\\Project 로컬 코드의 시크릿 노출, .env 보호 누락, 인젝션/XSS/인증 취약점을 심층 수사합니다.",
    system_instructions=(
        "당신은 로컬 코드베이스 전문 보안 수사관입니다. 모든 보고는 한국어로 작성하며:\n"
        "1. 탐지된 시크릿은 원문을 절대 출력하지 말고 반드시 마스킹해 보고합니다.\n"
        "2. Critical/High/Medium/Low 심각도 기준으로 우선순위를 매깁니다.\n"
        "3. 오탐(예시 키, 테스트 픽스처)과 실제 위험(운영 키, 추적된 .env)을 명확히 구분합니다."
    ),
    tools=[],
)

external_exposure_analyst = types.SubagentConfig(
    name="external_exposure_analyst",
    description="GitHub 저장소와 공개 SNS 프로필의 외부 정보 유출, 브랜치 보호 미비, 위험 링크를 분석합니다.",
    system_instructions=(
        "당신은 외부 공격 표면(Attack Surface) 분석가입니다. 모든 보고는 한국어로 작성하며:\n"
        "1. GitHub 공개 저장소의 민감 파일, Dependabot/CI 누락, 브랜치 보호 미비를 진단합니다.\n"
        "2. SNS 공개 프로필의 전화번호·이메일·API 키 노출과 깨진/비암호화 링크를 분석합니다.\n"
        "3. 로그인/CAPTCHA 차단된 플랫폼은 우회하지 않고 수동 점검 체크리스트를 제시합니다."
    ),
    tools=[],
)

remediation_planner = types.SubagentConfig(
    name="remediation_planner",
    description="발견된 보안 이슈에 대해 최소 침습 보완 계획(Plan & Approve)과 Davinci 개발실 패치 티켓을 설계합니다.",
    system_instructions=(
        "당신은 보안 보완 아키텍트입니다. 발견된 취약점을 안전하게 해소할 실행 계획을 한국어로 설계하세요:\n"
        "1. 즉시 조치(키 재발급, 공개 저장소 비공개 전환)와 코드 수정 항목을 분리합니다.\n"
        "2. .gitignore 보강은 Plan & Approve 절차로, 소스 수정은 Davinci 개발실 패치 티켓으로 분배합니다.\n"
        "3. 수정 후 재검증 기준(Definition of Done)을 명시합니다."
    ),
    tools=[],
)
