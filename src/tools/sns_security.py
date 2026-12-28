"""SNS 및 공개 웹 프로필 안전 점검·개인정보 노출 스캐너."""

import json
from pathlib import Path
import re
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import httpx

from src.config import Config

# 개인정보 및 민감 노출 탐지 규칙 (항상 마스킹 출력)
PII_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("CRITICAL", "한국 휴대폰 번호 노출", re.compile(r"\b01[016789][-\s.]?\d{3,4}[-\s.]?\d{4}\b")),
    ("CRITICAL", "주민등록번호 유사 패턴 노출", re.compile(r"\b\d{6}-[1-4]\d{6}\b")),
    ("CRITICAL", "API 키/토큰 공개 페이지 노출", re.compile(r"(?:AIza[0-9A-Za-z\-_]{35}|ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{16,})")),
    ("MEDIUM", "이메일 주소 공개 노출 (스팸/피싱 표적 주의)", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("LOW", "내부 사설 IP 주소 노출", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")),
]

# 단축 URL 도메인 (피싱/악성 리다이렉트 악용 주의)
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "is.gd", "han.gl"}

# CAPTCHA 또는 로그인 차단 감지 키워드 (우회 금지, 정직하게 수동 점검 보고)
BLOCK_INDICATORS = (
    "verify you are human",
    "cf-turnstile",
    "recaptcha",
    "hcaptcha",
    "attention required! | cloudflare",
    "captcha",
)

# 플랫폼별 기본 보안 강화 체크리스트
PLATFORM_CHECKLIST: dict[str, list[str]] = {
    "youtube": [
        "Google 계정 2단계 인증(패스키/OTP) 활성화 확인",
        "브랜드 계정 관리자 권한 목록에서 불필요한 계정 제거",
        "채널 설명란 외부 링크의 HTTPS 적용 및 도메인 만료 여부 점검",
    ],
    "github": [
        "2FA(TOTP 또는 Passkey) 활성화 및 복구 코드 오프라인 보관",
        "만료되지 않은 Classic PAT 토큰 정리 및 Fine-grained PAT 전환",
        "프로필 공개 이메일 대신 GitHub noreply 이메일 사용 권장",
    ],
    "instagram": [
        "Meta 계정 센터 2단계 인증(인증 앱 권장, SMS 지양) 활성화",
        "연결된 타사 앱 및 웹사이트 권한 주기적 해제",
        "프로필 바이오 링크의 단축 URL 대신 공식 도메인 사용",
    ],
    "x": [
        "인증 앱 기반 2FA 활성화 및 비밀번호 보호 재설정 활성화",
        "연결된 OAuth 앱 권한 점검 및 미사용 앱 해제",
    ],
    "blog": [
        "전체 HTTPS(HSTS) 강제 적용 및 관리자 페이지 2FA 활성화",
        "게시글/프로필 내 개인 연락처, 내부 IP, API 키 노출 여부 주기적 점검",
    ],
}


def _mask_pii(value: str) -> str:
    """탐지된 개인정보/이메일/전화번호를 마스킹합니다."""
    if "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:2]}***@{domain}"
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}****{value[-2:]}"


def load_sns_targets(targets_file: str = "") -> str:
    """등록된 SNS 보안 점검 대상 목록(sns_targets.json 또는 예시 파일)을 로드합니다."""
    path = Path(targets_file or Config.SNS_TARGETS_FILE)
    fallback = Config.PROJECT_DIR / "sns_targets.example.json"

    chosen = path if path.exists() else fallback
    if not chosen.exists():
        return json.dumps({"error": "SNS 점검 대상 설정 파일이 없습니다."}, ensure_ascii=False)

    try:
        data = json.loads(chosen.read_text(encoding="utf-8"))
        data["loaded_from"] = str(chosen)
        return json.dumps(data, indent=2, ensure_ascii=False)
    except (OSError, json.JSONDecodeError) as exc:
        return json.dumps({"error": f"설정 파일 파싱 실패: {exc}"}, ensure_ascii=False)


def _is_safe_public_url(url: str) -> tuple[bool, str]:
    """SSRF 방지를 위해 호스트의 DNS 해석 결과가 공인 IP인지 검증합니다."""
    import ipaddress
    import socket

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, f"허용되지 않는 URL 형식입니다: {url}"
    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local"):
        return False, f"내부망/로컬 호스트 요청은 보안상 차단됩니다: {host}"
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False, f"내부망/예약 IP({ip}) 요청은 SSRF 방지를 위해 차단됩니다."
    except OSError:
        pass
    return True, ""


def audit_sns_profile(
    url: str,
    platform: str = "web",
    check_links: bool = True,
    max_links_to_check: int = 8,
) -> str:
    """공개 SNS/웹 프로필 URL의 개인정보 노출, 비보안 링크, 차단 상태를 점검합니다."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return json.dumps({"error": f"유효한 HTTP/HTTPS URL이 아닙니다: {url}"}, ensure_ascii=False)

    safe_ok, safe_err = _is_safe_public_url(url)
    if not safe_ok:
        return json.dumps({"error": safe_err, "blocked_ssrf": True}, ensure_ascii=False)

    findings: list[dict] = []
    if parsed.scheme == "http":
        findings.append({
            "severity": "HIGH",
            "rule": "프로필 URL에 HTTPS 미적용",
            "evidence": url,
            "recommendation": "HTTPS로 전환하여 전송 구간 암호화를 적용하세요.",
        })

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberPetrolSecurityAudit/2.0",
        "Accept-Language": "ko-KR,ko;q=0.9,en;q=0.8",
    }

    try:
        with httpx.Client(timeout=12.0, follow_redirects=False) as client:
            current_url = url
            resp = None
            for _ in range(4):
                ok_hop, hop_err = _is_safe_public_url(current_url)
                if not ok_hop:
                    return json.dumps({"error": hop_err, "blocked_ssrf": True}, ensure_ascii=False)
                resp = client.get(current_url, headers=headers)
                if resp.is_redirect and resp.headers.get("location"):
                    current_url = urljoin(current_url, resp.headers["location"])
                    continue
                break
            assert resp is not None
            html = resp.text or ""
            lower_html = html.lower()

            # CAPTCHA/로그인 장벽 감지 시 우회하지 않고 정직하게 수동 점검 보고
            if resp.status_code in (401, 403, 429) or any(tok in lower_html for tok in BLOCK_INDICATORS):
                return json.dumps(
                    {
                        "url": url,
                        "platform": platform,
                        "status": "manual_check_required",
                        "http_status": resp.status_code,
                        "reason": "대상 플랫폼이 로그인 장벽 또는 봇/CAPTCHA 보호를 적용 중입니다. 우회하지 않고 수동 점검을 권장합니다.",
                        "platform_security_checklist": PLATFORM_CHECKLIST.get(
                            platform.lower(), PLATFORM_CHECKLIST["blog"]
                        ),
                    },
                    indent=2,
                    ensure_ascii=False,
                )

            soup = BeautifulSoup(html, "html.parser")
            for tag in soup(["script", "style", "noscript"]):
                tag.decompose()

            title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
            meta_desc = ""
            meta_tag = soup.find("meta", attrs={"name": "description"})
            if meta_tag and meta_tag.get("content"):
                meta_desc = str(meta_tag["content"])

            visible_text = " ".join(soup.get_text(" ", strip=True).split())
            scan_corpus = f"{title}\n{meta_desc}\n{visible_text[:25000]}"

            # 1. 개인정보 및 시크릿 노출 검사
            seen_matches: set[str] = set()
            for severity, rule_name, pattern in PII_PATTERNS:
                for m in pattern.finditer(scan_corpus):
                    raw_val = m.group(0)
                    # 플랫폼 기본 시스템 이메일 등 노이즈 완화
                    if "noreply" in raw_val.lower() or "example.com" in raw_val.lower():
                        continue
                    masked = _mask_pii(raw_val)
                    key = f"{rule_name}:{masked}"
                    if key in seen_matches:
                        continue
                    seen_matches.add(key)
                    findings.append({
                        "severity": severity,
                        "rule": rule_name,
                        "evidence": masked,
                        "recommendation": "공개 프로필에서 불필요한 개인정보/민감 문자열 노출을 제거하거나 전용 비즈니스 채널로 분리하세요.",
                    })

            # 2. 외부 링크 안전성 점검
            external_links: list[str] = []
            for a_tag in soup.find_all("a", href=True):
                href = urljoin(str(resp.url), str(a_tag["href"]).strip())
                lp = urlparse(href)
                if lp.scheme in ("http", "https") and lp.netloc and lp.netloc != parsed.netloc:
                    if href not in external_links:
                        external_links.append(href)

            broken_links: list[dict] = []
            for link in external_links[:max_links_to_check]:
                lp = urlparse(link)
                if lp.scheme == "http":
                    findings.append({
                        "severity": "MEDIUM",
                        "rule": "외부 링크에 비암호화 HTTP 사용",
                        "evidence": link[:100],
                        "recommendation": "HTTPS 링크로 교체하세요.",
                    })
                if lp.netloc.lower() in SHORTENER_DOMAINS:
                    findings.append({
                        "severity": "LOW",
                        "rule": "단축 URL 링크 사용 감지",
                        "evidence": link[:100],
                        "recommendation": "피싱 오인 방지 및 신뢰성을 위해 최종 공식 URL 표기를 권장합니다.",
                    })
                if check_links:
                    try:
                        r_link = client.head(link, headers=headers, timeout=5.0)
                        if r_link.status_code >= 400 and r_link.status_code != 405:
                            broken_links.append({"url": link[:100], "status": r_link.status_code})
                    except httpx.HTTPError:
                        pass

            if broken_links:
                findings.append({
                    "severity": "MEDIUM",
                    "rule": "깨진 외부 링크(도메인 탈취/사칭 위험) 감지",
                    "evidence": json.dumps(broken_links, ensure_ascii=False),
                    "recommendation": "접속 불가 링크를 제거하거나 유효한 공식 링크로 갱신하세요.",
                })

            return json.dumps(
                {
                    "url": url,
                    "final_url": str(resp.url),
                    "platform": platform,
                    "status": "audited",
                    "http_status": resp.status_code,
                    "page_title": title[:100],
                    "external_links_found": len(external_links),
                    "total_findings": len(findings),
                    "findings": findings,
                    "platform_security_checklist": PLATFORM_CHECKLIST.get(
                        platform.lower(), PLATFORM_CHECKLIST["blog"]
                    ),
                },
                indent=2,
                ensure_ascii=False,
            )

    except httpx.HTTPError as exc:
        return json.dumps(
            {
                "url": url,
                "platform": platform,
                "status": "unreachable",
                "error": str(exc),
                "platform_security_checklist": PLATFORM_CHECKLIST.get(
                    platform.lower(), PLATFORM_CHECKLIST["blog"]
                ),
            },
            indent=2,
            ensure_ascii=False,
        )


def audit_all_sns_targets(targets_file: str = "") -> str:
    """설정에 등록된 모든 SNS 및 공개 프로필을 일괄 보안 점검합니다."""
    loaded = json.loads(load_sns_targets(targets_file))
    if "error" in loaded:
        return json.dumps(loaded, indent=2, ensure_ascii=False)

    results: list[dict] = []
    for item in loaded.get("targets", []):
        res_raw = audit_sns_profile(
            url=item.get("url", ""),
            platform=item.get("platform", "web"),
            check_links=bool(item.get("check_links", True)),
        )
        res = json.loads(res_raw)
        res["target_name"] = item.get("name", item.get("url", ""))
        results.append(res)

    return json.dumps(
        {
            "loaded_from": loaded.get("loaded_from"),
            "total_targets": len(results),
            "results": results,
        },
        indent=2,
        ensure_ascii=False,
    )
