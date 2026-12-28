"""SNS 및 공개 웹 프로필 안전 점검·개인정보 노출 스캐너."""

import ipaddress
import json
from pathlib import Path
import re
import socket
from time import monotonic

from bs4 import BeautifulSoup
import httpx

from src.config import Config
from src import __version__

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


MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REDIRECTS = 3
MAX_LINKS = 8
MAX_REQUEST_SECONDS = 12


def _read_targets(targets_file: str) -> dict:
    """등록한 파일만 사용하고 예시 파일을 자동으로 읽지 않습니다."""
    path = Path(targets_file or Config.SNS_TARGETS_FILE)
    try:
        if str(path).startswith(("\\\\", "//")):
            raise ValueError
        path = path.resolve()
        roots = (Path(Config.PROJECT_DIR).resolve(), Path(Config.WORKSPACE_ROOT).resolve())
        if path != Path(Config.SNS_TARGETS_FILE).resolve() and (
            path.suffix.lower() != ".json" or not any(path.is_relative_to(root) for root in roots)
        ):
            return {"status": "failed", "error": "SNS 설정 경로가 허용 범위를 벗어났습니다."}
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {"status": "not_configured", "error": "SNS 점검 대상 파일이 없습니다."}
    except (OSError, ValueError, RecursionError):
        return {"status": "failed", "error": "SNS 설정 파일을 읽을 수 없습니다."}
    if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
        return {"status": "failed", "error": "SNS 설정에 targets 배열이 필요합니다."}
    if not data["targets"]:
        return {"status": "not_configured", "error": "등록된 SNS 점검 대상이 없습니다."}
    targets = []
    for item in data["targets"]:
        if not isinstance(item, dict):
            targets.append({})
            continue
        targets.append({key: item[key] for key in ("name", "url", "platform", "check_links")
                        if key in item and isinstance(item[key], (str, bool))})
    return {"loaded_from": str(path), "targets": targets}


def load_sns_targets(targets_file: str = "") -> str:
    """등록된 SNS 점검 대상 목록을 반환합니다."""
    return json.dumps(_read_targets(targets_file), indent=2, ensure_ascii=False)


class _BlockedDestination(ValueError):
    """외부 요청 정책에 따라 검증하지 못한 목적지입니다."""


class _IncompleteResponse(ValueError):
    """공개 프로필 검사를 마칠 수 없는 응답입니다."""


def _resolve_public_url(url: str) -> tuple[httpx.URL, str]:
    """URL과 모든 주소를 검사하고 실제 접속에 사용할 공인 IP를 고정합니다."""
    if not isinstance(url, str) or len(url) > 8192 or "\\" in url:
        raise _BlockedDestination("올바른 공개 프로필 주소가 필요합니다.")
    try:
        parsed = httpx.URL(url)
        host = parsed.raw_host.decode("ascii").rstrip(".")
    except (httpx.InvalidURL, ValueError) as exc:
        raise _BlockedDestination("주소 형식을 확인하세요.") from exc
    if (parsed.scheme not in ("https", "http") or parsed.userinfo or not host
            or parsed.port is not None or "%" in host or host == "localhost"
            or host.endswith((".localhost", ".local"))):
        raise _BlockedDestination("기본 포트의 공개 HTTP/HTTPS 주소만 허용합니다.")
    try:
        port = 443 if parsed.scheme == "https" else 80
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(info[4][0]) for info in records]
    except (OSError, ValueError) as exc:
        raise _BlockedDestination("목적지 공인 주소를 확인할 수 없습니다.") from exc
    if not addresses or any(
        not ip.is_global or ip.is_reserved or ip.is_multicast
        or (ip.version == 6 and (ip.is_site_local or ip.ipv4_mapped is not None))
        for ip in addresses
    ):
        raise _BlockedDestination("공인 주소가 아닌 목적지로의 요청을 차단했습니다.")
    return parsed, str(addresses[0])


def _read_html(response: httpx.Response, deadline: float) -> str:
    """압축 해제를 거치지 않고 헤더 및 실제 수신 바이트를 모두 제한합니다."""
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise _IncompleteResponse("압축된 응답은 자동 검사하지 않습니다.")
    length = response.headers.get("content-length")
    if length and int(length) > MAX_RESPONSE_BYTES:
        raise _IncompleteResponse("프로필 응답 크기 제한을 초과했습니다.")
    body = bytearray()
    for chunk in response.iter_raw():
        if monotonic() >= deadline or len(body) + len(chunk) > MAX_RESPONSE_BYTES:
            raise _IncompleteResponse("프로필 수신 시간 또는 크기 제한을 초과했습니다.")
        body.extend(chunk)
    if not body.strip():
        raise _IncompleteResponse("프로필 본문이 비어 있습니다.")
    return body.decode(response.encoding or "utf-8", errors="replace")


def _request_public(url: str, method: str = "GET") -> tuple[httpx.URL, int, str]:
    """본문과 링크 모두 매 이동마다 같은 정책으로 검사하며 인증 정보는 전달하지 않습니다."""
    deadline = monotonic() + (5 if method == "HEAD" else MAX_REQUEST_SECONDS)
    for _ in range(MAX_REDIRECTS + 1):
        target, address = _resolve_public_url(url)
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise _IncompleteResponse("요청 시간 제한을 초과했습니다.")
        headers = {
            "Host": target.netloc.decode("ascii"),
            "Accept-Encoding": "identity",
            "User-Agent": f"CyberPetrolSecurityAudit/{__version__}",
        }
        # 연결과 쿠키를 다른 호스트에 재사용하지 않고 원래 호스트로 인증서를 검증합니다.
        with httpx.Client(timeout=remaining, trust_env=False, follow_redirects=False) as client:
            with client.stream(
                method, target.copy_with(host=address), headers=headers,
                extensions={"sni_hostname": target.raw_host.decode("ascii")},
            ) as response:
                status = response.status_code
                if response.has_redirect_location:
                    destination = target.join(response.headers["location"])
                    if target.scheme == "https" and destination.scheme == "http":
                        raise _BlockedDestination("HTTPS에서 HTTP로의 이동은 허용하지 않습니다.")
                    url = str(destination)
                    continue
                html = _read_html(response, deadline) if method == "GET" and status == 200 else ""
                return target, status, html
    raise _IncompleteResponse("프로필 주소 이동 횟수 제한을 초과했습니다.")


def _check_external_links(
    soup: BeautifulSoup, final: httpx.URL, findings: list[dict], check_links: bool, limit: int,
) -> dict:
    """외부 링크는 기본적으로 로컬에서만 분류하고 요청 여부와 실패 건수를 구분합니다."""
    links = {}
    for tag in soup.find_all("a", href=True):
        try:
            link = final.join(str(tag["href"]).strip())
        except (ValueError, httpx.InvalidURL):
            continue
        if link.scheme in ("http", "https") and link.host and link.netloc != final.netloc:
            links[str(link)] = link

    checked = 0
    unverified = 0
    selected = list(links.values())[:min(MAX_LINKS, max(0, limit))]
    for link in selected:
        if link.scheme == "http":
            findings.append({
                "severity": "MEDIUM", "rule": "외부 링크에 비암호화 HTTP 사용",
                "evidence": link.host, "recommendation": "HTTPS 링크로 교체하세요.",
            })
        if link.host in SHORTENER_DOMAINS:
            findings.append({
                "severity": "LOW", "rule": "단축 URL 링크 사용 감지",
                "evidence": link.host, "recommendation": "최종 공식 URL 표기를 권장합니다.",
            })
        if check_links is not True:
            continue
        try:
            _, status, _ = _request_public(str(link), "HEAD")
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError):
            unverified += 1
            continue
        if status in (404, 410):
            findings.append({
                "severity": "MEDIUM", "rule": "연결되지 않는 외부 링크",
                "evidence": f"{link.host} (HTTP {status})",
                "recommendation": "링크가 유효한지 확인하세요.",
            })
        elif not 200 <= status < 300:
            unverified += 1
            continue
        checked += 1
    return {
        "external_links_found": len(links),
        "link_checks_enabled": check_links is True,
        "links_checked": checked,
        "links_unverified": unverified,
        "links_skipped": len(links) - checked - unverified,
    }


def audit_sns_profile(
    url: str,
    platform: str = "web",
    check_links: bool = False,
    max_links_to_check: int = MAX_LINKS,
) -> str:
    """공개 프로필을 검사합니다. 외부 링크에 대한 추가 요청은 명시적 선택 시에만 합니다."""
    result = {
        "url": url, "platform": platform,
        "platform_security_checklist": PLATFORM_CHECKLIST.get(platform.lower(), PLATFORM_CHECKLIST["blog"]),
    }
    try:
        final, status, html = _request_public(url)
        result.update(final_url=str(final), http_status=status)
        lower_html = html.lower()
        if status in (401, 403, 429) or any(tok in lower_html for tok in BLOCK_INDICATORS):
            result.update(status="manual_check_required", reason="로그인 또는 보호 장벽으로 수동 확인이 필요합니다.")
        elif status != 200:
            result.update(status="unreachable", error=f"HTTP {status} 응답으로 프로필을 확인하지 못했습니다.")
        else:
            soup = BeautifulSoup(html, "html.parser")
            if soup.find("input", attrs={"type": "password"}):
                result.update(status="manual_check_required", reason="로그인 페이지를 수동 확인하세요.")
            else:
                result.update(_inspect_profile(soup, final, check_links, max_links_to_check))
    except _BlockedDestination as exc:
        result.update(status="blocked", blocked_ssrf=True, error=str(exc))
    except _IncompleteResponse as exc:
        result.update(status="unreachable", error=str(exc))
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, LookupError):
        result.update(status="unreachable", error="공개 프로필을 가져오거나 해석할 수 없습니다.")
    return json.dumps(result, indent=2, ensure_ascii=False)


def _inspect_profile(soup: BeautifulSoup, final: httpx.URL, check_links: bool, limit: int) -> dict:
    """프로필 본문과 외부 링크를 검사하고 허용된 증거만 기록합니다."""
    findings: list[dict] = []
    if final.scheme == "http":
        findings.append({
            "severity": "HIGH", "rule": "프로필 URL에 HTTPS 미적용",
            "evidence": final.host, "recommendation": "HTTPS로 전환하세요.",
        })

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    meta_desc = ""
    meta_tag = soup.find("meta", attrs={"name": "description"})
    if meta_tag and meta_tag.get("content"):
        meta_desc = str(meta_tag["content"])

    visible_text = " ".join(soup.get_text(" ", strip=True).split())
    if not (visible_text or meta_desc or soup.find("a", href=True)):
        return {"status": "manual_check_required", "reason": "공개 프로필 내용이 확인되지 않습니다."}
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

    link_stats = _check_external_links(soup, final, findings, check_links, limit)
    incomplete = bool(
        len(visible_text) > 25000 or link_stats["links_unverified"]
        or (check_links is True and link_stats["links_skipped"])
    )
    return {
        "status": "audited",
        "partial": incomplete,
        "text_truncated": len(visible_text) > 25000,
        "page_title": title[:100],
        "total_findings": len(findings),
        "findings": findings,
        **link_stats,
    }


def audit_all_sns_targets(targets_file: str = "") -> str:
    """설정된 대상마다 점검 결과와 미확인 상태를 분리해 집계합니다."""
    loaded = _read_targets(targets_file)
    if "error" in loaded:
        return json.dumps(loaded, ensure_ascii=False)

    results = []
    for item in loaded["targets"]:
        platform = item.get("platform", "web")
        url = item.get("url")
        if not isinstance(url, str) or not url.strip() or not isinstance(platform, str):
            result = {"status": "invalid_target", "error": "대상 설정 형식을 확인하세요."}
        else:
            result = json.loads(audit_sns_profile(
                url=url, platform=platform, check_links=item.get("check_links") is True,
            ))
        result["target_name"] = item.get("name", url or "설정 오류")
        results.append(result)

    audited = sum(item["status"] == "audited" for item in results)
    manual = sum(item["status"] == "manual_check_required" for item in results)
    failed = len(results) - audited - manual
    if failed == len(results):
        status = "failed"
    elif manual or failed or any(item.get("partial") for item in results):
        status = "partial"
    else:
        status = "complete"
    return json.dumps({
        "status": status,
        "loaded_from": loaded["loaded_from"],
        "total_targets": len(results),
        "audited_targets": audited,
        "manual_targets": manual,
        "failed_targets": failed,
        "results": results,
    }, indent=2, ensure_ascii=False)
