"""헤더로 판단하는 점검들: OW-SH(보안 헤더), OW-CK(쿠키 속성), SN(평문 전송).

셋 다 추가 요청 없이 크롤링 때 받은 응답(ctx.observed)이나 폼 정보만 본다.
→ 대상 서버에 부담이 없고, 검증 엔진 틀을 시험하기 좋은 첫 점검.
"""

from urllib.parse import urlsplit

import httpx

from ..base import Check, Context, Finding, Target
from ..engine import host_of
from .. import oracle


def html_pages(ctx: Context, host: str):
    """이 호스트에서 받은 정상(200) HTML 응답만. 리다이렉트·에러 응답의 헤더는 판단에서 뺀다."""
    return [
        o for o in ctx.observed
        if host_of(o.url) == host and o.status == 200 and "text/html" in o.headers.get("content-type", "")
    ]


class SecurityHeaders(Check):
    code = "OW-SH"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        pages = html_pages(ctx, target.host)
        is_https = target.host.startswith("https://")

        # 문제 문장 -> 그 문제가 있던 페이지 목록
        seen: dict[str, list[str]] = {}
        for page in pages:
            for issue in oracle.security_header_issues(page.headers, is_https):
                seen.setdefault(issue, []).append(page.url)

        return [
            self.finding(
                target,
                title=issue,
                evidence=f"HTML 응답 {len(pages)}개 중 {len(urls)}개에서 확인. 예: {urls[0]}",
                url=urls[0],
            )
            for issue, urls in seen.items()
        ]


class CookieFlags(Check):
    code = "OW-CK"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        is_https = target.host.startswith("https://")

        # 같은 쿠키가 여러 번 내려와도 처음 본 것 하나로 판단 (같은 결과가 반복 보고되지 않게)
        first: dict[str, tuple[str, str]] = {}  # 쿠키 이름 -> (원본 Set-Cookie, 받은 URL)
        for o in ctx.observed:
            if host_of(o.url) != target.host:
                continue
            for raw in o.set_cookies:
                name, _ = oracle.parse_set_cookie(raw)
                first.setdefault(name, (raw, o.url))

        findings = []
        for name, (raw, url) in first.items():
            issues = oracle.cookie_flag_issues(raw, is_https)
            if issues:
                findings.append(self.finding(
                    target,
                    title=f"세션 쿠키 {name}: {', '.join(issues)}",
                    evidence=f"Set-Cookie: {raw}",
                    url=url,
                ))
        return findings


class PlaintextCredential(Check):
    code = "SN"
    proof_kind = "observed"
    unit = "endpoint"

    def applies(self, target: Target) -> bool:
        # 비밀번호 칸이 있는 폼만 대상
        return any(p.input_type == "password" for p in target.endpoint.params)

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        ep = target.endpoint
        findings = []

        issue = oracle.plaintext_credential_issue(ep.url, [p.input_type for p in ep.params])
        if issue:
            findings.append(self.finding(target, title="비밀번호 평문 전송", evidence=f"{issue} (발견 위치: {ep.found_on})"))

        # GET 폼이면 비밀번호가 URL 에 실려 서버 로그·브라우저 기록·Referer 에 남는다
        if ep.method == "GET":
            findings.append(self.finding(
                target,
                title="비밀번호가 URL 쿼리로 전송",
                evidence=f"비밀번호 칸이 있는 폼의 method 가 GET (발견 위치: {ep.found_on})",
            ))

        # 폼 자체는 HTTPS 지만, 같은 주소를 http:// 로 접속해도 받아 주는지 확인
        # (HTTPS 로 강제 리다이렉트하지 않으면, 공격자가 링크를 http:// 로 바꿔 평문으로 유도할 수 있음)
        # - 포트가 명시된 주소(https://host:8443)는 http 포트를 알 수 없어 건너뛴다
        #   (같은 포트로 평문을 보내면 400 이 와서 오탐이 됨)
        # - http 연결 자체가 안 되면(80 닫힘) 평문 접속이 불가능한 것이니 문제 아님 — 조용히 넘어가고,
        #   위에서 이미 찾은 발견도 그대로 남긴다
        if ep.url.lower().startswith("https://") and urlsplit(ep.url).port is None:
            http_url = "http://" + ep.url[len("https://"):]
            try:
                resp = ctx.client.get(http_url)
            except httpx.HTTPError:
                return findings
            if not oracle.https_redirect_enforced(resp):
                findings.append(self.finding(
                    target,
                    title="HTTPS 강제 안 됨 (HTTP 접속 시 리다이렉트되지 않음)",
                    evidence=(f"{http_url} 로 접속했지만 HTTPS 로 리다이렉트되지 않음 "
                              f"(상태 {resp.status_code}) — 공격자가 이 로그인 폼을 평문 HTTP 로 유도할 수 있음"),
                    url=http_url,
                    proof_kind="response",
                ))
        return findings
