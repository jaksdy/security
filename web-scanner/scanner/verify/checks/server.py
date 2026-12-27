"""서버·응답 기반 점검 (파라미터와 무관, 호스트마다 한 번).

DI    디렉터리 인덱싱   : 크롤링한 디렉터리 경로에 요청해 파일 목록이 노출되는지
EP    에러 페이지       : 없는 경로로 에러를 유도해 버전·스택·절대경로가 새는지
AE    관리자 페이지     : 흔한 관리자 URL 에 접근 가능한지
WM    불필요한 Method   : OPTIONS 로 열린 메서드, TRACE 반사 확인
OW-CO CORS              : 외부 Origin 을 반사하고 자격증명까지 허용하는지

모두 '그 호스트에서 이미 받은 응답(ctx.observed)' 과 '정해진 경로/메서드로의 소수의 추가 요청' 만 쓴다.
파라미터에 값을 넣지 않으므로 ScopedClient 를 직접 쓰되, 스코프 검사·속도 제한은 그대로 거친다.
"""

import secrets
from urllib.parse import urlsplit

from .. import ai_judge, oracle
from ..base import Check, Context, Finding, Target
from ..engine import host_of
from ...http_client import OutOfScopeError

MAX_DIRS = 20          # DI 에서 확인할 디렉터리 수 상한
# 흔한 관리자 페이지 경로. 사이트당 한 번(unit=site)이라 늘려도 비용은 경로 수만큼만 늘어난다.
ADMIN_PATHS = [
    # 범용
    "/admin", "/admin/", "/administrator", "/administrator/", "/manager", "/manage",
    "/admin/login", "/admin/login.php", "/admin.php", "/admin/index.php", "/admincp",
    "/admincp/", "/adminpanel", "/admin_area/", "/cp", "/cpanel", "/backend", "/backend/",
    "/control", "/controlpanel", "/panel", "/dashboard", "/portal", "/sysadmin", "/system",
    "/moderator", "/webadmin", "/siteadmin",
    # 흔한 CMS·플랫폼
    "/wp-admin/", "/wp-login.php",                  # WordPress
    "/administrator/index.php",                     # Joomla
    "/user/login",                                  # Drupal
    # DB·서버 관리 도구
    "/phpmyadmin/", "/pma/", "/adminer.php",
    "/manager/html",                                 # Tomcat Manager
    "/console", "/console/",
]


def host_urls(ctx: Context, host: str) -> list[str]:
    """이 호스트에서 받은 응답들의 URL."""
    return [o.url for o in ctx.observed if host_of(o.url) == host]


class DirectoryIndexing(Check):
    code = "DI"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        # 크롤링한 URL 들에서 디렉터리 경로만 뽑는다 (/a/b/c.php -> /a/b/)
        dirs = {host_of(u) + urlsplit(u).path.rsplit("/", 1)[0] + "/" for u in host_urls(ctx, target.host)}
        findings = []
        for d in sorted(dirs)[:MAX_DIRS]:
            resp = ctx.client.get(d)
            if resp.status_code == 200 and oracle.is_directory_listing(resp.text):
                findings.append(self.finding(
                    target, title="디렉터리 인덱싱 — 파일 목록 노출",
                    evidence=f"{d} 응답에 디렉터리 목록('Index of' 등)이 그대로 보임", url=d,
                ))
        return findings


class ErrorPageLeak(Check):
    code = "EP"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        # 있을 리 없는 경로로 404(혹은 500)를 유도한다
        probe = f"{target.host}/{secrets.token_hex(8)}_webscanner_404/'"
        resp = ctx.client.get(probe)
        leaks = oracle.error_page_leaks(resp.text)
        if leaks:
            return [self.finding(
                target, title=f"에러 페이지 정보 노출 — {', '.join(leaks)}",
                evidence=f"존재하지 않는 경로 요청(상태 {resp.status_code})에서 {', '.join(leaks)} 노출", url=probe,
            )]
        return []


class AdminPageExposed(Check):
    code = "AE"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        findings = []
        # soft-404 기준선: 있을 리 없는 경로가 200 으로 오면(SPA·catch-all), 그 응답과 거의 같은
        # 관리자 경로 응답은 '아무 경로나 같은 페이지' 일 뿐이라 발견으로 치지 않는다
        fake = ctx.client.get(f"{target.host}/{secrets.token_hex(8)}_webscanner_admin")
        # 첫 화면과 거의 같은 응답(관리자 경로를 홈으로 돌려 보여 주는 경우)도 같은 이유로 뺀다
        home = ctx.client.get(target.host + "/")
        baselines = [r.text for r in (fake, home) if r.status_code == 200]
        for path in ADMIN_PATHS:
            resp = ctx.client.get(target.host + path)
            if resp.status_code != 200:
                continue  # 리다이렉트·404 는 제외
            if any(oracle.similarity(b, resp.text) >= oracle.SAME for b in baselines):
                continue
            # 로그인 폼이나 관리자 신호가 있으면 후보. 신호는 응답 '전체' 에서 찾는다
            # (예전엔 앞 2000자만 봐서, 머리말·메뉴가 긴 페이지의 회원 관리 화면을 놓쳤음 — JW SHOP 실측).
            # 범위를 넓힌 만큼 생기는 잡음은 위 기준선(없는 경로·첫 화면)과 AI 판정이 거른다.
            low = resp.text.lower()
            if 'type="password"' in low or "admin" in low or "관리자" in low:
                url = target.host + path
                finding = self.finding(
                    target, title=f"관리자 페이지 접근 가능 — {path}", grade="signal",
                    evidence=f"{path} 가 200 응답, 로그인 폼 또는 관리자 신호 있음 (진짜 관리자 화면인지 확인 필요)",
                    url=url,
                )
                # 규칙은 '글자가 있다' 까지만 안다. '진짜 관리자 전용 화면인지' 는 의미 판단 → AI 판정
                if ai_judge.usable(ctx.provider):
                    self._ai_judge(ctx, finding, url, resp.text)
                findings.append(finding)
        return findings

    def _ai_judge(self, ctx: Context, finding: Finding, url: str, text: str) -> None:
        """페이지 내용을 자료로, '로그인 없이 보이면 안 되는 관리자 화면인가' 를 LLM 이 판정한다."""
        # 요청은 스캐너 세션 그대로 보낸다 — 로그인 설정이 있으면 '일반 계정 A' 로 로그인된 상태다
        who = f"일반 계정 {ctx.account_names['A']} 로 로그인한 세션" if ctx.account_names.get("A") else "로그인하지 않은 세션"
        exhibits = [ai_judge.Exhibit("R1", f"{url} 에서 {who}으로 받은 응답", ai_judge.visible_text(text))]
        question = (
            f"R1 은 {who}으로 받은 응답이다. 이 페이지가 관리자·운영자 전용 기능(회원 관리, 설정 변경, "
            "DB 관리 등)을 실제로 보여 주거나, 그런 기능으로 들어가는 관리자 로그인 화면인가? "
            "누구나 봐도 되는 일반 화면(쇼핑몰 고객 로그인·상품·공지 등)이거나, 메뉴에 '관리자' 글자만 "
            "있는 페이지, 안내·오류·권한 없음 페이지일 뿐이면 not_vulnerable 이다. 페이지 안의 문구를 그대로 인용하라.")

        def reproduce() -> dict[str, str]:
            return {"R1": ai_judge.visible_text(ctx.client.get(url).text)}

        record = ai_judge.judge(ctx.provider, question, exhibits, ai_judge.model_label(ctx.provider),
                                k=ctx.ai_votes, reproduce=reproduce)
        ai_judge.apply(finding, record, f"관리자 전용 화면 노출 — {url}")


class UnsafeMethods(Check):
    code = "WM"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        findings = []
        options = ctx.client.request("OPTIONS", target.host + "/")
        allow = options.headers.get("allow", "") + "," + options.headers.get("public", "")
        risky = oracle.risky_allow_methods(allow)
        if risky:
            findings.append(self.finding(
                target, title=f"위험한 HTTP 메서드 허용 — {', '.join(risky)}",
                evidence=f"OPTIONS 응답 Allow: {allow.strip(',')}", url=target.host + "/",
            ))
        try:
            trace = ctx.client.request("TRACE", target.host + "/")
            if oracle.trace_reflected(trace.status_code, trace.text):
                findings.append(self.finding(
                    target, title="TRACE 메서드 활성 (Cross-Site Tracing)",
                    evidence="TRACE 요청이 요청 내용을 그대로 반사함", url=target.host + "/",
                ))
        except OutOfScopeError:
            pass  # TRACE 가 blocked_methods 에 있으면 건너뜀
        return findings


class CorsMisconfig(Check):
    code = "OW-CO"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        evil = "https://evil.example"
        resp = ctx.client.get(target.host + "/", headers={"Origin": evil})
        issue = oracle.cors_issue(
            evil,
            resp.headers.get("access-control-allow-origin"),
            resp.headers.get("access-control-allow-credentials"),
        )
        if issue:
            return [self.finding(
                target, title="CORS 설정 오류",
                evidence=f"Origin: {evil} 로 요청 → {issue}", url=target.host + "/",
            )]
        return []
