"""전제조건 없는 점검 3종 (탐지만).

OW-OR 오픈 리다이렉트 : url 타입 파라미터에 외부 도메인을 넣고, 실제로 그쪽으로 이동시키는지
OW-VC 취약 컴포넌트   : 응답 헤더·JS 파일에서 버전을 뽑아 checks/components.yaml 과 비교
IL    정보 누출       : 백업·설정 파일 노출, 본문의 주민번호·카드번호, 민감 키워드가 든 HTML 주석

OW-OR 은 '보내기만' 하고 리다이렉트를 따라가지 않는다 (evil.example 은 스코프 밖이라 따라가면 안 됨).
OW-VC·IL 은 이미 크롤링한 페이지를 상한(MAX_PAGES) 안에서 다시 받아 본문을 본다.
"""

from pathlib import Path
from urllib.parse import urljoin, urlsplit

import yaml

from .. import ai_judge, oracle
from ..base import Check, Context, Finding, Target
from ..engine import host_of
from ..request import send
from ...http_client import OutOfScopeError

EVIL = "evil.example"          # 예약 도메인 (RFC 2606) — 실제 누구의 서버도 아님
MAX_PAGES = 15                 # 본문을 다시 받아 볼 페이지 수 상한
MAX_JS = 15                    # 버전 확인할 JS 파일 수 상한
COMPONENTS_FILE = Path(__file__).resolve().parents[3] / "checks" / "components.yaml"


def html_pages(ctx: Context, host: str) -> list[str]:
    """이 호스트에서 크롤링 때 200 으로 받은 HTML 페이지 URL (중복 제거, 상한)."""
    urls = []
    for o in ctx.observed:
        if (host_of(o.url) == host and o.method == "GET" and o.status == 200
                and "html" in o.headers.get("content-type", "html") and o.url not in urls):
            urls.append(o.url)
    return urls[:MAX_PAGES] or [host + "/"]


# ── OW-OR ─────────────────────────────────────────────

class OpenRedirect(Check):
    code = "OW-OR"
    proof_kind = "response"
    unit = "param"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        own = urlsplit(target.endpoint.url).hostname or ""
        payloads = [
            f"https://{EVIL}/",
            f"//{EVIL}/",
            f"/\\{EVIL}/",                 # 역슬래시: 브라우저는 //evil.example 로 해석
            f"https:{EVIL}",               # // 없는 스킴
            f"https://{own}.{EVIL}/",      # '우리 도메인이 들어 있나'만 보는 필터 우회
        ]
        if target.param.sample_value:      # '원래 값이 들어 있나'만 보는 필터 우회 (DVWA high: info.php 포함 여부)
            payloads.append(f"https://{EVIL}/?{target.param.sample_value}")
        for p in payloads:
            resp = send(ctx, target.endpoint, {target.param.name: p}, follow=False)
            where = oracle.open_redirect(str(resp.url), resp.status_code,
                                         resp.headers.get("location"), resp.text, EVIL)
            if where:
                return [self.finding(
                    target, title="오픈 리다이렉트 — 외부 도메인으로 이동",
                    evidence=f"보낸 값: {p}\n{where} (상태 {resp.status_code})", url=str(resp.url),
                )]
        return []


# ── OW-VC ─────────────────────────────────────────────

class VulnerableComponents(Check):
    code = "OW-VC"
    proof_kind = "observed"
    unit = "site"

    def __init__(self, db: dict | None = None):
        super().__init__()
        self.db = db if db is not None else yaml.safe_load(COMPONENTS_FILE.read_text(encoding="utf-8"))

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        found: dict[tuple[str, str], str] = {}   # (제품, 버전) -> 어디서 봤는지

        # 1) 크롤링 때 받은 응답 헤더 (추가 요청 없음)
        for o in ctx.observed:
            if host_of(o.url) != target.host:
                continue
            for h in ("server", "x-powered-by"):
                for comp in oracle.header_components(o.headers.get(h, "")):
                    found.setdefault(comp, f"{h} 헤더")

        # 2) 페이지의 <script src> → JS 파일 앞부분 배너·파일명
        scripts: list[str] = []
        for page in html_pages(ctx, target.host):
            for src in oracle.script_srcs(ctx.client.get(page).text):
                u = urljoin(page, src)
                if u not in scripts:
                    scripts.append(u)
        for u in scripts[:MAX_JS]:
            head = ""
            if host_of(u) == target.host:          # 외부 CDN 은 요청하지 않고 파일명만 본다
                try:
                    r = ctx.client.get(u)
                    head = r.text[:3000] if r.status_code == 200 else ""
                except OutOfScopeError:
                    pass
            for comp in oracle.js_components(u, head):
                found.setdefault(comp, u)

        findings = []
        for (product, version), where in sorted(found.items()):
            for rule in oracle.vulnerable_versions(product, version, self.db):
                findings.append(self.finding(
                    target, title=f"취약 컴포넌트 — {product} {version} ({rule['id']})",
                    evidence=f"{where} 에서 {product} {version} 확인 → {rule['id']}: {rule['note']}",
                    url=where if where.startswith("http") else target.host + "/",
                ))
        return findings


# ── IL ────────────────────────────────────────────────

FIXED_PATHS = [
    "/.git/HEAD", "/.env", "/.DS_Store", "/backup.zip", "/backup.tar.gz", "/www.zip",
    "/db.sql", "/dump.sql", "/phpinfo.php", "/info.php", "/server-status",
]
BACKUP_SUFFIXES = [".bak", ".old", "~", ".orig"]
MAX_BACKUP_BASES = 10


class InformationLeak(Check):
    code = "IL"
    proof_kind = "content"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        findings = []

        # 1) 노출 파일: 정해진 경로 + 크롤링한 스크립트 파일의 백업본 (index.php -> index.php.bak)
        bases = []
        for o in ctx.observed:
            path = urlsplit(o.url).path
            if host_of(o.url) == target.host and path.endswith((".php", ".jsp", ".asp", ".aspx")) \
                    and path not in bases:
                bases.append(path)
        probes = FIXED_PATHS + [b + s for b in bases[:MAX_BACKUP_BASES] for s in BACKUP_SUFFIXES]
        for path in probes:
            resp = ctx.client.get(target.host + path)
            kind = oracle.leaked_file_kind(path, resp.status_code, resp.content)
            if kind:
                findings.append(self.finding(
                    target, title=f"정보 누출 — {kind} 노출",
                    evidence=f"{path} 가 200 응답이고 {kind} 고유 내용이 확인됨", url=target.host + path,
                ))

        # 2) 본문의 개인정보·민감 주석 (원본은 남기지 않고 가린 값만)
        #    정규식은 '패턴'만 본다. 전화번호 모양의 주문번호 같은 오탐이 있을 수 있어 신호로 두고,
        #    '진짜 개인정보/비밀인가' 는 의미 판단 → AI 판정(가능하면). LLM 에도 가린 값만 보낸다.
        for page in html_pages(ctx, target.host):
            hits = oracle.sensitive_data(ctx.client.get(page).text)
            if hits:
                finding = self.finding(
                    target, title=f"정보 누출 — 응답 본문 ({len(hits)}건)", grade="signal",
                    evidence="\n".join(hits[:5]) + "\n(실제 개인정보·비밀인지 확인 필요)",
                    url=page,
                )
                if ai_judge.usable(ctx.provider):
                    self._ai_judge(ctx, finding, page, hits)
                findings.append(finding)
        return findings

    def _ai_judge(self, ctx: Context, finding: Finding, page: str, hits: list[str]) -> None:
        """가려진 값 목록만 자료로, '진짜 개인정보·비밀 유출인가' 를 LLM 이 판정한다 (원본 글자는 절대 안 보냄)."""
        exhibits = [ai_judge.Exhibit("R1", f"{page} 본문에서 찾은, 이미 가려진 항목들", "\n".join(hits))]
        question = (
            "R1 의 항목들이 실제 사용자의 개인정보나 내부 비밀이 노출된 것인가? "
            "형식(숫자 배열·주석 안의 단어)만 비슷할 뿐 테스트용 더미값·연습용 샘플 데이터로 보이면, "
            "또는 공개돼도 무방한 내용이면 not_vulnerable 이다.")

        def reproduce() -> dict[str, str]:
            return {"R1": "\n".join(oracle.sensitive_data(ctx.client.get(page).text))}

        record = ai_judge.judge(ctx.provider, question, exhibits, ai_judge.model_label(ctx.provider),
                                k=ctx.ai_votes, reproduce=reproduce)
        ai_judge.apply(finding, record, f"정보 누출 — 개인정보·비밀 노출 확인됨 ({page})")
