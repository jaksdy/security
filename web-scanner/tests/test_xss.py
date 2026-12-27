"""반사형 XSS 점검 테스트.

가짜 서버의 페이지마다 반사 방식이 다르다.
  /echo   본문에 그대로 출력                    -> 취약 (HTML 본문)
  /safe   본문에 HTML 이스케이프해서 출력        -> 안전
  /attr   value="..." 안에 < > 만 이스케이프     -> 취약 (" 로 속성 탈출 가능)
  /sq     value='...' 안에 ' 만 이스케이프       -> 안전 (" 가 살아 있어도 ' 속성은 못 빠져나옴)
  /json   JSON 으로 그대로 출력                  -> 안전 (HTML 이 아님)
  /board  POST 게시판 폼                        -> submit_forms: false 면 보내지 않음
"""

import html as htmllib

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.llm.planner import classify_endpoint
from scanner.llm.provider import get_provider
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.xss import ReflectedXSS

# ── oracle: 반사 위치 판별 ─────────────────────────────

M = "wsxdeadbeef"


@pytest.mark.parametrize("page, context, vulnerable", [
    (f"<p>{M}\"'<>{M}</p>", "html", True),
    (f"<p>{M}&quot;&#39;&lt;&gt;{M}</p>", "html", False),
    (f'<input value="{M}"\'&lt;&gt;{M}">', "attr_dq", True),
    (f"<input value='{M}\"&#39;<>{M}'>", "attr_sq", False),
    (f"<input value={M}\"'<>{M}>", "attr_uq", True),
    (f"<textarea>{M}\"'<>{M}</textarea>", "rcdata", True),
    (f"<script>var a = 1; // {M}\"'<>{M}</script>", "script", True),
    (f"<!-- {M}\"'<>{M} -->", "comment", False),
    (f"<p>{M}{M}</p>", "html", False),  # 특수문자가 전부 제거됨
])
def test_xss_reflections(page, context, vulnerable):
    [r] = oracle.xss_reflections(page, M)
    assert r["context"] == context
    assert r["vulnerable"] is vulnerable


def test_closed_script_is_html_again():
    page = f"<script>x=1</script><p>{M}<>{M}</p>"
    assert oracle.xss_reflections(page, M)[0]["context"] == "html"


# ── 엔진으로 실행 ──────────────────────────────────────

INDEX = """
<a href="/echo?q=a">1</a> <a href="/safe?q=a">2</a> <a href="/attr?q=a">3</a>
<a href="/sq?q=a">4</a> <a href="/json?q=a">5</a>
<form action="/board" method="post"><textarea name="comment"></textarea>
<input type="submit" name="btnSign" value="Sign"></form>
"""


class FakeSite:
    def __init__(self):
        self.posts: list[str] = []  # 게시판에 실제로 등록된 글 (POST 가 갔는지 확인용)

    def handler(self, req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("q", "")
        path = req.url.path
        if path == "/":
            # 저장된 글을 이스케이프 없이 출력 -> Stored XSS
            return httpx.Response(200, html=INDEX + "".join(f"<p>{c}</p>" for c in self.posts))
        if path == "/echo":
            return httpx.Response(200, html=f"<p>검색어: {q}</p>")
        if path == "/safe":
            return httpx.Response(200, html=f"<p>검색어: {htmllib.escape(q)}</p>")
        if path == "/attr":
            return httpx.Response(200, html=f'<input value="{q.replace("<", "&lt;").replace(">", "&gt;")}">')
        if path == "/sq":
            return httpx.Response(200, html=f"<input value='{q.replace(chr(39), '&#39;')}'>")
        if path == "/json":
            return httpx.Response(200, json={"q": q})
        if path == "/board" and req.method == "POST":
            form = dict(httpx.QueryParams(req.content.decode()))
            if "btnSign" not in form:  # DVWA 처럼 버튼 값이 없으면 처리하지 않음
                return httpx.Response(200, html="<p>무시됨</p>")
            self.posts.append(form["comment"])
            return httpx.Response(200, html="<p>등록됨</p>")
        return httpx.Response(404)


def run_xss(tmp_path, submit_forms=False, browser=None):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
        f"submit_forms: {'true' if submit_forms else 'false'}\n",
        encoding="utf-8",
    )
    cfg = load_config(p)
    site = FakeSite()
    client = ScopedClient(cfg, transport=httpx.MockTransport(site.handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    result = Engine([ReflectedXSS()], Context(client=client, observed=list(client.observed), browser=browser)).run(endpoints, plans)
    return result, site


def test_reflected_xss_found_only_where_exploitable(tmp_path):
    result, _ = run_xss(tmp_path)
    vulnerable_paths = sorted(f.url.split("?")[0].rsplit("/", 1)[1] for f in result.findings)
    assert vulnerable_paths == ["attr", "echo"]
    assert all(f.title.startswith("Reflected") for f in result.findings)
    assert all(f.param == "q" for f in result.findings)
    assert result.errors == []


def test_two_stage_markup_injection_is_signal(tmp_path):
    result, _ = run_xss(tmp_path)
    echo = next(f for f in result.findings if "/echo" in f.url)
    attr = next(f for f in result.findings if "/attr" in f.url)
    # /echo: 마커 태그가 요소로 파싱됨 → 마크업 주입. 하지만 실행 증명이 아니므로 신호 (v2, 브라우저 확인은 3단계)
    assert echo.grade == "signal" and "마크업 주입" in echo.evidence
    # /attr: < > 는 이스케이프돼 태그 주입 불가(" 만 생존) → 신호, 마크업 주입 근거 없음
    assert attr.grade == "signal" and "파싱되지 않음" in attr.evidence and "마크업 주입" not in attr.evidence


def test_post_form_not_sent_by_default(tmp_path):
    result, site = run_xss(tmp_path)
    assert site.posts == []  # 게시판에 아무것도 등록되지 않아야 함
    assert any("submit_forms" in s["reason"] for s in result.skipped)


def test_post_form_sent_with_button_and_stored_xss_found(tmp_path):
    result, site = run_xss(tmp_path, submit_forms=True)
    # 1단계(특수문자 프로브) + 2단계(마커 태그) 두 번 등록됨, 둘 다 버튼 값과 함께 처리됨
    assert len(site.posts) == 2 and all("wsx" in p for p in site.posts)
    stored = [f for f in result.findings if f.title.startswith("Stored")]
    assert len(stored) == 1 and stored[0].param == "comment"
    assert "저장 확인" in stored[0].evidence
    # 저장된 마커 태그가 다시 열어도 요소로 파싱됨 → 저장형 마크업 주입 (신호)
    assert stored[0].grade == "signal" and "마크업 주입" in stored[0].evidence


def test_evidence_shows_payload_and_context(tmp_path):
    result, _ = run_xss(tmp_path)
    attr = next(f for f in result.findings if "/attr" in f.url)
    assert "속성값" in attr.title
    assert "보낸 값: wsx" in attr.evidence and '"' in attr.evidence


def test_crawler_keeps_button_separately():
    from bs4 import BeautifulSoup
    from scanner.crawler import endpoints_from_forms
    page = '<form method="post"><input name="a"><input type="submit" name="go" value="Go">'            '<button name="other">x</button></form>'
    [ep] = endpoints_from_forms(BeautifulSoup(page, "html.parser"), "http://lab.test/")
    assert [p.name for p in ep.params] == ["a"]  # 버튼은 점검 대상 아님
    assert ep.buttons == {"go": "Go"}            # 첫 submit 버튼만 (브라우저도 누른 것 하나만 보냄)
