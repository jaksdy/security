"""SSRF(SF) 점검 테스트.

리스너(OobListener)는 진짜로 127.0.0.1 빈 포트에 띄우고,
가짜 서버(MockTransport)가 "서버 쪽 요청"을 흉내 내서 그 리스너에 실제로 접속한다.

  /fetch     ?url= 로 요청해서 받은 내용을 보여 줌         -> 내용 노출형 SSRF
  /preview   ?url= 로 요청하지만 결과는 안 보여 줌          -> 블라인드 SSRF
  /filtered  ?url= 이 http://lab.local 로 '시작'할 때만 요청 -> @ 우회로만 SSRF
  /safe      호스트를 파싱해서 lab.local 일 때만 요청        -> 안전
  /go        ?url= 로 302 리다이렉트만 함 (오픈 리다이렉트)   -> SSRF 아님 (우리 스캐너는 안 따라감)
"""

from urllib.parse import urlsplit

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.llm.planner import classify_endpoint
from scanner.llm.provider import get_provider
from scanner.oob import Hit, OobListener, body_for
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.ssrf import Ssrf, payloads

OWN_UA = ScopedClient.user_agent


# ── 리스너 ────────────────────────────────────────────

def test_listener_records_token_requests():
    oob = OobListener("127.0.0.1:0").start()
    try:
        tok = oob.new_token()
        r = httpx.get(oob.url_for(tok) + "/1", headers={"User-Agent": "PHP"})
        assert r.text == body_for(tok)                       # 토큰별 고정 문자열을 돌려줌
        httpx.get(f"{oob.callback_base}/favicon.ico")          # 토큰 아닌 요청은 기록 안 함
        hits = oob.wait(tok, 1)
        assert [(h.path, h.user_agent) for h in hits] == [(f"/{tok}/1", "PHP")]
        assert oob.wait(oob.new_token(), 0.1) == []           # 안 온 토큰은 빈 목록
    finally:
        oob.stop()


# ── oracle ───────────────────────────────────────────

def hit(ua="PHP"):
    return Hit(token="ws-1", method="GET", path="/ws-1/1", source="172.17.0.2", user_agent=ua)


def test_ssrf_verdict():
    assert oracle.ssrf_verdict([], OWN_UA, "", "wsoob:ws-1") is None
    assert oracle.ssrf_verdict([hit(OWN_UA)], OWN_UA, "", "wsoob:ws-1") is None   # 우리 자신이 접속한 것
    assert "블라인드" in oracle.ssrf_verdict([hit()], OWN_UA, "<p>처리함</p>", "wsoob:ws-1")
    assert "내용 노출형" in oracle.ssrf_verdict([hit()], OWN_UA, "<pre>wsoob:ws-1</pre>", "wsoob:ws-1")


def test_payloads_add_at_bypass_only_for_url_samples():
    assert len(payloads("http://cb:1/ws-a", "img.png")) == 1
    (_, plain), (_, at) = payloads("http://cb:1/ws-a", "http://lab.local/img.png")
    assert plain == "http://cb:1/ws-a/1"
    assert at == "http://lab.local@cb:1/ws-a/2"
    assert urlsplit(at).hostname == "cb"   # 실제 접속 대상은 @ 뒤 호스트


# ── 가짜 서버 + 진짜 리스너 ──────────────────────────────

PAGES = ["fetch", "preview", "filtered", "safe", "go"]
INDEX = "".join(f'<a href="/{p}?url=http://lab.local/img.png">{p}</a>' for p in PAGES)


def server_fetch(url: str) -> str:
    """대상 서버가 '서버 쪽에서' 주소로 요청을 보내는 흉내. 리스너에 실제 HTTP 요청이 간다.
    lab.local 같은 없는 주소는 DNS 조회로 테스트가 느려지지 않게 바로 실패 처리."""
    if urlsplit(url).hostname != "127.0.0.1":
        return "가져오기 실패"
    try:
        return httpx.get(url, headers={"User-Agent": "PHP"}, timeout=2).text
    except httpx.HTTPError:
        return "가져오기 실패"


def handler(req: httpx.Request) -> httpx.Response:
    path = req.url.path
    url = req.url.params.get("url", "")
    if path == "/":
        return httpx.Response(200, html=INDEX)
    if path == "/fetch":
        return httpx.Response(200, html=f"<pre>{server_fetch(url)}</pre>")
    if path == "/preview":
        server_fetch(url)
        return httpx.Response(200, html="<p>처리했습니다</p>")
    if path == "/filtered":
        if not url.startswith("http://lab.local"):
            return httpx.Response(200, html="<p>허용되지 않은 주소</p>")
        return httpx.Response(200, html=f"<pre>{server_fetch(url)}</pre>")
    if path == "/safe":
        p = urlsplit(url)
        if p.hostname != "lab.local" or p.username:
            return httpx.Response(200, html="<p>허용되지 않은 주소</p>")
        return httpx.Response(200, html="<p>lab.local 이미지</p>")
    if path == "/go":
        return httpx.Response(302, headers={"Location": url})
    return httpx.Response(404)


@pytest.fixture
def oob():
    listener = OobListener("127.0.0.1:0").start()
    yield listener
    listener.stop()


def run(tmp_path, oob=None):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
                 "oob:\n  listen: 127.0.0.1:0\n  wait_seconds: 1\n", encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed),
                  available={"oob"} if oob else set(), oob=oob)
    return Engine([Ssrf()], ctx).run(endpoints, plans)


def test_ssrf_found_only_on_fetching_pages(tmp_path, oob):
    result = run(tmp_path, oob)
    found = {urlsplit(f.url).path.strip("/"): f for f in result.findings}
    assert set(found) == {"fetch", "preview", "filtered"}     # safe·go(리다이렉트) 는 아님
    assert "내용 노출형" in found["fetch"].evidence
    assert "블라인드" in found["preview"].evidence
    assert "@ 우회" in found["filtered"].title                # 그대로 넣은 값은 막히고 @ 우회만 통과
    assert result.errors == []


def test_ssrf_skipped_without_oob(tmp_path):
    result = run(tmp_path, None)
    assert result.findings == []
    assert result.skipped == [{"code": "SF", "reason": "전제 조건 없음: oob"}]


def test_oob_config_validation(tmp_path):
    p = tmp_path / "s.yaml"
    base = "targets: [http://lab.test/]\nallowed_hosts: [lab.test]\n"
    p.write_text(base + "oob: {}\n", encoding="utf-8")
    assert load_config(p).oob.listen == "127.0.0.1:8765"      # 빈 oob 항목 = 기본값
    p.write_text(base, encoding="utf-8")
    assert load_config(p).oob is None                         # 항목 없으면 SF 꺼짐
    for bad in ("oob: {listen: 8765}\n", "oob: {callback_url: 'ftp://x'}\n", "oob: {wait: 3}\n"):
        p.write_text(base + bad, encoding="utf-8")
        with pytest.raises(ValueError):
            load_config(p)
