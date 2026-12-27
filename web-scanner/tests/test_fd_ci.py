"""경로 조작(FD) · 코드/명령 인젝션(CI) 점검 테스트. 가짜 서버로.

FD
  /dl    ?file= 값을 그대로 파일 경로로 읽음         -> etc/passwd, win.ini 노출
  /safe  ?file= 에서 ../ 를 지우고 고정 폴더에서만 읽음 -> 안전
CI
  /tpl   ?name= 안의 {{a*b}} 를 계산해서 출력         -> SSTI
  /echo  ?name= 을 그대로 출력                         -> 안전 (식이 그대로 반사)
  /cmd   ?host= 에 sleep 이 있으면 그만큼 지연          -> 시간 지연
  /ping  ?host= 을 그대로 출력 (지연 없음)             -> 안전
"""

import re
import time

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.llm.planner import classify_endpoint
from scanner.llm.provider import get_provider
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.ci import CommandInjection
from scanner.verify.checks.fd import PathTraversal

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


# ── oracle ───────────────────────────────────────────

def test_disclosed_files():
    assert oracle.disclosed_files("<p>정상</p>", f"<pre>{PASSWD}</pre>") == ["리눅스 /etc/passwd"]
    assert oracle.disclosed_files(f"<pre>{PASSWD}</pre>", f"<pre>{PASSWD}</pre>") == []  # 원래부터 있으면 제외


def test_ssti_product():
    assert oracle.ssti_product("<p>결과</p>", "<p>결과 91</p>", 91, "7*13") is True
    assert oracle.ssti_product("<p>결과</p>", "<p>결과 7*13</p>", 91, "7*13") is False  # 식이 그대로 = 반사
    assert oracle.ssti_product("<p>91개 상품</p>", "<p>91개 상품 91</p>", 91, "7*13") is False  # 원래 있던 숫자


@pytest.mark.parametrize("probes, ok", [
    ([(3, 13.2), (6, 16.1)], True),    # 요청 +3초에 응답도 ~+3초 (기준이 느려도 차이로 잡음)
    ([(3, 13.2), (6, 13.4)], False),   # 지연값을 늘려도 거의 그대로 = 주입 아님
    ([(3, 16.0), (6, 13.0)], False),   # 더 요청했는데 더 빠름
])
def test_delay_confirmed(probes, ok):
    assert oracle.delay_confirmed(probes) is ok


# ── 가짜 서버 ──────────────────────────────────────────

INDEX = "".join(f'<a href="/{p}?{q}=x">{p}</a>' for p, q in
                [("dl", "file"), ("safe", "file"), ("tpl", "name"),
                 ("echo", "name"), ("cmd", "host"), ("ping", "host")])


def handler(req: httpx.Request) -> httpx.Response:
    path = req.url.path
    if path == "/":
        return httpx.Response(200, html=INDEX)

    if path in ("/dl", "/safe"):
        f = req.url.params.get("file", "")
        if path == "/safe":
            f = f.replace("../", "").replace("..\\", "")  # 상위 경로 제거
        if "safe" not in path and "etc/passwd" in f:
            return httpx.Response(200, text=PASSWD)
        if "safe" not in path and "win.ini" in f.lower():
            return httpx.Response(200, text=WININI)
        return httpx.Response(200, html="<p>report.pdf 내용</p>")

    if path in ("/tpl", "/echo"):
        name = req.url.params.get("name", "")
        if path == "/tpl":
            name = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), name)
        return httpx.Response(200, html=f"<p>안녕 {name}</p>")

    if path in ("/cmd", "/ping"):
        host = req.url.params.get("host", "")
        if path == "/cmd":
            m = re.search(r"sleep (\d+(?:\.\d+)?)", host)
            if m:
                time.sleep(float(m[1]))
        return httpx.Response(200, html=f"<p>{host} 응답</p>")

    return httpx.Response(404)


def run(tmp_path, checks):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    return Engine(checks, Context(client=client, observed=list(client.observed))).run(endpoints, plans)


def test_path_traversal_found_only_on_vulnerable(tmp_path):
    result = run(tmp_path, [PathTraversal()])
    pages = {f.url.split("?")[0].rsplit("/", 1)[1] for f in result.findings}
    assert pages == {"dl"}
    assert "passwd" in result.findings[0].title
    assert result.errors == []


def test_ssti_found_only_on_evaluating_page(tmp_path):
    result = run(tmp_path, [CommandInjection(delays=(0.3, 0.6))])
    titles = {f.url.split("?")[0].rsplit("/", 1)[1]: f.title for f in result.findings}
    assert "SSTI" in titles.get("tpl", "")
    assert "echo" not in titles                    # 식이 그대로 반사되는 페이지는 아님
    assert "시간 지연" in titles.get("cmd", "")     # sleep 이 실제 지연을 만듦
    assert "ping" not in titles
    assert result.errors == []


# ── CI: 윈도우(ping 기반) 시간 지연 ────────────────────
# /wincmd 는 sleep 에는 반응 안 하고 "ping -n N 127.0.0.1" 일 때만 그만큼 지연한다(윈도우 대상 흉내).

def _windows_cmd_handler(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/":
        return httpx.Response(200, html='<a href="/wincmd?host=x">wincmd</a>')
    if req.url.path == "/wincmd":
        host = req.url.params.get("host", "")
        m = re.search(r"ping -n (\d+) 127\.0\.0\.1", host)
        if m:
            time.sleep(float(m[1]))
        return httpx.Response(200, html=f"<p>{host} 응답</p>")
    return httpx.Response(404)


def test_windows_delay_found_with_integer_delays(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_windows_cmd_handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    result = Engine([CommandInjection(delays=(1, 2))],
                    Context(client=client, observed=list(client.observed))).run(endpoints, plans)

    ci = [f for f in result.findings if f.code == "CI"]
    assert len(ci) == 1
    assert "시간 지연" in ci[0].title and "윈도우" in ci[0].evidence
    assert result.errors == []


def test_windows_delay_skipped_gracefully_with_fractional_delays(tmp_path):
    # ping 은 1초 단위라 분수 지연(테스트 기본값 등)이면 윈도우 단계는 조용히 건너뛴다
    # (리눅스 sleep 단계·이후 LLM 루프엔 영향 없음 — UnsafeRequest 가 run() 전체를 멈추지 않는지 확인)
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_windows_cmd_handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    result = Engine([CommandInjection(delays=(0.3, 0.6))],
                    Context(client=client, observed=list(client.observed))).run(endpoints, plans)
    assert [f for f in result.findings if f.code == "CI"] == []
    assert result.errors == []
