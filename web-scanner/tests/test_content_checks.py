"""전제조건 없는 점검(OW-OR·OW-VC·IL) 테스트."""

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.llm.provider import get_provider
from scanner.llm.planner import classify_endpoint
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.content import InformationLeak, OpenRedirect, VulnerableComponents

# ── oracle ───────────────────────────────────────────

@pytest.mark.parametrize("target, host", [
    ("https://evil.example/", "evil.example"),
    ("//evil.example/x", "evil.example"),
    ("/\\evil.example/", "evil.example"),
    ("https:evil.example", "evil.example"),
    ("/home", "lab.test"),
    ("https://evil.example@lab.test/", "lab.test"),   # @ 앞은 사용자 정보일 뿐
])
def test_redirect_host(target, host):
    assert oracle.redirect_host("http://lab.test/go", target) == host


def test_open_redirect_sources():
    base = "http://lab.test/go"
    assert "Location" in oracle.open_redirect(base, 302, "//evil.example/", "", "evil.example")
    assert "meta" in oracle.open_redirect(
        base, 200, None, '<meta http-equiv="refresh" content="0; url=https://evil.example/">', "evil.example")
    assert "JS" in oracle.open_redirect(base, 200, None, "location.href='https://evil.example/'", "evil.example")
    # 링크로 반사만 된 것은 이동이 아님
    assert oracle.open_redirect(base, 200, None, '<a href="https://evil.example/">x</a>', "evil.example") is None
    assert oracle.open_redirect(base, 302, "/home", "", "evil.example") is None


def test_components_extract_and_match():
    assert oracle.header_components("Apache/2.4.25 (Debian) PHP/7.4.3") == [("apache", "2.4.25"), ("php", "7.4.3")]
    assert oracle.js_components("/js/x.js", "/*! jQuery v1.8.3 jquery.com */") == [("jquery", "1.8.3")]
    assert oracle.js_components("/js/jquery-ui-1.12.1.min.js", "") == [("jquery-ui", "1.12.1")]
    db = {"jquery": [{"min": "1.2.0", "below": "3.5.0", "id": "CVE-X", "note": ""}]}
    assert oracle.vulnerable_versions("jquery", "3.4.1", db)
    assert not oracle.vulnerable_versions("jquery", "3.5.0", db)
    assert not oracle.vulnerable_versions("jquery", "1.1.0", db)


def test_leaked_file_kind():
    assert oracle.leaked_file_kind("/.git/HEAD", 200, b"ref: refs/heads/main\n") == ".git 저장소"
    assert oracle.leaked_file_kind("/.git/HEAD", 200, b"<html>not found</html>") is None   # soft-404
    assert oracle.leaked_file_kind("/.env", 200, b"DB_HOST=x\nDB_PASS=y\n") == ".env 설정 파일"
    assert oracle.leaked_file_kind("/index.php.bak", 200, b"<?php $pw='x';") == "소스 백업 파일"
    assert oracle.leaked_file_kind("/.env", 404, b"DB_HOST=x\nDB_PASS=y\n") is None


def test_sensitive_data_masked():
    # 검증번호가 맞는 가상의 주민번호, Luhn 이 맞는 테스트 카드번호
    hits = oracle.sensitive_data("주민 900101-1234568 카드 4111-1111-1111-1111 <!-- db password: hunter2 -->")
    joined = " ".join(hits)
    assert "900101-1******" in joined and "4111-11**-****-****" in joined
    assert "password" in joined
    assert "1234568" not in joined
    assert oracle.sensitive_data("900101-1234567 4111-1111-1111-1112") == []   # 검증번호 틀림 → 무시


# ── 가짜 서버로 엔진 실행 ──────────────────────────────

def handler(req: httpx.Request) -> httpx.Response:
    path, q = req.url.path, req.url.params
    if path == "/":
        return httpx.Response(200, headers={"server": "Apache/2.4.49 (Unix)", "content-type": "text/html"}, html=(
            '<a href="/go?next=/home">go</a><a href="/safe?next=/home">s</a><a href="/index.php">i</a>'
            '<script src="/js/app.js"></script><script src="https://cdn.example/bootstrap-3.3.7.min.js"></script>'
            "<!-- TODO api_key=abc -->"))
    if path == "/go":                         # 검증 없는 리다이렉트
        return httpx.Response(302, headers={"location": q.get("next", "/")})
    if path == "/safe":                       # 외부면 홈으로
        nxt = q.get("next", "/")
        return httpx.Response(302, headers={"location": nxt if nxt.startswith("/") and not nxt.startswith(("//", "/\\")) else "/"})
    if path == "/js/app.js":
        return httpx.Response(200, text="/*! jQuery v1.8.3 | (c) jQuery Foundation */")
    if path == "/index.php":
        return httpx.Response(200, html="<p>홈 고객 900101-1234568</p>")
    if path == "/index.php.bak":
        return httpx.Response(200, text="<?php $db_pass = 'x'; ?>")
    if path == "/.git/HEAD":
        return httpx.Response(200, html="<h1>Welcome</h1>")   # soft-404 — 노출 아님
    return httpx.Response(404, text="nf")


def run(tmp_path, checks):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    return Engine(checks, Context(client=client, observed=list(client.observed))).run(endpoints, plans)


def test_open_redirect(tmp_path):
    result = run(tmp_path, [OpenRedirect()])
    urls = [f.url for f in result.findings]
    assert any("/go" in u for u in urls)
    assert not any("/safe" in u for u in urls)
    assert result.errors == []      # 외부로 따라가지 않았으니 스코프 차단도 없음


def test_vulnerable_components(tmp_path):
    result = run(tmp_path, [VulnerableComponents()])
    titles = " ".join(f.title for f in result.findings)
    assert "apache 2.4.49" in titles and "CVE-2021-41773" in titles
    assert "jquery 1.8.3" in titles            # 배너
    assert "bootstrap 3.3.7" in titles         # 외부 CDN 은 파일명만
    assert result.errors == []


def test_information_leak(tmp_path):
    result = run(tmp_path, [InformationLeak()])
    titles = " ".join(f.title for f in result.findings)
    ev = " ".join(f.evidence for f in result.findings)
    assert "소스 백업 파일" in titles
    assert ".git" not in titles                # soft-404 무시
    assert "900101-1******" in ev and "1234568" not in ev
    assert "api_key" in ev
