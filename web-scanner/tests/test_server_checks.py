"""응답 기반 점검(DI·EP·AE·WM·OW-CO) 테스트."""

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.server import (
    AdminPageExposed, CorsMisconfig, DirectoryIndexing, ErrorPageLeak, UnsafeMethods,
)

# ── oracle ───────────────────────────────────────────

def test_directory_listing():
    assert oracle.is_directory_listing("<title>Index of /files</title>")
    assert not oracle.is_directory_listing("<title>홈</title>")


def test_error_page_leaks():
    assert "스택 트레이스" in oracle.error_page_leaks("Traceback (most recent call last): ...")
    assert "서버 버전 배너" in oracle.error_page_leaks("<address>Apache/2.4.52 Server</address>")
    assert oracle.error_page_leaks("<h1>404 Not Found</h1>") == []


@pytest.mark.parametrize("acao, acac, vulnerable, serious", [
    ("https://evil.example", "true", True, True),    # 반사 + 자격증명 = 심각
    ("null", "true", True, True),                     # null 허용 + 자격증명
    ("https://evil.example", None, True, False),      # 반사만 (영향 제한)
    ("https://trusted.example", "true", False, False),# 보낸 Origin 과 다름 = 반사 아님
    (None, None, False, False),                        # CORS 헤더 없음
])
def test_cors_issue(acao, acac, vulnerable, serious):
    r = oracle.cors_issue("https://evil.example", acao, acac)
    assert (r is not None) is vulnerable
    if serious:
        assert "자격증명" in r


def test_risky_allow_methods():
    assert oracle.risky_allow_methods("GET, POST, PUT, DELETE, OPTIONS") == ["DELETE", "PUT"]
    assert oracle.risky_allow_methods("GET, POST, HEAD") == []


# ── 가짜 서버로 엔진 실행 ──────────────────────────────

def handler(req: httpx.Request) -> httpx.Response:
    path = req.url.path
    if req.method == "OPTIONS":
        return httpx.Response(200, headers={"allow": "GET, POST, PUT, DELETE, OPTIONS"})
    if req.method == "TRACE":
        return httpx.Response(200, text=f"TRACE {path} HTTP/1.1")
    if path == "/":
        if req.headers.get("origin"):  # CORS: 보낸 Origin 을 그대로 반사 + 자격증명 허용
            return httpx.Response(200, html='<a href="/files/x.txt">f</a><a href="/app/page">p</a>', headers={
                "access-control-allow-origin": req.headers["origin"],
                "access-control-allow-credentials": "true",
            })
        return httpx.Response(200, html='<a href="/files/x.txt">f</a><a href="/app/page">p</a>')
    if path == "/files/":                       # 디렉터리 인덱싱 노출
        return httpx.Response(200, html="<title>Index of /files</title><a href='x.txt'>x.txt</a>")
    if path == "/app/":                          # 안전한 디렉터리
        return httpx.Response(403, text="Forbidden")
    if path == "/admin":                         # 관리자 페이지 노출
        return httpx.Response(200, html='<h1>Admin</h1><input type="password">')
    if path.endswith("/x.txt") or path == "/app/page":
        return httpx.Response(200, html="<p>내용</p>")
    # 그 외(없는 경로) = 에러 페이지에 서버 버전 노출
    return httpx.Response(404, html="<h1>404</h1><address>Apache/2.4.52 (Debian) Server</address>")


def run(tmp_path, checks):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [[] for _ in endpoints]
    return Engine(checks, Context(client=client, observed=list(client.observed))).run(endpoints, plans)


def test_directory_indexing(tmp_path):
    result = run(tmp_path, [DirectoryIndexing()])
    urls = [f.url for f in result.findings]
    assert any("/files/" in u for u in urls)
    assert not any("/app/" in u for u in urls)      # 403 은 노출 아님
    assert result.errors == []


def test_error_page(tmp_path):
    result = run(tmp_path, [ErrorPageLeak()])
    assert len(result.findings) == 1
    assert "서버 버전 배너" in result.findings[0].title


def test_admin_page(tmp_path):
    result = run(tmp_path, [AdminPageExposed()])
    assert any("/admin" in f.url for f in result.findings)


def test_admin_paths_cover_common_platforms():
    # 흔한 10개만 있던 사전을 CMS·DB 관리 도구 경로까지 보강 (TODO.md)
    from scanner.verify.checks.server import ADMIN_PATHS
    assert len(ADMIN_PATHS) >= 30
    assert len(ADMIN_PATHS) == len(set(ADMIN_PATHS))     # 중복 없음
    for must in ("/wp-admin/", "/wp-login.php", "/administrator/index.php",
                 "/phpmyadmin/", "/adminer.php", "/manager/html"):
        assert must in ADMIN_PATHS


def test_unsafe_methods(tmp_path):
    result = run(tmp_path, [UnsafeMethods()])
    titles = " ".join(f.title for f in result.findings)
    assert "PUT" in titles and "DELETE" in titles   # OPTIONS Allow
    assert "TRACE" in titles                          # TRACE 반사


def test_cors(tmp_path):
    result = run(tmp_path, [CorsMisconfig()])
    assert len(result.findings) == 1
    assert "자격증명" in result.findings[0].evidence


def test_admin_catch_all_site_is_not_flagged(tmp_path):
    # SPA 처럼 모든 경로에 같은 로그인 화면을 200 으로 주는 사이트 -> 경로마다 중복 발견이 나오면 안 됨
    spa = '<html><body><div id="app"></div><form><input type="password" name="pw"></form></body></html>'

    def catch_all(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, html=spa)

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(catch_all))
    endpoints = Crawler(client).crawl()
    result = Engine([AdminPageExposed()], Context(client=client, observed=list(client.observed))).run(
        endpoints, [[] for _ in endpoints])
    assert result.findings == []
    assert result.errors == []


def test_admin_signal_found_beyond_long_header(tmp_path):
    # 머리말·메뉴가 길어 '관리자' 글자가 원문 2000자 뒤에 나오는 회원 관리 화면도 잡는다 (JW SHOP 실측)
    nav = "".join(f'<a href="/c{i}">카테고리{i}</a>' for i in range(100))   # 2000자 넘는 머리말
    home = f"<html><body>{nav}" + "".join(f"<div>상품 {i} 특가 {i}000원</div>" for i in range(40)) + "</body></html>"
    rows = "".join(f"<tr><td>user{i}</td><td>u{i}@example.com</td><td>USER</td></tr>" for i in range(20))
    admin = f"<html><body>{nav}<h2>관리자 · 회원 관리</h2><table>{rows}</table></body></html>"
    assert admin.index("관리자") > 2000

    def h(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html=home)
        if req.url.path == "/admin/":
            return httpx.Response(200, html=admin)
        return httpx.Response(404)

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    client = ScopedClient(load_config(p), transport=httpx.MockTransport(h))
    endpoints = Crawler(client).crawl()
    result = Engine([AdminPageExposed()], Context(client=client, observed=list(client.observed))).run(
        endpoints, [[] for _ in endpoints])
    assert [f.url for f in result.findings] == ["http://lab.test/admin/"]
