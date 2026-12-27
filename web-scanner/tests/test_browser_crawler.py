"""브라우저 크롤러(SPA 지원) 테스트.

진짜 Chromium 이 필요해서 로컬 HTTP 서버(127.0.0.1, 임의 포트)를 스레드로 띄워 쓴다.
Playwright·Chromium 이 없는 PC 에서는 브라우저가 필요한 테스트만 건너뛴다.

핵심 보증
  - SPA 가 JS 로 부르는 API(fetch)와 해시 경로 화면을 엔드포인트로 찾는다 (정적 크롤러는 못 찾음)
  - GET 외 요청(POST)은 서버에 실제로 도달하지 않는다 — 기록만 한다
  - 스코프 밖 호스트·위험 키워드 URL 은 브라우저도 요청하지 못한다
"""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from scanner.browser_crawler import BrowserCrawler, page_key, start_playwright
from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient


# ── 서버 도우미 ───────────────────────────────────────

def _serve(handler_fn):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self):
            status, ctype, body = handler_fn(self)
            data = body.encode()
            self.send_response(status)
            if ctype.startswith("redirect:"):
                self.send_header("Location", ctype[len("redirect:"):])
                ctype = "text/plain"
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _do

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture(scope="module")
def chromium():
    started = start_playwright()
    if started is None:
        pytest.skip("Playwright/Chromium 없음")
    pw, browser = started
    yield browser
    browser.close()
    pw.stop()


def _client(tmp_path, port: int, extra: str = "") -> ScopedClient:
    p = tmp_path / "scope.yaml"
    p.write_text(f"targets: ['http://127.0.0.1:{port}/']\nallowed_hosts: ['127.0.0.1:{port}']\n"
                 f"max_requests_per_second: 1000\nbrowser_crawl: true\n{extra}", encoding="utf-8")
    return ScopedClient(load_config(p))


# ── 브라우저 없이 되는 것 ─────────────────────────────

def test_page_key_keeps_hash_routes_only():
    assert page_key("http://a/#/login") != page_key("http://a/#/about")
    assert page_key("http://a/page#top") == page_key("http://a/page")


def test_config_browser_crawl_must_be_bool(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://a/]\nallowed_hosts: [a]\nbrowser_crawl: yes_please\n", encoding="utf-8")
    with pytest.raises(ValueError, match="browser_crawl"):
        load_config(p)


def test_gate_blocks_out_of_scope_and_counts(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    c = ScopedClient(load_config(p), transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    assert c.gate_browser_request("GET", "http://lab.test/a") is True
    assert c.request_count == 1
    assert c.gate_browser_request("GET", "http://evil.test/x") is False      # 스코프 밖
    assert c.gate_browser_request("DELETE", "http://lab.test/a") is False    # 차단된 메서드
    assert c.request_count == 1


# ── 진짜 브라우저가 필요한 것 ─────────────────────────

SPA_INDEX = """<html><body><div id="app"></div><script>
fetch('/api/items?cat=toys').then(r => r.text());
document.getElementById('app').innerHTML = '<a href="#/shop">shop</a> <a href="/logout">out</a>';
</script></body></html>"""


def test_spa_api_and_routes_found_but_static_crawler_misses(tmp_path, chromium):
    hits = []

    def h(req):
        hits.append((req.command, req.path))
        if req.path.startswith("/api/items"):
            return 200, "application/json", "[]"
        return 200, "text/html", SPA_INDEX

    srv = _serve(h)
    try:
        port = srv.server_address[1]
        client = _client(tmp_path, port)
        static = Crawler(client).crawl()
        assert not any("/api/items" in ep.url for ep in static)    # 정적 크롤러는 JS 가 부르는 API 를 못 본다

        found = BrowserCrawler(client).crawl(chromium)
        api = [ep for ep in found if ep.url.endswith("/api/items")]
        assert len(api) == 1 and [p.name for p in api[0].params] == ["cat"]
        assert not any("/logout" in path for _, path in hits)       # 위험 키워드 링크는 열지 않음
    finally:
        srv.shutdown()


def test_post_is_never_sent_to_server(tmp_path, chromium):
    posts = []
    page = """<html><body><script>
fetch('/api/save', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: 'a=1&b=2'});
fetch('/api/json', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{"x":1}'});
</script></body></html>"""

    def h(req):
        if req.command == "POST":
            posts.append(req.path)
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        bc = BrowserCrawler(client)
        found = bc.crawl(chromium)
        assert posts == []                                           # 서버에 POST 가 도달하지 않음
        save = [ep for ep in found if ep.url.endswith("/api/save")]
        assert len(save) == 1 and save[0].method == "POST"
        assert sorted(p.name for p in save[0].params) == ["a", "b"]  # 폼 인코딩은 파라미터까지 기록
        js = [ep for ep in found if ep.url.endswith("/api/json")]    # JSON 바디도 이제 엔드포인트로 기록(전송은 안 함)
        assert len(js) == 1 and js[0].json_body == {"x": 1}
    finally:
        srv.shutdown()


def test_out_of_scope_host_is_not_requested(tmp_path, chromium):
    outside = []

    def other(req):
        outside.append(req.path)
        return 200, "text/plain", "x"

    srv_out = _serve(other)
    out_port = srv_out.server_address[1]
    page = f"""<html><body>
<img src="http://127.0.0.1:{out_port}/pixel.png">
<script>fetch('http://127.0.0.1:{out_port}/leak');</script></body></html>"""
    srv = _serve(lambda req: (200, "text/html", page))
    try:
        client = _client(tmp_path, srv.server_address[1])
        BrowserCrawler(client).crawl(chromium)
        assert outside == []                                         # 스코프 밖 호스트로는 한 번도 안 나감
    finally:
        srv.shutdown()
        srv_out.shutdown()


def test_cookies_are_passed_to_browser(tmp_path, chromium):
    seen = []

    def h(req):
        seen.append(req.headers.get("Cookie", ""))
        return 200, "text/html", "<html><body>hi</body></html>"

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        BrowserCrawler(client).crawl(chromium, cookies={"sid": "abc123"})
        assert any("sid=abc123" in c for c in seen)
    finally:
        srv.shutdown()


def test_shared_verify_browser_can_crawl(tmp_path, chromium):
    """--verify 는 XSS 증명용 Browser 를 먼저 띄운다. Playwright 동기 API 는 프로세스당 하나뿐이라,
    크롤링은 그 Chromium 을 같이 써야 한다 (따로 띄우면 실패해서 SPA 크롤링이 조용히 빠졌었음)."""
    from scanner.__main__ import browser_crawl_merge
    from scanner.verify.browser import Browser

    # 이 프로세스엔 이미 Playwright 가 하나 떠 있다(chromium 픽스처) — 두 번째를 시작할 수 없다는 바로 그 제약.
    # 그래서 검증용 Browser 를 새로 띄우지 않고, 떠 있는 Chromium 을 감싸서 '공유' 상황을 만든다
    shared = Browser(None, chromium)
    srv = _serve(lambda req: (200, "application/json", "[]") if req.path.startswith("/api/")
                 else (200, "text/html", "<html><body><script>fetch('/api/x?q=1')</script></body></html>"))
    try:
        client = _client(tmp_path, srv.server_address[1])
        merged = browser_crawl_merge(client.config, client, [], [], False, shared=shared)
        assert any(ep.url.endswith("/api/x") for ep in merged)
        shared.executes("http://a/", "<p>ok</p>", {}, "__m")   # 공유한 브라우저가 크롤링 뒤에도 살아 있다
    finally:
        srv.shutdown()


def test_redirect_to_out_of_scope_host_is_not_followed(tmp_path, chromium):
    """스코프 안 주소가 스코프 밖으로 리다이렉트해도 브라우저가 따라가면 안 된다
    (Juice Shop 실측: /redirect?to=https://github.com 을 브라우저가 따라가 github.com 을 실제로 열었음)."""
    outside = []

    def other(req):
        outside.append(req.path)
        return 200, "text/html", "<html><body>outside</body></html>"

    srv_out = _serve(other)
    out_port = srv_out.server_address[1]

    def inside(req):
        if req.path.startswith("/go"):
            body = f"http://127.0.0.1:{out_port}/landed"
            return 302, f"redirect:{body}", ""
        return 200, "text/html", '<html><body><a href="/go?x=1">go</a></body></html>'

    srv = _serve(inside)
    try:
        client = _client(tmp_path, srv.server_address[1])
        BrowserCrawler(client).crawl(chromium)
        assert outside == []
    finally:
        srv.shutdown()
        srv_out.shutdown()


def test_in_scope_redirect_destination_is_still_visited(tmp_path, chromium):
    """리다이렉트를 브라우저가 직접 따라가지 않아도, 스코프 안 목적지는 다음 방문 후보로 들어가 크롤링된다."""
    def h(req):
        if req.path == "/":
            return 200, "text/html", '<html><body><a href="/old">old</a></body></html>'
        if req.path == "/old":
            return 302, "redirect:/new", ""
        if req.path == "/new":
            return 200, "text/html", "<html><body><script>fetch('/api/after?k=1')</script></body></html>"
        return 200, "application/json", "[]"

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        found = BrowserCrawler(client).crawl(chromium)
        assert any(ep.url.endswith("/api/after") for ep in found)
    finally:
        srv.shutdown()


# ── JSON 바디 API ─────────────────────────────────────

def test_json_endpoint_params_and_secrets():
    from scanner.browser_crawler import json_endpoint
    ep = json_endpoint("POST", "http://a/api/login",
                       '{"email": "a@b.c", "password": "hunter2", "remember": true, "age": 30, "opts": {"x": 1}}', "page")
    assert ep is not None and ep.method == "POST" and ep.json_body is not None
    names = {p.name: p for p in ep.params}
    assert set(names) == {"email", "password", "age"}                 # bool·중첩 객체는 점검 칸이 아님
    assert all(p.location == "json" for p in ep.params)
    assert names["password"].sample_value == "" and names["password"].input_type == "password"
    assert ep.json_body["password"] == "" and "hunter2" not in repr(ep.json_body) + repr(ep.params)  # 값 저장 안 함
    assert ep.json_body["remember"] is True and ep.json_body["opts"] == {"x": 1}   # 나머지는 그대로 보존


def test_json_endpoint_rejects_non_object():
    from scanner.browser_crawler import json_endpoint
    assert json_endpoint("POST", "http://a/x", "[1,2]", "p") is None
    assert json_endpoint("POST", "http://a/x", "not json", "p") is None
    assert json_endpoint("POST", "http://a/x", '{"nested": {"a": 1}}', "p") is None   # 점검할 칸 없음


def test_send_posts_json_preserving_types_and_overrides_only_target(tmp_path):
    from scanner.models import Endpoint, Param
    from scanner.verify import Context
    from scanner.verify.request import send
    import json as _json
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["ctype"] = req.headers.get("content-type", "")
        seen["body"] = _json.loads(req.content)
        return httpx.Response(200, json={"ok": True})

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
                 "submit_forms: true\n", encoding="utf-8")
    client = ScopedClient(load_config(p), transport=httpx.MockTransport(handler))
    ep = Endpoint("POST", "http://lab.test/api/search", [Param("q", "json", "a"), Param("limit", "json", "10")],
                  json_body={"q": "a", "limit": 10, "exact": False, "tags": ["x"]})
    send(Context(client=client), ep, {"q": "' OR 1=1"})
    assert seen["ctype"].startswith("application/json")
    assert seen["body"] == {"q": "' OR 1=1", "limit": 10, "exact": False, "tags": ["x"]}   # 다른 칸의 타입 보존
    assert ep.json_body["q"] == "a"                                                         # 원본 바디는 안 바뀜


def test_send_json_endpoint_obeys_submit_forms_and_password_rule(tmp_path):
    from scanner.models import Endpoint, Param
    from scanner.verify import Context
    from scanner.verify.request import UnsafeRequest, send
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    client = ScopedClient(load_config(p), transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    ep = Endpoint("POST", "http://lab.test/api/x", [Param("q", "json", "a")], json_body={"q": "a"})
    with pytest.raises(UnsafeRequest):                      # submit_forms 꺼짐 -> JSON POST 도 안 보낸다
        send(Context(client=client), ep, {"q": "z"})
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
                 "submit_forms: true\n", encoding="utf-8")
    client2 = ScopedClient(load_config(p), transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    login = Endpoint("POST", "http://lab.test/api/login",
                     [Param("email", "json", "a"), Param("password", "json", "", "password")],
                     json_body={"email": "a", "password": ""})
    with pytest.raises(UnsafeRequest):                      # 비밀번호 칸이 있는 API 는 점검 안 한다
        send(Context(client=client2), login, {"email": "z"})


def test_browser_records_json_post_without_sending_it(tmp_path, chromium):
    posts = []
    page = """<html><body><script>
fetch('/api/search', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({q: 'a', limit: 5})});
fetch('/api/item', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({id: 1})});
</script></body></html>"""

    def h(req):
        if req.command in ("POST", "PUT"):
            posts.append(req.path)
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        bc = BrowserCrawler(client)
        found = bc.crawl(chromium)
        assert posts == []                                                       # 서버에 도달하지 않음
        api = [ep for ep in found if ep.url.endswith("/api/search")]
        assert len(api) == 1 and api[0].json_body == {"q": "a", "limit": 5}
        assert not any(ep.url.endswith("/api/item") for ep in found)             # PUT 은 엔드포인트로 안 만든다
    finally:
        srv.shutdown()


def test_json_api_is_attacked_end_to_end(tmp_path):
    """브라우저가 가로챈 JSON API 가 실제 점검(SI)의 대상이 되어 취약점이 나온다 — 쿼리·폼만 되던 한계 해소."""
    import json as _json
    from scanner.llm.planner import classify_endpoint
    from scanner.llm.provider import get_provider
    from scanner.models import Endpoint, Param
    from scanner.verify import Context, Engine
    from scanner.verify.checks.sqli import SQLInjection

    def handler(req: httpx.Request) -> httpx.Response:
        body = _json.loads(req.content)
        q = str(body.get("q", ""))
        if body.get("limit") != 5:                         # 바디의 다른 칸(숫자 5)이 그대로 와야 서버가 정상 처리
            return httpx.Response(400, text="bad limit")
        if q.count("'") % 2 == 1:
            return httpx.Response(200, text="You have an error in your SQL syntax; check the manual for MySQL")
        return httpx.Response(200, text="결과 없음")

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
                 "submit_forms: true\n", encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    ep = Endpoint("POST", "http://lab.test/api/search", [Param("q", "json", "a"), Param("limit", "json", "5")],
                  json_body={"q": "a", "limit": 5})
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True))]
    result = Engine([SQLInjection()], Context(client=client)).run([ep], plans)
    si = [f for f in result.findings if f.code == "SI"]
    assert len(si) == 1 and si[0].param == "q" and "에러 기반" in si[0].title
    assert result.errors == []


def test_search_box_outside_form_is_typed_and_entered(tmp_path, chromium):
    """<form> 밖에 혼자 있는 검색창(Juice Shop 같은 SPA 흔한 모양)도 타이핑+Enter 로 끌어낸다."""
    page = """<html><body>
<input type="search" aria-label="Search" id="s">
<script>
document.getElementById('s').addEventListener('keydown', e => {
  if (e.key === 'Enter') fetch('/rest/products/search?q=' + encodeURIComponent(e.target.value));
});
</script></body></html>"""

    def h(req):
        if req.path.startswith("/rest/products/search"):
            return 200, "application/json", "[]"
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        found = BrowserCrawler(client).crawl(chromium)
        api = [ep for ep in found if ep.url.endswith("/rest/products/search")]
        assert len(api) == 1
        assert [p.sample_value for p in api[0].params if p.name == "q"] == ["wstest"]
    finally:
        srv.shutdown()


def test_search_box_inside_form_not_double_filled(tmp_path, chromium):
    """검색창이 폼 안에 있어도(일반 사이트) _dry_run_forms 가 이미 채우므로 문제없이 같은 값으로 끝난다."""
    page = """<html><body>
<form action="/search" method="get">
  <input type="search" name="q"><button type="submit">검색</button>
</form></body></html>"""
    srv = _serve(lambda req: (200, "text/html", page))
    try:
        client = _client(tmp_path, srv.server_address[1])
        found = BrowserCrawler(client).crawl(chromium)
        api = [ep for ep in found if ep.url.endswith("/search")]
        assert len(api) == 1 and [p.sample_value for p in api[0].params if p.name == "q"] == ["test"]
    finally:
        srv.shutdown()


# ── 메서드 기준 완화: PUT·DELETE 는 항상 차단, POST 는 submit_forms 로만 (2026-12-02) ──

def test_put_delete_never_sent_even_with_submit_forms_on(tmp_path, chromium):
    """PUT·DELETE 는 submit_forms 를 켜도 절대 실제로 안 나간다 — 막는 기준은 메서드 자체."""
    hit = []
    page = """<html><body><script>
fetch('/api/item/1', {method: 'PUT', body: 'x=1'});
fetch('/api/item/1', {method: 'DELETE'});
</script></body></html>"""

    def h(req):
        if req.command in ("PUT", "DELETE"):
            hit.append(req.command)
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1], extra="submit_forms: true\n")
        found = BrowserCrawler(client).crawl(chromium)
        assert hit == []                                              # PUT·DELETE 는 서버에 도달 안 함
        assert not any(ep.url.endswith("/api/item/1") for ep in found)  # 엔드포인트로도 안 만듦
    finally:
        srv.shutdown()


def test_post_sent_only_when_submit_forms_enabled(tmp_path, chromium):
    """같은 POST 요청이 submit_forms 꺼짐/켜짐에 따라 실제로 가는지만 달라진다."""
    hits = []
    page = """<html><body><script>
fetch('/api/echo', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: 'a=1'});
</script></body></html>"""

    def h(req):
        if req.command == "POST":
            hits.append(req.path)
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client_off = _client(tmp_path, srv.server_address[1])          # submit_forms 기본값(false)
        found_off = BrowserCrawler(client_off).crawl(chromium)
        assert hits == []
        assert any(ep.url.endswith("/api/echo") for ep in found_off)   # 안 보내도 엔드포인트는 기록

        client_on = _client(tmp_path, srv.server_address[1], extra="submit_forms: true\n")
        found_on = BrowserCrawler(client_on).crawl(chromium)
        assert hits == ["/api/echo"]                                   # 이번엔 실제로 감
        assert any(ep.url.endswith("/api/echo") for ep in found_on)
    finally:
        srv.shutdown()


# ── 폼 밖 일반 클릭 (2026-12-02) ───────────────────────────

def test_click_button_outside_form_reveals_api_call(tmp_path, chromium):
    """href 없는 버튼(상품 카드 등)을 눌러야만 나오는 API 호출을 찾아낸다."""
    page = """<html><body>
<button id="card">상품 1 보기</button>
<button id="del" aria-label="delete item">delete</button>
<script>
document.getElementById('card').addEventListener('click', () => fetch('/rest/products/1/reviews'));
document.getElementById('del').addEventListener('click', () => fetch('/api/wipe', {method: 'POST', body: 'x=1'}));
</script></body></html>"""

    def h(req):
        if req.path.startswith("/rest/products"):
            return 200, "application/json", "[]"
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        bc = BrowserCrawler(client)
        found = bc.crawl(chromium)
        assert any(ep.url.endswith("/rest/products/1/reviews") for ep in found)
        assert not any(ep.url.endswith("/api/wipe") for ep in found)    # 위험 키워드 라벨 버튼은 안 누름
        assert any(s["kind"] == "danger" and "delete" in s["reason"] for s in bc.skipped)
    finally:
        srv.shutdown()


def test_overlay_is_dismissed_before_other_clicks(tmp_path, chromium):
    """웰컴 배너 같은 오버레이가 상품 버튼을 덮고 있어도, close 버튼을 먼저 눌러 치우고 나머지를 본다."""
    page = """<html><body>
<div style="position:fixed;inset:0;background:white;z-index:9">
  <p>Welcome!</p><button aria-label="Close Welcome Banner" id="x">X</button>
</div>
<button id="card">상품 보기</button>
<script>
document.getElementById('x').addEventListener('click', () => document.querySelector('div').remove());
document.getElementById('card').addEventListener('click', () => fetch('/rest/products/1/reviews'));
</script></body></html>"""

    def h(req):
        if req.path.startswith("/rest/products"):
            return 200, "application/json", "[]"
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        found = BrowserCrawler(client).crawl(chromium)
        assert any(ep.url.endswith("/rest/products/1/reviews") for ep in found)
    finally:
        srv.shutdown()


def test_click_buttons_requeries_after_dom_rerender(tmp_path, chromium):
    """한 버튼 클릭이 다른 버튼을 통째로 다시 그려(그 핸들을 못 쓰게) 만들어도, 다시 읽어서 누른다.

    실제 타겟(Angular Material 앱)에서 언어 전환처럼 화면을 다시 그리는 클릭 뒤에, 그 전에 모아둔
    상품 카드 버튼 핸들이 전부 DOM 에서 떨어져나가 영영 못 누르게 되는 문제가 있었다.
    """
    page = """<html><body>
<button id="lang">EN</button>
<button id="card">상품 1 보기</button>
<script>
document.getElementById('lang').addEventListener('click', () => {
  const card = document.getElementById('card');
  const clone = card.cloneNode(true);
  clone.addEventListener('click', () => fetch('/rest/products/1/reviews'));
  card.replaceWith(clone);   // 기존 #card 핸들을 못 쓰게(DOM 에서 떨어져나가게) 만든다
});
document.getElementById('card').addEventListener('click', () => fetch('/rest/products/1/reviews'));
</script></body></html>"""

    def h(req):
        if req.path.startswith("/rest/products"):
            return 200, "application/json", "[]"
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        found = BrowserCrawler(client).crawl(chromium)
        assert any(ep.url.endswith("/rest/products/1/reviews") for ep in found)
    finally:
        srv.shutdown()


def test_click_button_inside_form_not_double_clicked(tmp_path, chromium):
    """폼 안의 버튼은 _dry_run_forms 가 이미 다루므로 _click_buttons 가 다시 누르지 않는다."""
    clicks = []
    page = """<html><body>
<form onsubmit="event.preventDefault(); fetch('/api/once?hit=' + (++window.n||1));">
  <input name="q"><button type="submit">검색</button>
</form><script>window.n = 0;</script></body></html>"""

    def h(req):
        if req.path.startswith("/api/once"):
            clicks.append(req.path)
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        BrowserCrawler(client).crawl(chromium)
        assert len(clicks) <= 1   # 두 번 눌렸다면 폼 버튼을 _click_buttons 가 중복으로 눌렀다는 뜻
    finally:
        srv.shutdown()


def test_form_dry_run_records_request_but_never_sends_it(tmp_path, chromium):
    posts = []
    page = """<html><body>
<form id="f" onsubmit="event.preventDefault(); fetch('/api/signup', {method: 'POST',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({email: document.getElementById('e').value, pw: document.getElementById('p').value})});">
  <input id="e" type="email"><input id="p" type="password"><button type="submit">가입</button>
</form>
<form id="g" onsubmit="event.preventDefault(); fetch('/api/wipe', {method: 'POST', body: 'x=1'});">
  <input id="t" type="text"><button type="submit">delete all</button>
</form></body></html>"""

    def h(req):
        if req.command == "POST":
            posts.append(req.path)
        return 200, "text/html", page

    srv = _serve(h)
    try:
        client = _client(tmp_path, srv.server_address[1])
        bc = BrowserCrawler(client)
        found = bc.crawl(chromium)
        assert posts == []                                               # 어떤 POST 도 서버에 도달하지 않음
        su = [ep for ep in found if ep.url.endswith("/api/signup")]
        assert len(su) == 1 and su[0].json_body == {"email": "test@example.com", "pw": ""}   # 비밀번호 값은 저장 안 함
        assert not any(ep.url.endswith("/api/wipe") for ep in found)     # 위험 키워드 버튼은 누르지 않음
        assert any(s["kind"] == "danger" and "delete" in s["reason"] for s in bc.skipped)
    finally:
        srv.shutdown()
