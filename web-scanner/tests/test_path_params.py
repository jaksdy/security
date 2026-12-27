"""경로에 값이 들어가는 API(예: /rest/products/1/reviews) 변조 테스트.

순수 숫자 경로 조각만 대상으로 삼는다(crawler.path_id_params). 이름을 'id_<순번>' 으로 지어
분류기가 기존 'id' 타입(SI·AC)을 그대로 붙이게 하고, request.send() 가 쿼리·폼이 아니라
그 자리의 URL 경로 조각을 바꿔서 보낸다.
"""

import httpx

from scanner.auth import Session
from scanner.config import load_config
from scanner.crawler import Crawler, endpoint_from_url, path_id_params
from scanner.http_client import ScopedClient
from scanner.models import Endpoint, Param
from scanner.verify import Context, Engine
from scanner.verify.checks.access import AccessControl
from scanner.verify.checks.sqli import SQLInjection
from scanner.verify.request import send


# ── path_id_params / endpoint_from_url ────────────────

def test_path_id_params_picks_only_numeric_segments():
    params = path_id_params("/rest/products/1/reviews")
    assert [(p.name, p.location, p.sample_value) for p in params] == [("id_3", "path:3", "1")]


def test_path_id_params_ignores_slug_segments():
    # 영문 slug·빈 조각은 추측할 이웃 값이 없어 대상이 아니다
    assert path_id_params("/rest/products/search") == []
    assert path_id_params("/") == []


def test_path_id_params_multiple_numeric_segments():
    params = path_id_params("/shop/1/item/2")
    assert [(p.name, p.location) for p in params] == [("id_2", "path:2"), ("id_4", "path:4")]


def test_endpoint_from_url_combines_path_and_query():
    ep = endpoint_from_url("http://lab.test/rest/products/1/reviews?sort=asc", found_on="http://lab.test/")
    names = {p.name: (p.location, p.sample_value) for p in ep.params}
    assert names == {"id_3": ("path:3", "1"), "sort": ("query", "asc")}
    assert ep.url == "http://lab.test/rest/products/1/reviews"  # 쿼리는 빠지고 경로는 그대로


# ── request.send() 가 실제로 그 경로 조각만 바꿔 보내는지 ──

def test_send_overrides_only_the_path_segment(tmp_path):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        return httpx.Response(200, text="ok")

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    ep = Endpoint("GET", "http://lab.test/rest/products/1/reviews",
                  [Param("id_3", "path:3", "1"), Param("sort", "query", "asc")])

    send(Context(client=client), ep, {})
    assert seen[-1] == "http://lab.test/rest/products/1/reviews?sort=asc"  # 원래 값 그대로면 손 안 댐

    send(Context(client=client), ep, {"id_3": "1' and sleep(3)-- "})
    # 오버라이드는 경로 조각만 바꾸고, sort 는 그대로 쿼리로 남는다 (다른 쿼리로 안 샘)
    assert seen[-1].startswith("http://lab.test/rest/products/1%27%20and%20sleep%283%29--%20/reviews?sort=asc")


# ── SI: 경로 숫자 조각으로도 불리언 기반 SQLi 가 잡히는지 ──

def make_item_server(db):
    import sqlite3

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<a href="/item/1">item 1</a>')
        parts = req.url.path.split("/")
        if len(parts) == 3 and parts[1] == "item":
            v = parts[2]
            try:
                rows = db.execute(f"SELECT name FROM items WHERE id = {v}").fetchall()
            except sqlite3.Error:
                rows = []
            body = "".join(f"<li>{r[0]}</li>" for r in rows) or "<p>결과 없음</p>"
            return httpx.Response(200, html=f"<ul>{body}</ul>")
        return httpx.Response(404)
    return handler


def test_sqli_found_through_path_segment(tmp_path):
    import sqlite3
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
    db.executemany("INSERT INTO items VALUES (?, ?)", [(1, "apple"), (2, "banana")])

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_item_server(db)))
    endpoints = Crawler(client).crawl()

    plans = []
    for ep in endpoints:
        plans.append([{"name": pr.name, "type": "id", "by": "test", "checks": [{"code": "SI"}]}
                      for pr in ep.params if pr.location.startswith("path:")])
    ctx = Context(client=client, observed=list(client.observed))
    result = Engine([SQLInjection()], ctx).run(endpoints, plans)

    si = [f for f in result.findings if f.code == "SI"]
    assert len(si) == 1
    assert si[0].grade == "proven" and si[0].param == "id_2"
    assert result.errors == []


# ── AC: A 자신의 세션으로 경로의 id 값만 이웃 값으로 바꿔도 IDOR 신호가 나는지 ──

def make_account_server():
    sessions: dict[str, str] = {}
    counter = {"n": 0}

    def user_of(req) -> str | None:
        for part in req.headers.get("cookie", "").split(";"):
            if part.strip().startswith("SID="):
                return sessions.get(part.strip()[4:])
        return None

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/login.php":
            if req.method == "POST":
                from urllib.parse import parse_qs
                user = parse_qs(req.content.decode()).get("username", ["?"])[0]
                counter["n"] += 1
                sid = f"sid{counter['n']}"
                sessions[sid] = user
                return httpx.Response(302, headers={"location": "/index.php", "set-cookie": f"SID={sid}; Path=/"})
            return httpx.Response(200, html='<form action="/login.php" method="post">'
                                            '<input name="username"><input name="password" type="password">'
                                            '<input type="submit" name="Login" value="Login"></form>')
        if path == "/index.php":
            return httpx.Response(200, html='<a href="/account/1001">내 계정</a>')
        parts = path.split("/")
        if len(parts) == 3 and parts[1] == "account":
            if user_of(req) is None:
                return httpx.Response(302, headers={"location": "/login.php"})
            # 소유권 검사 없음: 로그인만 하면 경로의 숫자가 뭐든 그 계정 정보를 돌려줌 (IDOR)
            return httpx.Response(200, html=f"<h1>계정 {parts[2]}</h1> 이름·주소·전화 등 긴 개인정보 페이지 " * 5)
        return httpx.Response(404, text="nf")

    return handler


def test_ac_id_tamper_through_path_segment(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/index.php]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
        "auth:\n  login_url: http://lab.test/login.php\n  username: alice\n  password: pw\n"
        "second_account:\n  login_url: http://lab.test/login.php\n  username: bob\n  password: pw\n",
        encoding="utf-8")
    cfg = load_config(p)
    handler = make_account_server()
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    session = Session(client, cfg.auth)
    session.login()
    b_client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    Session(b_client, cfg.second_account).login()
    b_cookies = b_client.cookie_snapshot()

    endpoints = Crawler(client, session).crawl()
    plans = []
    for ep in endpoints:
        plans.append([{"name": pr.name, "type": "id", "by": "test", "checks": [{"code": "AC"}]}
                      for pr in ep.params if pr.location.startswith("path:")])
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"},
                  session=session, account_b_cookies=b_cookies)
    result = Engine([AccessControl()], ctx).run(endpoints, plans)

    tampered = [f for f in result.findings if "id 값 변조" in f.title]
    assert len(tampered) == 1
    assert tampered[0].param == "id_2"
    assert "1001 → 1000" in tampered[0].evidence or "1001 → 1002" in tampered[0].evidence
    assert result.errors == []
