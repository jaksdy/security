"""로그인 세션 테스트. 실제 서버 대신 httpx.MockTransport 로 만든 가짜 서버를 쓴다.

가짜 서버는 DVWA 로그인과 비슷하게 동작한다.
  - /login.php  : 숨은 CSRF 토큰(user_token)과 Login 버튼이 있는 로그인 폼
  - POST 로그인 : 토큰·버튼 값·아이디·비밀번호가 맞으면 세션 쿠키를 주고 /index.php 로 보냄
  - /index.php  : 세션이 있으면 페이지, 없으면 /login.php 로 리다이렉트
"""

import httpx
import pytest

from scanner.auth import LoginError, Session
from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient

SCOPE = """\
targets: [http://lab.test/index.php]
allowed_hosts: [lab.test]
max_requests_per_second: 1000
auth:
  login_url: http://lab.test/login.php
  username: admin
  password: {password}
  success_text: Logout
  cookies:
    security: low
"""

LOGIN_PAGE = """<form action="login.php" method="post">
<input name="username"><input name="password" type="password">
<input type="submit" name="Login" value="Login">
<input type="hidden" name="user_token" value="tok123"></form>"""

INDEX_PAGE = """<a href="logout.php">Logout</a>
<a href="/vulnerabilities/xss_r/?name=a">XSS</a>"""


class FakeLab:
    """가짜 서버. expire_after 번 요청한 뒤 세션을 한 번 끊어서 재로그인을 시험할 수 있다."""

    def __init__(self, expire_after: int | None = None):
        self.sessions: set[str] = set()
        self.logins = 0
        self.seen_cookies: list[dict] = []
        self.expire_after = expire_after
        self.page_hits = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        cookies = dict(c.split("=", 1) for c in req.headers.get("cookie", "").split("; ") if "=" in c)
        self.seen_cookies.append(cookies)
        logged_in = cookies.get("PHPSESSID") in self.sessions

        if req.url.path == "/login.php" and req.method == "GET":
            return httpx.Response(200, html=LOGIN_PAGE)

        if req.url.path == "/login.php" and req.method == "POST":
            form = dict(httpx.QueryParams(req.content.decode()))
            ok = (form.get("username"), form.get("password"), form.get("user_token"), form.get("Login")) == \
                 ("admin", "password", "tok123", "Login")
            if not ok:
                return httpx.Response(302, headers={"location": "login.php"})
            self.logins += 1
            sid = f"s{self.logins}"
            self.sessions.add(sid)
            return httpx.Response(302, headers={"location": "index.php",
                                                "set-cookie": f"PHPSESSID={sid}; path=/"})

        if not logged_in:
            return httpx.Response(302, headers={"location": "/login.php"})

        self.page_hits += 1
        if self.expire_after is not None and self.page_hits == self.expire_after:
            self.sessions.clear()  # 세션 만료 흉내
            return httpx.Response(302, headers={"location": "/login.php"})
        return httpx.Response(200, html=INDEX_PAGE if req.url.path == "/index.php" else "<p>page</p>")


def make(tmp_path, lab: FakeLab, password="password"):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE.format(password=password), encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(lab.handler))
    return cfg, client, Session(client, cfg.auth)


def test_login_success_sends_token_button_and_sets_cookie(tmp_path):
    lab = FakeLab()
    _, client, session = make(tmp_path, lab)
    session.login()
    assert lab.logins == 1
    client.get("http://lab.test/index.php")
    assert lab.seen_cookies[-1].get("security") == "low"  # 추가 쿠키가 로그인 후 들어감


def test_wrong_password_raises(tmp_path):
    _, _, session = make(tmp_path, FakeLab(), password="wrong")
    with pytest.raises(LoginError):
        session.login()


def test_crawler_relogins_when_session_expires(tmp_path):
    lab = FakeLab(expire_after=2)  # 로그인 후 두 번째 페이지 요청에서 세션 끊김
    _, client, session = make(tmp_path, lab)
    session.login()
    endpoints = Crawler(client, session).crawl()
    assert lab.logins == 2                     # 처음 + 재로그인 1번
    urls = {ep.url for ep in endpoints}
    assert "http://lab.test/vulnerabilities/xss_r/" in urls  # 재로그인 후 계속 크롤링됨


def test_login_url_must_be_in_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE.format(password="x").replace("http://lab.test/login.php", "http://evil.test/login.php"),
                 encoding="utf-8")
    with pytest.raises(ValueError, match="allowed_hosts"):
        load_config(p)


def test_submit_button_is_not_a_scan_param(tmp_path):
    from bs4 import BeautifulSoup
    from scanner.crawler import endpoints_from_forms
    ep = endpoints_from_forms(BeautifulSoup(LOGIN_PAGE, "html.parser"), "http://lab.test/login.php")[0]
    assert [p.name for p in ep.params] == ["username", "password", "user_token"]


def test_login_saves_the_page_it_fetched_before_logging_in(tmp_path):
    _, _, session = make(tmp_path, FakeLab())
    assert session.login_page_html == ""   # 로그인 전엔 비어 있음
    session.login()
    assert "password" in session.login_page_html
    assert session.login_page_url == "http://lab.test/login.php"


# ── 로그인 폼이 크롤러엔 안 보이는 경우(DVWA 실측으로 확인) ────────
# login.php 는 로그인 안 돼 있을 때만 폼을 보여 주고, 이미 로그인돼 있으면 index.php 로 튕긴다.
# 그래서 크롤러(로그인된 세션으로 돈다)는 login.php 를 봐도 폼을 못 찾는다.

def _bounce_when_logged_in_handler(sessions: set):
    def handler(req: httpx.Request) -> httpx.Response:
        cookies = dict(c.split("=", 1) for c in req.headers.get("cookie", "").split("; ") if "=" in c)
        logged_in = cookies.get("PHPSESSID") in sessions
        if req.url.path == "/login.php" and req.method == "GET":
            if logged_in:
                return httpx.Response(302, headers={"location": "/index.php"})
            return httpx.Response(200, html=LOGIN_PAGE)
        if req.url.path == "/login.php" and req.method == "POST":
            form = dict(httpx.QueryParams(req.content.decode()))
            if (form.get("username"), form.get("password")) != ("admin", "password"):
                return httpx.Response(302, headers={"location": "/login.php"})
            sessions.add("s1")
            return httpx.Response(302, headers={"location": "/index.php", "set-cookie": "PHPSESSID=s1; path=/"})
        if req.url.path == "/index.php":
            if not logged_in:
                return httpx.Response(302, headers={"location": "/login.php"})
            return httpx.Response(200, html='<a href="/login.php">로그인</a> <a href="logout.php">Logout</a>')
        if req.url.path == "/logout.php":
            return httpx.Response(302, headers={"location": "/login.php"})
        return httpx.Response(404)
    return handler


def test_crawler_misses_login_form_when_already_logged_in(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE.format(password="password"), encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_bounce_when_logged_in_handler(set())))
    session = Session(client, cfg.auth)
    session.login()

    endpoints = Crawler(client, session).crawl()
    assert not any(any(pm.input_type == "password" for pm in ep.params) for ep in endpoints)


def test_login_form_endpoints_recovers_it(tmp_path):
    from scanner.crawler import login_form_endpoints
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE.format(password="password"), encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_bounce_when_logged_in_handler(set())))
    session = Session(client, cfg.auth)
    session.login()

    recovered = login_form_endpoints(session)
    assert len(recovered) == 1
    assert recovered[0].method == "POST" and recovered[0].url == "http://lab.test/login.php"
    assert any(pm.input_type == "password" for pm in recovered[0].params)


def test_login_form_endpoints_empty_before_login():
    from scanner.crawler import login_form_endpoints
    from scanner.config import load_config as _lc
    # login() 을 안 불렀으면(login_page_html 비어 있음) 빈 목록
    class Dummy:
        login_page_html = ""
    assert login_form_endpoints(Dummy()) == []


def test_merge_login_forms_closes_the_gap_for_sn(tmp_path):
    """SN(평문 전송) 이 merge_login_forms 로 되살린 로그인 폼을 실제로 점검 대상에 넣는지 끝까지 확인."""
    from scanner.crawler import merge_login_forms
    from scanner.llm.planner import classify_endpoint
    from scanner.llm.provider import NoLLM
    from scanner.verify import Context, Engine
    from scanner.verify.checks.headers import PlaintextCredential

    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE.format(password="password"), encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_bounce_when_logged_in_handler(set())))
    session = Session(client, cfg.auth)
    session.login()

    endpoints = Crawler(client, session).crawl()
    assert not any(any(pm.input_type == "password" for pm in ep.params) for ep in endpoints)  # 되먹이기 전엔 없음

    endpoints = merge_login_forms(endpoints, session, None)
    no_llm = NoLLM()
    plans = [classify_endpoint(ep, no_llm) for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed))
    result = Engine([PlaintextCredential()], ctx).run(endpoints, plans)

    sn = [f for f in result.findings if f.code == "SN"]
    assert len(sn) == 1 and "평문 전송" in sn[0].title   # http:// 로 로그인 폼이 전송됨
    assert result.errors == []


def test_recovered_login_form_gets_no_param_attacks(tmp_path):
    """되살린 로그인 폼은 SN 같은 엔드포인트 점검만 받고, 파라미터 공격 점검(SI 등) 대상에서는 빠진다
    (로그인된 계정 A 세션으로 로그인 폼에 공격 입력을 보내면 세션이 바뀔 수 있음)."""
    from scanner.crawler import merge_login_forms
    from scanner.verify import Context, Engine
    from scanner.verify.checks.headers import PlaintextCredential
    from scanner.verify.checks.sqli import SQLInjection

    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE.format(password="password"), encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_bounce_when_logged_in_handler(set())))
    session = Session(client, cfg.auth)
    session.login()

    endpoints = merge_login_forms(Crawler(client, session).crawl(), session, None)
    login_eps = [ep for ep in endpoints if ep.login_form]
    assert len(login_eps) == 1
    # 일부러 모든 파라미터에 SI 를 붙인 plan 을 줘도
    plans = [[{"name": pm.name, "type": "other", "by": "test", "checks": [{"code": "SI"}]} for pm in ep.params]
             for ep in endpoints]
    engine = Engine([SQLInjection(delays=(0.1, 0.2)), PlaintextCredential()],
                    Context(client=client, observed=list(client.observed)))
    si_targets = engine.targets_for(engine.checks[0], endpoints, plans)
    assert all(not t.endpoint.login_form for t in si_targets)
    sn_targets = engine.targets_for(engine.checks[1], endpoints, plans)
    assert any(t.endpoint.login_form for t in sn_targets)
