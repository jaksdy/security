"""세션 관리(IS)·CSRF(CF) 점검 테스트. 실제 LLM 없이 가짜 서버로 확인한다."""

import base64
import json

import httpx
import pytest

from scanner.auth import Session
from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.session import Csrf, SessionManagement


def jwt(header: dict, body: dict, sig: str = "") -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(body)}.{sig}"


# ── oracle ───────────────────────────────────────────

def test_weak_session_ids():
    assert "같음" in oracle.weak_session_ids(["abc", "abc"])
    assert "짧음" in oracle.weak_session_ids(["short1", "short2"])
    assert "증가" in oracle.weak_session_ids(["1000000000000001", "1000000000000002", "1000000000000003"])
    assert oracle.weak_session_ids(["a1b2c3d4e5f6g7h8", "z9y8x7w6v5u4t3s2"]) is None  # 길고 무작위
    assert oracle.weak_session_ids(["only-one"]) is None


def test_jwt_issues():
    assert "서명 알고리즘 none (서명 없음)" in oracle.jwt_issues(jwt({"alg": "none"}, {"user": "a"}))
    # HS256 + 약한 비밀키 'secret'
    import hashlib, hmac
    h, b = jwt({"alg": "HS256"}, {"u": "a", "exp": 1}).rsplit(".", 1)[0].split(".")
    signing = f"{h}.{b}".encode()
    sig = base64.urlsafe_b64encode(hmac.new(b"secret", signing, hashlib.sha256).digest()).decode().rstrip("=")
    issues = oracle.jwt_issues(f"{h}.{b}.{sig}")
    assert any("약한 서명 비밀키" in i for i in issues)
    assert oracle.jwt_issues("not.a.jwt") == []
    assert "만료 시간(exp) 없음" in oracle.jwt_issues(jwt({"alg": "HS256"}, {"u": "a"}, "x"))


def test_csrf_oracle():
    assert oracle.csrf_token_params(["user_token", "name"]) == ["user_token"]
    assert oracle.is_state_changing("POST", [])
    assert oracle.is_state_changing("GET", ["password"])
    assert not oracle.is_state_changing("GET", ["text"])
    assert oracle.token_ignored((200, "ok"), (200, "ok"), (200, "ok"))
    assert not oracle.token_ignored((200, "ok"), (403, "no"), (200, "ok"))
    assert oracle.samesite_missing("SID=x; Path=/")
    assert not oracle.samesite_missing("SID=x; SameSite=Strict")


# ── IS: 세션 관리가 취약한 가짜 서버 ──────────────────

def make_is_server():
    """예측 가능·세션 고정·로그아웃 후 재사용 + alg=none JWT 쿠키를 주는 취약 서버."""
    state = {"counter": 100, "logged_in": set()}
    form = ('<form action="/login.php" method="post">'
            '<input name="username"><input name="password" type="password">'
            '<input type="submit" name="Login" value="Login"></form>')

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        sid = req.headers.get("cookie", "")
        cur = ""
        for part in sid.split(";"):
            if part.strip().startswith("SESSID="):
                cur = part.strip()[len("SESSID="):]

        def with_new_session(resp):
            # 쿠키가 없으면 '짧은 순번' 세션 ID 발급 (예측 가능)
            nonlocal cur
            if not cur:
                cur = str(state["counter"]); state["counter"] += 1
                resp.headers["set-cookie"] = f"SESSID={cur}; Path=/"   # SameSite 없음
            return resp

        if path == "/login.php":
            if req.method == "POST":
                state["logged_in"].add(cur)               # 로그인해도 세션 ID 를 새로 발급하지 않음(고정)
                r = httpx.Response(302, headers={"location": "/index.php"})
                # alg=none JWT 를 auth 쿠키로 추가
                r.headers["set-cookie"] = f"auth={jwt({'alg':'none'}, {'user':'admin'})}; Path=/"
                return r
            # GET: 로그인 상태면 index 로, 아니면 폼
            if cur in state["logged_in"]:
                return httpx.Response(302, headers={"location": "/index.php"})
            return with_new_session(httpx.Response(200, html=form))
        if path == "/logout.php":
            # 취약: 로그아웃해도 서버가 세션을 폐기하지 않음
            return httpx.Response(302, headers={"location": "/login.php"})
        if path == "/index.php":
            return httpx.Response(200, html='<p>환영합니다 <a href="/logout.php">Logout</a></p>')
        return httpx.Response(404, text="nf")

    return handler


def is_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/login.php]\nallowed_hosts: [lab.test]\n"
        "max_requests_per_second: 1000\n"
        "auth:\n  login_url: http://lab.test/login.php\n  username: admin\n  password: password\n"
        "  logout_url: http://lab.test/logout.php\n", encoding="utf-8")
    return load_config(p)


def test_is_findings(tmp_path):
    cfg = is_scope(tmp_path)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_is_server()))
    session = Session(client, cfg.auth)
    session.login()
    endpoints = Crawler(client).crawl()
    ctx = Context(client=client, observed=list(client.observed), available={"auth"}, session=session)
    result = Engine([SessionManagement()], ctx).run(endpoints, [[] for _ in endpoints])

    titles = " ".join(f.title for f in result.findings)
    assert "세션 ID 예측 가능" in titles
    assert "세션 고정" in titles
    assert "로그아웃 후 세션 재사용 가능" in titles
    assert "JWT" in titles
    assert result.errors == []


def test_is_skipped_without_auth(tmp_path):
    cfg = is_scope(tmp_path)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_is_server()))
    ctx = Context(client=client, observed=[], available=set(), session=None)  # auth 없음
    result = Engine([SessionManagement()], ctx).run([], [])
    assert any(s["code"] == "IS" for s in result.skipped)


# ── CF: CSRF 방어가 없는/검증 안 하는 가짜 서버 ───────

def make_cf_server():
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/":
            html = ('<form action="/comment" method="post"><input name="text">'
                    '<input type="submit" name="go" value="go"></form>'
                    '<form action="/transfer" method="post"><input name="amount">'
                    '<input type="hidden" name="csrf_token" value="goodtoken">'
                    '<input type="submit" name="send" value="send"></form>'
                    '<form action="/search" method="get"><input name="q"></form>')
            return httpx.Response(200, html=html, headers={"set-cookie": "SESSID=abc; Path=/"})  # SameSite 없음
        if path in ("/comment", "/transfer"):
            return httpx.Response(200, html="<p>처리됨</p>")   # transfer 는 토큰을 검증하지 않고 늘 처리
        if path == "/search":
            return httpx.Response(200, html="<p>검색 결과</p>")
        return httpx.Response(404, text="nf")
    return handler


def cf_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\n"
                 "max_requests_per_second: 1000\nsubmit_forms: true\n", encoding="utf-8")
    return load_config(p)


def run_cf(tmp_path):
    cfg = cf_scope(tmp_path)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_cf_server()))
    endpoints = Crawler(client).crawl()
    ctx = Context(client=client, observed=list(client.observed), available={"auth"})
    return Engine([Csrf()], ctx).run(endpoints, [[] for _ in endpoints])


def test_cf_findings(tmp_path):
    result = run_cf(tmp_path)
    by_url = {f.url.rsplit("/", 1)[-1]: f for f in result.findings}
    # /comment: 토큰 없음 → 구조적 약점일 뿐이라 signal (v2. 공격 가능 여부는 5단계)
    assert "comment" in by_url
    assert by_url["comment"].grade == "signal"
    assert "토큰 없는" in by_url["comment"].title
    # /transfer: 토큰 있지만 검증 안 함 → 응답 비교로 증명(proven)
    assert "transfer" in by_url
    assert by_url["transfer"].grade == "proven" and by_url["transfer"].proof_kind == "response"
    assert "검증하지 않음" in by_url["transfer"].title
    # /search: GET 검색 폼 → 대상 아님
    assert "search" not in by_url
    assert result.errors == []
