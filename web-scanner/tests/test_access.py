"""접근 제어(AC — IDOR·인증 우회) 점검 테스트. 가짜 서버로 확인한다."""

import httpx

from scanner.auth import Session
from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.verify import Context, Engine, Target
from scanner.verify import oracle
from scanner.verify.checks.access import AccessControl


# ── oracle ───────────────────────────────────────────

def test_access_control_verdict():
    big = "비밀 데이터 " * 20
    # IA: 세션 없이도 같은 내용
    assert oracle.access_control_verdict((200, big), (200, big), None, requires_auth=False)[0] == "IA"
    # IN: 로그인 필요하지만 B 도 접근
    assert oracle.access_control_verdict((200, big), (302, ""), (200, big), requires_auth=True)[0] == "IN"
    # 세션 없이 막히고 B 도 막히면 문제 없음
    assert oracle.access_control_verdict((200, big), (302, ""), (302, ""), requires_auth=True) is None
    # A 본인이 내용을 못 받으면(짧음) 판정 안 함
    assert oracle.access_control_verdict((200, "x"), (200, "x"), None, requires_auth=False) is None


def test_id_tamper_candidates():
    assert oracle.id_tamper_candidates("1001") == ["1000", "1002"]
    assert oracle.id_tamper_candidates("0") == ["1"]          # 음수 후보는 제외
    assert oracle.id_tamper_candidates("abc") == []            # 숫자 모양이 아니면 추측 안 함
    assert oracle.id_tamper_candidates("1001a") == []           # 숫자+문자 섞이면 추측 안 함


def test_id_tamper_verdict():
    big_a = "이름·주소·전화 등 긴 개인정보 " * 10
    big_t = "완전히 다른 내용의 긴 페이지 " * 10
    assert oracle.id_tamper_verdict((200, big_a), (200, big_t)) is not None
    assert oracle.id_tamper_verdict((200, big_a), (200, big_a)) is None   # 완전히 같으면 증거 아님(id 를 안 씀)
    assert oracle.id_tamper_verdict((200, big_a), (404, "")) is None       # 에러/빈 응답은 '없는 레코드'일 뿐
    assert oracle.id_tamper_verdict((200, "x"), (200, big_t)) is None      # A 본인이 정상 응답을 못 받으면 비교 자체가 무의미


# ── 가짜 서버: 로그인 + IDOR/인증우회 엔드포인트 ──────

LOGIN_FORM = ('<form action="/login.php" method="post">'
              '<input name="username"><input name="password" type="password">'
              '<input type="submit" name="Login" value="Login"></form>')


def make_server():
    sessions: dict[str, str] = {}   # sid -> username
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
            return httpx.Response(200, html=LOGIN_FORM)
        if path == "/index.php":
            return httpx.Response(200, html='<a href="/account.php?id=1001">내 계정</a>'
                                            '<a href="/report.php?id=1">리포트</a> <a href="/logout.php">Logout</a>')
        if path == "/account.php":
            # 인증 필요하지만 소유권 검사 없음 → 아무 로그인 사용자나 임의 id 조회 가능 (IDOR)
            if user_of(req) is None:
                return httpx.Response(302, headers={"location": "/login.php"})
            idv = req.url.params.get("id", "?")
            return httpx.Response(200, html=f"<h1>계정 {idv}</h1> 이름·주소·전화 등 개인정보가 길게 들어있는 페이지 " * 5)
        if path == "/report.php":
            # 인증 검사가 아예 없음 → 세션 없이도 열림 (강제 브라우징/인증 우회)
            idv = req.url.params.get("id", "?")
            return httpx.Response(200, html=f"<h1>리포트 {idv}</h1> 매출·실적 등 민감한 내부 보고 내용이 길게 들어있음 " * 5)
        if path == "/logout.php":
            return httpx.Response(302, headers={"location": "/login.php"})
        return httpx.Response(404, text="nf")

    return handler


def test_ac_findings(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/index.php]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
        "auth:\n  login_url: http://lab.test/login.php\n  username: alice\n  password: pw\n"
        "second_account:\n  login_url: http://lab.test/login.php\n  username: bob\n  password: pw\n",
        encoding="utf-8")
    cfg = load_config(p)
    handler = make_server()
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    session = Session(client, cfg.auth)
    session.login()
    # 둘째 계정(B) 쿠키 확보
    b_client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    Session(b_client, cfg.second_account).login()
    b_cookies = b_client.cookie_snapshot()

    endpoints = Crawler(client, session).crawl()
    # id 파라미터에 AC 를 붙인다
    plans = []
    for ep in endpoints:
        plans.append([{"name": pr.name, "type": "id", "by": "test", "checks": [{"code": "AC"}]}
                      for pr in ep.params if pr.name == "id"])
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"},
                  session=session, account_b_cookies=b_cookies)
    result = Engine([AccessControl()], ctx).run(endpoints, plans)

    by_kind = {f.title.split(" —")[0]: f for f in result.findings}
    # /report.php: 세션 없이도 열림 → 인증 우회(proven, 응답 비교)
    assert any("인증 우회" in f.title and f.grade == "proven" and f.proof_kind == "response" and "report" in f.url for f in result.findings)
    # /account.php: 로그인 필요하지만 B 도 접근 → IDOR(signal — 남의 데이터인지는 5단계 AI 판정)
    assert any("IDOR" in f.title and f.grade == "signal" and "account" in f.url for f in result.findings)
    # account.php 는 소유권 검사가 전혀 없어 A 자신의 세션에서 id 값만 바꿔도 같은 문제가 드러남
    # (B 세션 교체와는 다른 경로로 같은 결함을 잡은 것 — 중복이 아니라 또 다른 증거)
    assert any("id 값 변조" in f.title and f.grade == "signal" and "account" in f.url for f in result.findings)
    assert result.errors == []


def test_ac_skipped_without_second_account(tmp_path):
    # second_account 없으면 AC 는 전제 조건 미충족으로 skip
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
                 "auth:\n  login_url: http://lab.test/login.php\n  username: alice\n  password: pw\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_server()))
    session = Session(client, cfg.auth)
    session.login()
    ctx = Context(client=client, observed=list(client.observed), available={"auth"}, session=session)
    result = Engine([AccessControl()], ctx).run([], [])
    assert any(s["code"] == "AC" and "second_account" in s["reason"] for s in result.skipped)


# ── 가짜 서버: id 값 변조로만 드러나는 IDOR (A 자신의 세션, 다른 id 로 다른 사람 정보) ──

def make_server_distinct_profiles():
    sessions: dict[str, str] = {}
    counter = {"n": 0}
    profiles = {
        "1001": "이름: 앨리스, 주소: 서울시 강남구, 전화: 010-1111-2222",
        "1000": "이름: 캐롤, 주소: 부산시 해운대구, 전화: 010-3333-4444",
    }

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
            return httpx.Response(200, html=LOGIN_FORM)
        if path == "/index.php":
            return httpx.Response(200, html='<a href="/profile.php?id=1001">내 프로필</a> <a href="/logout.php">Logout</a>')
        if path == "/profile.php":
            # 소유권 검사 없이 id 가 가리키는 레코드를 그대로 돌려줌 (세션은 로그인만 확인)
            if user_of(req) is None:
                return httpx.Response(302, headers={"location": "/login.php"})
            idv = req.url.params.get("id", "?")
            info = profiles.get(idv, "해당 사용자를 찾을 수 없음")
            return httpx.Response(200, html=f"<h1>프로필 {idv}</h1> {info} 추가 안내 문단이 이어짐 " * 5)
        if path == "/logout.php":
            return httpx.Response(302, headers={"location": "/login.php"})
        return httpx.Response(404, text="nf")

    return handler


def test_id_tamper_finding(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/index.php]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
        "auth:\n  login_url: http://lab.test/login.php\n  username: alice\n  password: pw\n"
        "second_account:\n  login_url: http://lab.test/login.php\n  username: bob\n  password: pw\n",
        encoding="utf-8")
    cfg = load_config(p)
    handler = make_server_distinct_profiles()
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    session = Session(client, cfg.auth)
    session.login()
    b_client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    Session(b_client, cfg.second_account).login()
    b_cookies = b_client.cookie_snapshot()

    endpoints = Crawler(client, session).crawl()
    plans = [[{"name": pr.name, "type": "id", "by": "test", "checks": [{"code": "AC"}]}
              for pr in ep.params if pr.name == "id"] for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"},
                  session=session, account_b_cookies=b_cookies)
    result = Engine([AccessControl()], ctx).run(endpoints, plans)

    tampered = [f for f in result.findings if "id 값 변조" in f.title]
    assert len(tampered) == 1
    f = tampered[0]
    assert f.grade == "signal" and "1000" in f.evidence and "profile" in f.url
    assert result.errors == []


def test_id_tamper_not_tried_for_non_numeric_id(tmp_path):
    # id 값이 숫자가 아니면 이웃 값을 추측할 수 없어 시도 자체를 안 한다 (오탐·불필요한 요청 방지)
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/x.php":
            return httpx.Response(200, html="<p>home " * 20)
        return httpx.Response(404, text="nf")

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/x.php]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    ep = endpoints[0]
    from scanner.models import Param
    target = Target(host="lab.test", endpoint=ep, param=Param(name="id", location="query", sample_value="not-a-number"))
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"})
    assert AccessControl()._try_id_tamper(ctx, target, ep, client.get(ep.url)) is None


# ── 문자열 식별자(이메일 등) 변조: second_account.identifiers ─

def test_second_account_identifiers_loaded(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
        "auth:\n  login_url: http://lab.test/login.php\n  username: alice\n  password: pw\n"
        "second_account:\n  login_url: http://lab.test/login.php\n  username: bob\n  password: pw\n"
        "  identifiers:\n    email: bob@lab.test\n",
        encoding="utf-8")
    cfg = load_config(p)
    assert cfg.second_account.identifiers == {"email": "bob@lab.test"}


def test_second_account_identifiers_default_empty(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
        "auth:\n  login_url: http://lab.test/login.php\n  username: alice\n  password: pw\n"
        "second_account:\n  login_url: http://lab.test/login.php\n  username: bob\n  password: pw\n",
        encoding="utf-8")
    cfg = load_config(p)
    assert cfg.second_account.identifiers == {}


EMAIL_PROFILES = {
    "alice@lab.test": "<h1>프로필</h1> 이름: 앨리스, 전화: 010-1111-2222, 주소: 서울시 " * 5,
    "bob@lab.test": "<h1>프로필</h1> 이름: 밥, 전화: 010-3333-4444, 주소: 부산시 " * 5,
}


def _email_profile_handler(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/profile.php":
        email = req.url.params.get("email", "?")
        return httpx.Response(200, html=EMAIL_PROFILES.get(email, "<p>해당 사용자를 찾을 수 없음</p>"))
    return httpx.Response(404, text="nf")


def _email_target(tmp_path):
    from scanner.models import Param
    p = tmp_path / "scope.yaml"
    p.write_text('targets: ["http://lab.test/profile.php?email=alice@lab.test"]\n'
                 "allowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_email_profile_handler))
    endpoints = Crawler(client).crawl()
    ep = endpoints[0]
    target = Target(host="lab.test", endpoint=ep, param=Param(name="email", location="query", sample_value="alice@lab.test"))
    return client, ep, target


def test_id_tamper_tries_known_string_identifier(tmp_path):
    # email 은 숫자가 아니라 이웃 값을 못 추측하지만, second_account.identifiers 에 미리 적어 둔
    # 계정 B 본인 값이 있으면 그 값으로 시도한다
    client, ep, target = _email_target(tmp_path)
    respA = client.get(ep.url, params={"email": "alice@lab.test"})
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"},
                  account_b_identifiers={"email": "bob@lab.test"})
    finding = AccessControl()._try_id_tamper(ctx, target, ep, respA)
    assert finding is not None
    assert "문자열 식별자 변조" in finding.title
    assert "bob@lab.test" in finding.evidence


def test_id_tamper_string_identifier_skipped_without_config(tmp_path):
    # identifiers 가 설정돼 있지 않으면 문자열 식별자는 추측하지 않고 건너뛴다 (요청도 안 나감)
    client, ep, target = _email_target(tmp_path)
    respA = client.get(ep.url, params={"email": "alice@lab.test"})
    before = client.request_count
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"})
    assert AccessControl()._try_id_tamper(ctx, target, ep, respA) is None
    assert client.request_count == before
