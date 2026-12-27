"""⑥ 세션 재로그인(SessionKeeper) 테스트.

느린 LLM 때문에 검증이 길어지면 세션이 만료돼 AC·IS 를 놓치던 문제를 재현하고, 고쳐졌는지 확인한다.
가짜 서버는 세션을 마음대로 '만료'시킬 수 있다 (sessions 에서 지우면 그 쿠키는 더는 안 통함).
"""

from urllib.parse import parse_qs

import httpx

from scanner.auth import Session, SessionKeeper
from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.verify import Context, Engine
from scanner.verify.checks.access import AccessControl

LOGIN_FORM = ('<form action="/login.php" method="post">'
              '<input name="username"><input name="password" type="password">'
              '<input type="submit" name="Login" value="Login"></form>')


class Lab:
    """로그인·IDOR 가 있는 가짜 서버. expire(user) 로 그 사용자의 세션을 끊는다."""

    def __init__(self):
        self.sessions: dict[str, str] = {}   # sid -> username
        self.n = 0
        self.logins: list[str] = []
        self.refuse_login = False            # True 면 로그인 실패 (재로그인 실패 시험용)

    def expire(self, user: str) -> None:
        for sid in [s for s, u in self.sessions.items() if u == user]:
            del self.sessions[sid]

    def user_of(self, req) -> str | None:
        for part in req.headers.get("cookie", "").split(";"):
            if part.strip().startswith("SID="):
                return self.sessions.get(part.strip()[4:])
        return None

    def handler(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/login.php":
            if req.method == "POST" and not self.refuse_login:
                user = parse_qs(req.content.decode()).get("username", ["?"])[0]
                self.n += 1
                sid = f"sid{self.n}"
                self.sessions[sid] = user
                self.logins.append(user)
                return httpx.Response(302, headers={"location": "/index.php", "set-cookie": f"SID={sid}; Path=/"})
            return httpx.Response(200, html=LOGIN_FORM)
        if self.user_of(req) is None:                 # 아래는 전부 로그인 필요
            return httpx.Response(302, headers={"location": "/login.php"})
        if path == "/index.php":
            return httpx.Response(200, html='<a href="/account.php?id=1001">내 계정</a>')
        if path == "/account.php":                    # 소유권 검사 없음 → IDOR
            idv = req.url.params.get("id", "?")
            return httpx.Response(200, html=f"<h1>계정 {idv}</h1> 이름·주소·전화 등 개인정보 " * 8)
        return httpx.Response(404, text="nf")


class Clock:
    """가짜 시계. now 를 직접 옮겨 '시간이 흘렀다' 를 흉내 낸다."""
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def setup(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "targets: [http://lab.test/index.php]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
        "auth:\n  login_url: http://lab.test/login.php\n  username: alice\n  password: pw\n"
        "second_account:\n  login_url: http://lab.test/login.php\n  username: bob\n  password: pw\n",
        encoding="utf-8")
    cfg = load_config(p)
    lab = Lab()
    a = Session(ScopedClient(cfg, transport=httpx.MockTransport(lab.handler)), cfg.auth)
    b = Session(ScopedClient(cfg, transport=httpx.MockTransport(lab.handler)), cfg.second_account)
    a.login()
    b.login()
    return lab, a, b


def ac_plans(endpoints):
    return [[{"name": pr.name, "type": "id", "by": "test", "checks": [{"code": "AC"}]}
             for pr in ep.params if pr.name == "id"] for ep in endpoints]


# ── SessionKeeper 단독 ───────────────────────────────

def test_no_check_before_interval(tmp_path):
    # 간격(interval) 전에는 확인 요청을 보내지 않는다 (점검마다 요청이 늘지 않게)
    lab, a, b = setup(tmp_path)
    clock = Clock()
    keeper = SessionKeeper(a, b, interval=120, clock=clock)
    before = a.client.request_count
    clock.now = 60
    assert keeper.ensure() is False
    assert a.client.request_count == before


def test_relogin_expired_b(tmp_path):
    # B 세션만 만료 → 간격이 지나면 B 만 다시 로그인, A 는 그대로
    lab, a, b = setup(tmp_path)
    clock = Clock()
    keeper = SessionKeeper(a, b, interval=120, clock=clock)
    lab.expire("bob")
    clock.now = 200
    assert keeper.ensure(before="AC") is True
    assert lab.logins == ["alice", "bob", "bob"]
    assert keeper.events == [{"account": "B", "before": "AC", "ok": True}]
    assert b.is_authenticated()


def test_relogin_failure_disables_account(tmp_path):
    # 재로그인이 실패해도 예외로 검증을 멈추지 않고, 그 계정은 더 시도하지 않는다
    lab, a, b = setup(tmp_path)
    keeper = SessionKeeper(a, b, interval=0)
    lab.expire("alice")
    lab.refuse_login = True
    assert keeper.ensure() is False
    assert "A" in keeper.disabled
    assert keeper.events[0] == {"account": "A", "before": "", "ok": False}
    n = len(lab.logins)
    keeper.ensure()                       # 다시 불러도 A 재로그인 시도 안 함
    assert len(lab.logins) == n


# ── 엔진 연동: 실제 미탐 재현 → 수정 확인 ─────────────

def test_expired_b_misses_idor_without_keeper(tmp_path):
    # 고치기 전 상태 재현: B 쿠키가 만료된 채로 AC 를 돌리면 "B 세션 교체" 경로는 막힘으로 보여 그 경로만 놓친다.
    # (id 값 변조 경로는 A 자신의 세션만 쓰므로 B 만료와 무관하게 그대로 잡아낸다 — 이번에 더 튼튼해진 부분)
    lab, a, b = setup(tmp_path)
    endpoints = Crawler(a.client, a).crawl()
    b_cookies = b.client.cookie_snapshot()
    lab.expire("bob")
    ctx = Context(client=a.client, observed=list(a.client.observed), available={"auth", "second_account"},
                  session=a, account_b_cookies=b_cookies)
    result = Engine([AccessControl()], ctx).run(endpoints, ac_plans(endpoints))
    assert not any(f.title == "접근 제어 미흡 — IDOR 의심" for f in result.findings)
    assert any("IDOR" in f.title and "id 값 변조" in f.title for f in result.findings)


def test_keeper_restores_idor_detection(tmp_path):
    # 같은 상황에서 keeper 가 있으면: 점검 전에 B 만료 감지 → 재로그인 → 새 쿠키로 IDOR 탐지
    lab, a, b = setup(tmp_path)
    endpoints = Crawler(a.client, a).crawl()
    old_b = b.client.cookie_snapshot()
    lab.expire("bob")
    clock = Clock()
    keeper = SessionKeeper(a, b, interval=120, clock=clock)
    clock.now = 1000                      # 긴 시간이 흐른 뒤
    ctx = Context(client=a.client, observed=list(a.client.observed), available={"auth", "second_account"},
                  session=a, account_b_cookies=old_b, keeper=keeper)
    result = Engine([AccessControl()], ctx).run(endpoints, ac_plans(endpoints))
    # B 세션 교체 경로가 실제로 복구됐는지(= 재로그인 효과) 확인 — id 값 변조 경로는 keeper 와 무관하게 늘 잡히므로 뺀다
    assert any(f.title == "접근 제어 미흡 — IDOR 의심" and "account" in f.url for f in result.findings)
    assert result.relogins == [{"account": "B", "before": "AC", "ok": True}]
    assert result.errors == []
