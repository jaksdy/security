"""AI 판정 장치(ai_judge) 테스트. 실제 LLM 없이 '정해진 답' 을 주는 가짜 provider 로 네 관문을 확인한다.

핵심 보증
  - 네 관문(근거 인용·다수결·반박·재현)을 모두 통과해야만 ai_judged
  - 응답에 없는 문장을 근거로 지어내면(인용 무효) 탈락 → signal 유지
  - 반박이 오탐 근거를 대면 탈락, 재현했을 때 인용이 사라지면 탈락
  - AC(IDOR)·CF 점검에 붙여 통과/탈락이 등급에 반영되는지
"""

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.auth import Session
from scanner.verify import Context, Engine
from scanner.verify import ai_judge
from scanner.verify.base import Finding
from scanner.verify.checks.access import AccessControl
from scanner.verify.checks.session import Csrf

from test_access import make_server, make_server_distinct_profiles


class ScriptProvider:
    """prompt 를 보고 판정/반박 답을 돌려주는 가짜 LLM. 판정은 k번 같은 답을 준다."""
    name = "fake"
    model = "test"
    disabled = False

    def __init__(self, judge, rebuttal='{"false_positive": false, "reason": "근거 없음", "quotes": []}'):
        self.judge, self.rebuttal = judge, rebuttal
        self.asks = 0

    def ask(self, prompt):
        self.asks += 1
        return self.rebuttal if "false_positive" in prompt else self.judge


EX = [ai_judge.Exhibit("R1", "응답", "비밀 주문 내역: 홍길동 서울시 010-1234-5678 결제 50000원")]
VULN = '{"verdict": "vulnerable", "reason": "남의 주문·연락처가 보임", "quotes": [{"exhibit": "R1", "text": "홍길동 서울시 010-1234-5678"}]}'


# ── 단위: 인용 검증 ──────────────────────────────────

def test_quotes_valid():
    ex = {"R1": "비밀 주문 내역: 홍길동 서울시"}
    assert ai_judge.quotes_valid([{"exhibit": "R1", "text": "홍길동 서울시"}], ex)
    assert not ai_judge.quotes_valid([{"exhibit": "R1", "text": "없는 문장"}], ex)   # 자료에 없음
    assert not ai_judge.quotes_valid([{"exhibit": "R9", "text": "홍길동"}], ex)      # 없는 자료 id
    assert not ai_judge.quotes_valid([], ex)                                          # 빈 인용


# ── 단위: 네 관문 ────────────────────────────────────

def test_judge_accepts_when_all_gates_pass():
    rec = ai_judge.judge(ScriptProvider(VULN), "남의 데이터인가?", EX, "fake:test", k=3)
    assert rec["accepted"] and rec["stage"] == "accepted" and rec["verdict"] == "vulnerable"
    assert len(rec["votes"]) == 3


def test_judge_rejects_fabricated_quote():
    bad = '{"verdict": "vulnerable", "reason": "x", "quotes": [{"exhibit": "R1", "text": "응답에 없는 말"}]}'
    rec = ai_judge.judge(ScriptProvider(bad), "q", EX, "fake:test", k=3)
    assert not rec["accepted"] and rec["stage"] == "votes"   # 인용이 무효라 vulnerable 로 안 침


def test_judge_rejects_when_votes_disagree():
    one_unsure = '{"verdict": "unsure", "reason": "모르겠음", "quotes": []}'
    # 첫 답만 vulnerable, 나머지는 unsure 가 되도록 번갈아… 여기선 전부 unsure 로 간단히
    rec = ai_judge.judge(ScriptProvider(one_unsure), "q", EX, "fake:test", k=3)
    assert not rec["accepted"] and rec["stage"] == "votes"


def test_judge_rejects_by_rebuttal():
    reb = '{"false_positive": true, "reason": "공개 공지라 누구나 봄", "quotes": [{"exhibit": "R1", "text": "홍길동 서울시"}]}'
    rec = ai_judge.judge(ScriptProvider(VULN, rebuttal=reb), "q", EX, "fake:test", k=3)
    assert not rec["accepted"] and rec["stage"] == "rebuttal"


def test_judge_rejects_by_reproduce():
    # 재현했을 때 자료가 바뀌어 인용 문장이 사라지면 탈락
    rec = ai_judge.judge(ScriptProvider(VULN), "q", EX, "fake:test", k=3,
                         reproduce=lambda: {"R1": "이번엔 아무 내용 없음"})
    assert not rec["accepted"] and rec["stage"] == "reproduce"


def test_judge_accepts_with_reproduce_stable():
    rec = ai_judge.judge(ScriptProvider(VULN), "q", EX, "fake:test", k=3,
                         reproduce=lambda: {"R1": "비밀 주문 내역: 홍길동 서울시 010-1234-5678 결제 50000원"})
    assert rec["accepted"]


# ── 단위: apply() ────────────────────────────────────

def test_apply_accepted_and_rejected():
    f = Finding(code="AC", url="u", title="원래 제목", evidence="근거", grade="signal")
    ai_judge.apply(f, {"accepted": True, "verdict": "vulnerable", "reason": "r", "model": "fake:test",
                       "votes": [1, 2, 3], "quotes": [{"exhibit": "R1", "text": "홍길동"}]}, "새 제목")
    assert f.grade == "ai_judged" and f.title == "새 제목" and "AI 판정" in f.evidence and f.ai

    g = Finding(code="AC", url="u", title="t", evidence="e", grade="signal")
    ai_judge.apply(g, {"accepted": False, "stage": "rebuttal", "verdict": "not_vulnerable", "reason": "공개 정보",
                       "model": "fake:test"}, "새 제목")
    assert g.grade == "signal" and g.note["verdict"] == "unlikely" and g.ai is None


# ── 통합: AC(IDOR) ───────────────────────────────────

def _run_ac(tmp_path, provider):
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
    b_client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    Session(b_client, cfg.second_account).login()
    endpoints = Crawler(client, session).crawl()
    plans = [[{"name": pr.name, "type": "id", "by": "t", "checks": [{"code": "AC"}]}
              for pr in ep.params if pr.name == "id"] for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"},
                  session=session, account_b_cookies=b_client.cookie_snapshot(), provider=provider,
                  account_names={"A": "alice", "B": "bob"})
    return Engine([AccessControl()], ctx).run(endpoints, plans)


def test_ac_idor_becomes_ai_judged(tmp_path):
    # account.php 응답에 있는 문장을 인용 (make_server: "이름·주소·전화 등 개인정보가 길게 들어있는 페이지")
    judge = ('{"verdict": "vulnerable", "reason": "B 가 A 의 개인정보를 봄", '
             '"quotes": [{"exhibit": "R2", "text": "개인정보가 길게 들어있는"}]}')
    result = _run_ac(tmp_path, ScriptProvider(judge))
    idor = next(f for f in result.findings if "account" in f.url)
    assert idor.grade == "ai_judged" and "IDOR" in idor.title and idor.ai["accepted"]
    # 인증 우회(report.php)는 AI 판정과 무관하게 proven 그대로
    assert any(f.grade == "proven" and "report" in f.url for f in result.findings)


def test_ac_idor_stays_signal_when_model_unsure(tmp_path):
    result = _run_ac(tmp_path, ScriptProvider('{"verdict": "unsure", "reason": "모르겠음", "quotes": []}'))
    idor = next(f for f in result.findings if "account" in f.url)
    assert idor.grade == "signal" and idor.note is not None   # 등급 안 올라감, 참고 의견만


# ── 통합: AC(id 값 변조) ─────────────────────────────

def _run_ac_id_tamper(tmp_path, provider):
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
    endpoints = Crawler(client, session).crawl()
    plans = [[{"name": pr.name, "type": "id", "by": "t", "checks": [{"code": "AC"}]}
              for pr in ep.params if pr.name == "id"] for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed), available={"auth", "second_account"},
                  session=session, account_b_cookies=b_client.cookie_snapshot(), provider=provider,
                  account_names={"A": "alice", "B": "bob"})
    return Engine([AccessControl()], ctx).run(endpoints, plans)


def test_ac_id_tamper_becomes_ai_judged(tmp_path):
    # profile.php 응답에 있는 문장을 인용 (make_server_distinct_profiles: id=1000 은 캐롤의 정보)
    judge = ('{"verdict": "vulnerable", "reason": "같은 세션에서 id 만 바꿔 다른 사람 정보를 봄", '
             '"quotes": [{"exhibit": "R2", "text": "이름: 캐롤"}]}')
    result = _run_ac_id_tamper(tmp_path, ScriptProvider(judge))
    f = next(x for x in result.findings if "id 값 변조" in x.title)
    assert f.grade == "ai_judged" and f.ai["accepted"]


def test_ac_id_tamper_stays_signal_when_model_unsure(tmp_path):
    result = _run_ac_id_tamper(tmp_path, ScriptProvider('{"verdict": "unsure", "reason": "모르겠음", "quotes": []}'))
    f = next(x for x in result.findings if "id 값 변조" in x.title)
    assert f.grade == "signal" and f.note is not None


# ── 통합: CF(중요 요청 판정) ─────────────────────────

CF_INDEX = ('<form action="/order_new.php" method="post">'
            '<input name="productId" value="9"><input name="qty" value="1">'
            '<input type="submit" name="buy" value="주문"></form>')


def _run_cf(tmp_path, provider):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n", encoding="utf-8")
    cfg = load_config(p)

    def handler(req):
        if req.url.path == "/":
            return httpx.Response(200, html=CF_INDEX, headers={"set-cookie": "JSESSIONID=x; Path=/"})
        return httpx.Response(200, html="ok")

    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [[] for _ in endpoints]
    ctx = Context(client=client, observed=list(client.observed), provider=provider, available={"auth"})
    return Engine([Csrf()], ctx).run(endpoints, plans)


def test_cf_important_request_becomes_ai_judged(tmp_path):
    # 요청 자료(R1)에 있는 경로·파라미터를 인용
    judge = ('{"verdict": "vulnerable", "reason": "주문 확정 요청이라 CSRF 보호 필요", '
             '"quotes": [{"exhibit": "R1", "text": "order_new.php"}]}')
    result = _run_cf(tmp_path, ScriptProvider(judge))
    cf = next(f for f in result.findings if f.code == "CF")
    assert cf.grade == "ai_judged" and "중요" in cf.title


def test_cf_unimportant_stays_signal(tmp_path):
    result = _run_cf(tmp_path, ScriptProvider('{"verdict": "not_vulnerable", "reason": "장바구니 수준", "quotes": []}'))
    cf = next(f for f in result.findings if f.code == "CF")
    assert cf.grade == "signal" and cf.note["verdict"] == "unlikely"


# ── 통합: CC(쿠키 변조 — 권한 상승 판정) ─────────────

def _cc_handler(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/app":
        role = ""
        for part in req.headers.get("cookie", "").split(";"):
            if part.strip().startswith("role="):
                role = part.strip()[5:]
        if role == "admin":
            return httpx.Response(200, html="<h1>ADMIN PANEL</h1> 관리자 전용 기능이 모두 보입니다")
        return httpx.Response(200, html="<p>일반 사용자 홈</p>")
    return httpx.Response(404, text="nf")


def _run_cc(tmp_path, provider):
    from types import SimpleNamespace
    from scanner.verify.checks.logic import CookieTampering

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/app]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_cc_handler))
    client.set_cookie("role", "user", "http://lab.test/app")
    client.get("http://lab.test/app")
    ctx = Context(client=client, observed=list(client.observed), available={"auth"}, provider=provider,
                  session=SimpleNamespace(landing_url="http://lab.test/app"))
    return Engine([CookieTampering()], ctx).run([], [])


def test_cc_privilege_escalation_becomes_ai_judged(tmp_path):
    judge = ('{"verdict": "vulnerable", "reason": "관리자 전용 기능이 새로 보임", '
             '"quotes": [{"exhibit": "R2", "text": "관리자 전용 기능이 모두 보입니다"}]}')
    result = _run_cc(tmp_path, ScriptProvider(judge))
    cc = next(f for f in result.findings if f.code == "CC")
    assert cc.grade == "ai_judged" and "권한 상승" in cc.title


def test_cc_harmless_diff_stays_signal(tmp_path):
    result = _run_cc(tmp_path, ScriptProvider('{"verdict": "not_vulnerable", "reason": "그냥 다른 홈 화면", "quotes": []}'))
    cc = next(f for f in result.findings if f.code == "CC")
    assert cc.grade == "signal" and cc.note is not None


# ── 통합: AE(관리자 페이지 노출 판정) ────────────────

def _ae_handler(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/admin":
        return httpx.Response(200, html='<form><input type="password" name="pw"></form> 사용자 관리·설정 변경')
    return httpx.Response(404, text="nf")


def _run_ae(tmp_path, provider):
    from scanner.verify.checks.server import AdminPageExposed

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_ae_handler))
    endpoints = Crawler(client).crawl()
    ctx = Context(client=client, observed=list(client.observed), provider=provider)
    return Engine([AdminPageExposed()], ctx).run(endpoints, [[] for _ in endpoints])


def test_ae_admin_panel_becomes_ai_judged(tmp_path):
    judge = ('{"verdict": "vulnerable", "reason": "관리자 전용 기능으로 들어가는 로그인 화면", '
             '"quotes": [{"exhibit": "R1", "text": "사용자 관리·설정 변경"}]}')
    result = _run_ae(tmp_path, ScriptProvider(judge))
    ae = next(f for f in result.findings if f.code == "AE")
    assert ae.grade == "ai_judged" and "관리자 전용" in ae.title


def test_ae_public_login_stays_signal(tmp_path):
    result = _run_ae(tmp_path, ScriptProvider('{"verdict": "not_vulnerable", "reason": "일반 로그인 화면", "quotes": []}'))
    ae = next(f for f in result.findings if f.code == "AE")
    assert ae.grade == "signal" and ae.note is not None


# ── 통합: IL(본문 개인정보 — 진짜 유출인지 판정) ──────

def _il_handler(req: httpx.Request) -> httpx.Response:
    return httpx.Response(200, html="<p>주민 900101-1234568 안내</p>")


def _run_il(tmp_path, provider):
    from scanner.verify.checks.content import InformationLeak

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_il_handler))
    endpoints = Crawler(client).crawl()
    ctx = Context(client=client, observed=list(client.observed), provider=provider)
    return Engine([InformationLeak()], ctx).run(endpoints, [[] for _ in endpoints])


def test_il_real_pii_becomes_ai_judged(tmp_path):
    judge = ('{"verdict": "vulnerable", "reason": "실제 주민등록번호로 보임", '
             '"quotes": [{"exhibit": "R1", "text": "주민등록번호 900101-1******"}]}')
    result = _run_il(tmp_path, ScriptProvider(judge))
    il = next(f for f in result.findings if f.code == "IL")
    assert il.grade == "ai_judged" and "개인정보" in il.title   # 통과하면 제목이 바뀐다


def test_il_dummy_value_stays_signal(tmp_path):
    result = _run_il(tmp_path, ScriptProvider('{"verdict": "not_vulnerable", "reason": "연습용 더미값으로 보임", "quotes": []}'))
    il = next(f for f in result.findings if f.code == "IL")
    assert il.grade == "signal" and "본문" in il.title and il.note is not None
