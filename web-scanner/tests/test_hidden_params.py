"""숨은 파라미터 발견(OW-HP) 테스트. 가짜 서버로 확인한다."""

from types import SimpleNamespace

import httpx

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.hidden_params import HiddenParameter

DEBUG_BLOCK = ("<h1>DEBUG MODE</h1><pre>stack trace: file /var/www/app.py line 42\n"
               "locals: {secret_key: ..., db_password: ...} 디버그 정보가 길게 이어짐</pre>")


def _ctx(client):
    return Context(client=client, observed=list(client.observed), available={"auth"},
                   session=SimpleNamespace(landing_url="http://lab.test/", is_login_redirect=lambda resp: False))


def _run(tmp_path, handler, provider=None, extra_scope=""):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
                 + extra_scope, encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    ctx = _ctx(client)
    ctx.provider = provider
    return Engine([HiddenParameter()], ctx).run(endpoints, [[] for _ in endpoints])


# ── 오라클: 이름 모양 ──────────────────────────────────

def test_safe_param_name():
    assert oracle.safe_param_name("debug_mode")
    assert oracle.safe_param_name("_x")
    assert not oracle.safe_param_name("a;b")               # 구분자
    assert not oracle.safe_param_name("a b")               # 공백
    assert not oracle.safe_param_name("1abc")              # 숫자로 시작
    assert not oracle.safe_param_name("a" * 41)            # 너무 길다
    assert not oracle.safe_param_name("")


# ── 규칙(흔한 이름) 단계 ───────────────────────────────

def _debug_reacts_handler(req: httpx.Request) -> httpx.Response:
    if req.url.params.get("debug"):
        return httpx.Response(200, html=DEBUG_BLOCK)
    return httpx.Response(200, html="<p>home</p>")


def test_rule_name_found_without_llm(tmp_path):
    result = _run(tmp_path, _debug_reacts_handler)       # provider=None -> LLM 단계 없이 규칙만
    hp = [f for f in result.findings if f.code == "OW-HP"]
    assert len(hp) == 1
    assert "debug" in hp[0].title and hp[0].grade == "signal"
    assert result.errors == []


def test_no_candidate_reacts_gives_no_findings(tmp_path):
    result = _run(tmp_path, lambda req: httpx.Response(200, html="<p>home</p>"))
    assert [f for f in result.findings if f.code == "OW-HP"] == []
    assert result.errors == []


def test_existing_param_not_retried(tmp_path):
    # 폼에 이미 'debug' 가 있으면(크롤러가 이미 안다) 숨은 파라미터로 다시 보고하지 않는다
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/" and req.method == "GET":
            return httpx.Response(200, html='<a href="/x?debug=0">x</a>')
        if req.url.path == "/x":
            return httpx.Response(200, html=DEBUG_BLOCK if req.url.params.get("debug") else "<p>home</p>")
        return httpx.Response(404)
    result = _run(tmp_path, handler)
    assert [f for f in result.findings if f.code == "OW-HP" and "debug" in f.title] == []


# ── LLM 단계 ──────────────────────────────────────────

class FakeLLM:
    name, disabled = "fake", False

    def __init__(self, answer):
        self.answer = answer
        self.prompts = []

    def ask(self, prompt):
        self.prompts.append(prompt)
        return self.answer


def _secretflag_handler(req: httpx.Request) -> httpx.Response:
    if req.url.params.get("secretflag"):
        return httpx.Response(200, html=DEBUG_BLOCK)
    return httpx.Response(200, html="<p>home</p>")


def test_llm_candidate_found(tmp_path):
    # secretflag 는 흔한 이름 목록에 없음 -> LLM 제안이 있어야만 찾는다
    result = _run(tmp_path, _secretflag_handler, provider=FakeLLM('["secretflag", "other"]'))
    hp = [f for f in result.findings if f.code == "OW-HP"]
    assert len(hp) == 1 and "secretflag" in hp[0].title


def test_llm_candidate_without_llm_misses(tmp_path):
    result = _run(tmp_path, _secretflag_handler, provider=None)
    assert [f for f in result.findings if f.code == "OW-HP"] == []


def test_llm_unsafe_name_is_dropped(tmp_path):
    # 공격 문자가 섞인 '이름' 은 허용 모양이 아니라서 보내지 않는다 (요청 자체가 안 나감)
    sent = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append(dict(req.url.params))
        return httpx.Response(200, html="<p>home</p>")

    provider = FakeLLM('["a; rm -rf /", "ok_name"]')
    _run(tmp_path, handler, provider=provider)
    all_keys = {k for q in sent for k in q}
    assert "ok_name" in all_keys                               # 안전한 이름은 보냄
    assert not any(";" in k or " " in k for k in all_keys)      # 위험한 이름은 아예 전송되지 않음


def test_llm_candidate_not_called_when_unusable(tmp_path):
    class Disabled(FakeLLM):
        def __init__(self):
            super().__init__("")
            self.disabled = True
        def ask(self, prompt):
            raise AssertionError("꺼진 provider 는 부르면 안 된다")
    _run(tmp_path, _secretflag_handler, provider=Disabled())


# ── 안전: POST 폼은 submit_forms 꺼져 있으면 건너뜀 ────

def test_post_form_without_submit_forms_is_skipped(tmp_path):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/" and req.method == "GET":
            return httpx.Response(200, html='<form action="/x" method="post">'
                                            '<input type="submit" name="go" value="go"></form>')
        return httpx.Response(200, html="ok")
    result = _run(tmp_path, handler)                       # submit_forms 기본 false
    assert [f for f in result.findings if f.code == "OW-HP"] == []
    assert result.errors == []


# ── 2단계: 찾은 파라미터를 기존 점검에 되먹이기 ──────────

def test_discovered_param_is_added_to_endpoint(tmp_path):
    """숨은 파라미터를 찾으면 그 엔드포인트의 params 에 더해진다 (XS·SI 등이 나중에 대상으로 볼 수 있게)."""
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_debug_reacts_handler))
    endpoints = Crawler(client).crawl()
    ctx = _ctx(client)
    Engine([HiddenParameter()], ctx).run(endpoints, [[] for _ in endpoints])
    names = {p_.name for e in endpoints for p_ in e.params}
    assert "debug" in names


def _hp_sqli_handler(req: httpx.Request) -> httpx.Response:
    """/list 는 크롤링 링크에 mode 가 없어 숨어 있지만(COMMON_NAMES 에 있어 LLM 없이도 찾음),
    mode 를 넣으면 불리언 기반 SQLi 로 걸린다."""
    if req.url.path == "/":
        return httpx.Response(200, html='<a href="/list">목록</a>')
    if req.url.path == "/list":
        mode = req.url.params.get("mode")
        if mode is None:
            return httpx.Response(200, html="<p>전체 목록 10건</p>")
        if mode.lower().endswith("and 1=2"):
            return httpx.Response(200, html="<p>조회 결과 없음</p>")
        return httpx.Response(200, html="<p>상품 A — 재고 있음</p>")
    return httpx.Response(404)


def test_hidden_param_feeds_into_sqli(tmp_path):
    """OW-HP 가 찾은 'id' 가 2단계 되먹임으로 SI 점검까지 탄다 (규칙만, LLM provider 없이도)."""
    from scanner.llm.planner import classify_endpoint, classify_params
    from scanner.llm.provider import NoLLM
    from scanner.verify.checks.sqli import SQLInjection

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_hp_sqli_handler))
    endpoints = Crawler(client).crawl()
    no_llm = NoLLM()
    plans = [classify_endpoint(ep, no_llm) for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed), provider=None)

    result = Engine([HiddenParameter(), SQLInjection()], ctx).run(
        endpoints, plans,
        discovery_codes=frozenset({"OW-HP"}),
        reclassify=lambda ep, new_params: classify_params(ep, new_params, no_llm),
    )

    hp = [f for f in result.findings if f.code == "OW-HP"]
    assert len(hp) == 1 and "mode" in hp[0].title

    si = [f for f in result.findings if f.code == "SI"]
    assert len(si) == 1
    assert si[0].grade == "proven" and si[0].param == "mode"
    assert result.errors == []


def test_sibling_endpoint_param_is_not_hidden(tmp_path):
    """같은 주소가 파라미터 조합만 다르게 두 엔드포인트로 잡힐 때(list?cat=.. / list?cat=..&sort=..),
    형제에 이미 있는 sort 를 '숨은 파라미터' 로 다시 찾지 않는다 (JW SHOP 에서 SI 중복 발견의 원인)."""
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<a href="/list?cat=a">a</a> <a href="/list?cat=a&sort=price">s</a>')
        if req.url.path == "/list":
            sort = req.url.params.get("sort", "")
            rows = ["상품A 1000원", "상품B 3000원", "상품C 2000원"]
            return httpx.Response(200, html="<ul>" + "".join(f"<li>{r}</li>" for r in (sorted(rows) if sort else rows[::-1]))
                                  + ("<p>정렬 적용됨</p>" if sort else "") + "</ul>")
        return httpx.Response(404)

    # sort 는 흔한 이름 목록에 없어 JW SHOP 에서처럼 LLM 이 제안하는 상황을 흉내 낸다
    result = _run(tmp_path, handler, provider=FakeLLM('["sort"]'))
    assert [f for f in result.findings if "sort" in f.evidence] == []
    assert result.errors == []


def test_unstable_response_gives_no_findings(tmp_path):
    """요청마다 내용이 달라지는 응답(캡차 등)에선 '응답이 달라짐' 이 증거가 못 된다 — 오탐 20개+ 방지 (Juice Shop 실측)."""
    import itertools
    counter = itertools.count()

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<a href="/captcha?x=1">c</a>')
        # 요청마다 완전히 다른 긴 본문 (캡차 이미지·토큰처럼)
        n = next(counter)
        return httpx.Response(200, text="".join(f"{(n * 7919 + i * 104729) % 1000003:x}" for i in range(400)))

    result = _run(tmp_path, handler)
    assert [f for f in result.findings if f.code == "OW-HP"] == []
    assert result.errors == []


def test_moderately_noisy_response_gives_no_findings(tmp_path):
    """캡차처럼 '조금씩' 달라지는 응답(고정 틀 + 매번 다른 일부)에서 이름마다 오탐이 나지 않는다.
    두 번 비교(기준 vs 같은 요청 재전송)만으로는 우연히 비슷하게 나와 통과했던 경우 — Juice Shop /rest/captcha/ 실측."""
    import random
    rng = random.Random(7)
    frame = "<svg>" + "".join(f"<path d='M{i} {i * 3} L{i * 7} {i * 2}'/>" for i in range(60)) + "</svg>"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<a href="/captcha?x=1">c</a>')
        noise = "".join(rng.choice("abcdef0123456789") for _ in range(rng.randint(300, 700)))
        return httpx.Response(200, text=frame + f"<text>{noise}</text>")

    result = _run(tmp_path, handler)
    assert [f for f in result.findings if f.code == "OW-HP"] == []
    assert result.errors == []


def test_same_hidden_name_not_reported_twice_on_sibling_endpoints(tmp_path):
    """같은 주소가 파라미터 조합만 다르게 두 엔드포인트로 잡혀도, 숨은 파라미터는 한 번만 보고한다."""
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<a href="/who">a</a> <a href="/who?fields=1">b</a>')
        if req.url.params.get("debug"):
            return httpx.Response(200, text="DEBUG " + "trace line\n" * 80)
        return httpx.Response(200, text="plain page")

    result = _run(tmp_path, handler)
    assert len([f for f in result.findings if f.code == "OW-HP" and "debug" in f.title]) == 1
