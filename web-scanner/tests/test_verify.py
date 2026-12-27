"""검증 엔진 테스트.

1) oracle 판정 함수: 입력만 주고 결과 확인 (서버 필요 없음)
2) 엔진 + 헤더 점검: 가짜 서버를 크롤링한 뒤 --verify 와 같은 흐름으로 실행
"""

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.llm.planner import classify_endpoint
from scanner.llm.provider import get_provider
from scanner.verify import Check, Context, Engine
from scanner.verify import oracle
from scanner.verify.checks import all_checks

# ── 1) oracle ────────────────────────────────────────

def test_security_headers_all_present_is_clean():
    headers = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "strict-transport-security": "max-age=31536000",
        "referrer-policy": "no-referrer",
    }
    # frame-ancestors 가 있으면 X-Frame-Options 가 없어도 괜찮다
    assert oracle.security_header_issues(headers, is_https=True) == []


def test_hsts_only_required_on_https():
    assert not any("Strict-Transport" in i for i in oracle.security_header_issues({}, is_https=False))
    assert any("Strict-Transport" in i for i in oracle.security_header_issues({}, is_https=True))


def test_parse_set_cookie():
    name, attrs = oracle.parse_set_cookie("PHPSESSID=abc; path=/; HttpOnly; SameSite=Lax")
    assert name == "PHPSESSID"
    assert attrs == {"path": "/", "httponly": "", "samesite": "Lax"}


@pytest.mark.parametrize("raw, https, expected", [
    ("PHPSESSID=a; path=/", False, ["HttpOnly 없음", "SameSite 없음"]),
    ("PHPSESSID=a; HttpOnly; SameSite=Lax", False, []),
    ("PHPSESSID=a; HttpOnly; SameSite=Lax", True, ["Secure 없음"]),
    ("theme=dark", False, []),  # 세션 쿠키가 아니면 따지지 않음
])
def test_cookie_flag_issues(raw, https, expected):
    assert oracle.cookie_flag_issues(raw, https) == expected


def test_plaintext_credential():
    assert oracle.plaintext_credential_issue("http://a/login", ["text", "password"])
    assert oracle.plaintext_credential_issue("https://a/login", ["text", "password"]) is None
    assert oracle.plaintext_credential_issue("http://a/search", ["text"]) is None


def test_https_redirect_enforced():
    redirect = httpx.Response(302, headers={"location": "https://a/login"})
    assert oracle.https_redirect_enforced(redirect)
    relative = httpx.Response(302, headers={"location": "/login"})   # 스킴 안 바뀜 -> 강제 아님
    assert not oracle.https_redirect_enforced(relative)
    ok_over_http = httpx.Response(200)                               # 리다이렉트 자체가 없음
    assert not oracle.https_redirect_enforced(ok_over_http)


# ── 2) 엔진 + 헤더 점검 ───────────────────────────────

SCOPE = """\
targets: [http://lab.test/]
allowed_hosts: [lab.test]
max_requests_per_second: 1000
"""

INDEX = """<a href="/search?q=a">검색</a>
<form action="/login" method="post"><input name="user"><input name="pw" type="password"></form>"""


def fake_server(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/":
        # 보안 헤더 하나도 없음 + 세션 쿠키에 속성 없음
        return httpx.Response(200, html=INDEX, headers={"set-cookie": "PHPSESSID=x1; path=/"})
    if req.url.path == "/search":
        return httpx.Response(200, html="<p>결과</p>", headers={"x-content-type-options": "nosniff"})
    return httpx.Response(404, text="not found")


def crawl_and_verify(tmp_path, checks, available=frozenset()):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE, encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(fake_server))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed), available=set(available))
    before = client.request_count
    result = Engine(checks, ctx).run(endpoints, plans)
    return result, client.request_count - before


def test_header_checks_find_issues_without_new_requests(tmp_path):
    header_checks = [c for c in all_checks() if c.code in ("OW-SH", "OW-CK", "SN")]
    result, extra_requests = crawl_and_verify(tmp_path, header_checks)
    codes = [f.code for f in result.findings]
    titles = [f.title for f in result.findings]

    assert extra_requests == 0                     # 헤더 점검은 새 요청을 보내지 않는다
    assert "OW-SH" in codes and "OW-CK" in codes and "SN" in codes
    assert any("PHPSESSID" in t for t in titles)
    # nosniff 는 /search 에만 있으므로 2페이지 중 1페이지에서만 문제
    nosniff = next(f for f in result.findings if "nosniff" in f.title)
    assert "2개 중 1개" in nosniff.evidence
    # 사이트 단위 점검은 호스트당 한 번 → 같은 문제가 페이지마다 반복 보고되지 않음
    assert len([t for t in titles if t.startswith("Content-Security-Policy")]) == 1
    assert result.errors == []


LOGIN_FORM_HTTPS = '<form action="/login" method="post"><input name="user"><input name="pw" type="password"></form>'


def _https_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [https://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    return load_config(p)


def _run_sn_https(tmp_path, handler):
    from scanner.verify.checks.headers import PlaintextCredential
    cfg = _https_scope(tmp_path)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    ctx = Context(client=client, observed=list(client.observed))
    return Engine([PlaintextCredential()], ctx).run(endpoints, plans)


def test_sn_https_enforced_is_clean(tmp_path):
    # /login 은 http:// 로 가면 https:// 로 리다이렉트됨 -> 강제됨, 발견 없음
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html=LOGIN_FORM_HTTPS)
        if req.url.path == "/login":
            if req.url.scheme == "http":
                return httpx.Response(302, headers={"location": "https://lab.test/login"})
            return httpx.Response(200, html="<p>ok</p>")
        return httpx.Response(404)

    result = _run_sn_https(tmp_path, handler)
    assert [f for f in result.findings if "HTTPS 강제" in f.title] == []
    assert result.errors == []


def test_sn_https_not_enforced_is_found(tmp_path):
    # /login 이 http:// 로도 그냥 열림 -> 강제 안 됨
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html=LOGIN_FORM_HTTPS)
        if req.url.path == "/login":
            return httpx.Response(200, html="<p>ok</p>")
        return httpx.Response(404)

    result = _run_sn_https(tmp_path, handler)
    f = next(f for f in result.findings if "HTTPS 강제" in f.title)
    assert "http://lab.test/login" in f.evidence
    assert result.errors == []


def test_finding_has_catalog_tags(tmp_path):
    result, _ = crawl_and_verify(tmp_path, all_checks())
    d = next(f for f in result.findings if f.code == "SN").to_dict()
    assert d["kisa"] == ["SN"] and d["owasp"] == ["A04"] and d["severity"] == "상"


def test_finding_note_default_and_attach():
    from scanner.verify.base import Finding
    f = Finding(code="SI", url="http://a.test/x", title="t", evidence="e", grade="signal")
    # 기본은 모델 의견 없음
    assert f.note is None and f.to_dict()["note"] is None
    # 모델 의견을 붙여도 등급(grade)은 그대로
    f.with_note("likely", "on* 필터 흔적 없음", "ollama:qwen3:14b")
    assert f.grade == "signal" and not f.is_vuln
    assert f.to_dict()["note"] == {"verdict": "likely", "reason": "on* 필터 흔적 없음", "model": "ollama:qwen3:14b"}
    # 허용되지 않은 verdict 는 막는다
    with pytest.raises(ValueError, match="verdict"):
        f.with_note("vulnerable", "...", "m")


def test_finding_grade_rules():
    from scanner.verify.base import Finding
    # 없는 등급, 그리고 증거 종류 없는 proven 은 만들 때 바로 막는다
    with pytest.raises(ValueError, match="grade"):
        Finding(code="SI", url="u", title="t", evidence="e", grade="confirmed")
    with pytest.raises(ValueError, match="proof_kind"):
        Finding(code="SI", url="u", title="t", evidence="e", grade="proven")
    f = Finding(code="SI", url="u", title="t", evidence="e", grade="proven", proof_kind="response")
    assert f.is_vuln and f.to_dict()["proof_kind"] == "response"


def test_normalize_legacy_finding():
    """예전 result.json(confidence·assessment)도 보고서가 읽을 수 있게 바꿔 준다."""
    from scanner.verify.base import normalize_finding
    old = {"code": "SI", "confidence": "confirmed", "assessment": None}
    assert normalize_finding(old)["grade"] == "proven"
    cand = normalize_finding({"code": "CF", "confidence": "candidate", "assessment": {"verdict": "likely"}})
    assert cand["grade"] == "signal" and cand["note"] == {"verdict": "likely"} and "confidence" not in cand


def test_engine_records_attempts_when_nothing_found(tmp_path):
    """발견이 없어도 '무엇을 시도했는지' 가 남아야 한다 (미검출의 근거)."""
    from scanner.verify.request import send

    class Probe(Check):
        code = "SI"

        def run(self, ctx, target):
            send(ctx, target.endpoint, {target.param.name: "'"})
            ctx.family = "LLM 제안"
            send(ctx, target.endpoint, {target.param.name: "1 AND 1=1"})
            return []

    result, _ = crawl_and_verify(tmp_path, [Probe()])
    by_target = {a["target"]: a for a in result.attempts if a["code"] == "SI"}
    # 비밀번호 칸이 있는 로그인 폼은 안전 규칙으로 안 보냄 → 'skipped' 로 남는다
    assert by_target["POST http://lab.test/login [user]"]["outcome"] == "skipped"
    # 검색: 두 번 보냈고 발견 없음 → 'not_detected' + 무엇을 보냈는지
    a = by_target["GET http://lab.test/search [q]"]
    assert a["outcome"] == "not_detected" and a["requests"] == 2
    assert a["families"] == {"규칙": 1, "LLM 제안": 1}
    assert {"q": "'"} in a["samples"]
    summary = result.attempts_by_code()["SI"]
    assert summary["targets"] == 2 and summary["requests"] == 2


def test_attempt_samples_keep_llm_values_even_when_rule_values_fill_the_cap(tmp_path):
    # 예전 버그: 규칙 단계 값이 먼저 5개를 다 채우면 LLM 제안 값이 하나도 안 남아,
    # 'LLM 이 뭘 보냈는지' 를 결과 파일에서 전혀 볼 수 없었다 (실측: CI exec 에서 이렇게 됐었음)
    from scanner.verify.engine import MAX_SAMPLES, attempt_record

    trail = [{"family": "규칙", "values": {"v": str(i)}} for i in range(MAX_SAMPLES + 2)]
    trail.append({"family": "LLM 제안", "values": {"v": "|sleep 5"}})
    rec = attempt_record("CI", "t", "not_detected", trail, len(trail))
    assert {"v": "|sleep 5"} in rec["samples"]
    assert rec["families"] == {"규칙": MAX_SAMPLES + 2, "LLM 제안": 1}


# ── 엔진 동작 규칙 ────────────────────────────────────

class NeedsAuth(Check):
    code = "CF"  # 카탈로그상 needs: [auth]
    unit = "endpoint"

    def run(self, ctx, target):
        raise AssertionError("전제 조건이 없으면 실행되면 안 됨")


class Broken(Check):
    code = "OW-SH"
    unit = "site"

    def run(self, ctx, target):
        raise RuntimeError("점검 코드 버그")


class CountParams(Check):
    """param 단위: 분류기가 SI 를 붙인 파라미터에만 실행되는지 확인용"""
    code = "SI"
    unit = "param"
    seen: list[str] = []

    def run(self, ctx, target):
        CountParams.seen.append(target.param.name)
        return []


def test_engine_skips_check_without_needs(tmp_path):
    result, _ = crawl_and_verify(tmp_path, [NeedsAuth()])
    assert result.skipped == [{"code": "CF", "reason": "전제 조건 없음: auth"}]


def test_engine_keeps_going_after_check_error(tmp_path):
    result, _ = crawl_and_verify(tmp_path, [Broken(), *all_checks()])
    assert result.errors and "점검 코드 버그" in result.errors[0]["error"]
    assert result.findings  # 뒤의 점검은 정상 실행됨


def test_param_unit_runs_only_on_planned_params(tmp_path):
    CountParams.seen = []
    crawl_and_verify(tmp_path, [CountParams()])
    # q(search) 는 SI 대상, pw(credential)·user(other→SI 대상) 중 credential 은 제외돼야 함
    assert "q" in CountParams.seen
    assert "pw" not in CountParams.seen


def test_unknown_check_code_is_rejected():
    class Typo(Check):
        code = "XX"

    with pytest.raises(ValueError, match="XX"):
        Typo()


def test_sn_http_unreachable_keeps_other_findings(tmp_path):
    # https 전용 서버(http 연결 자체가 안 됨) -> 오류 없이 넘어가고, 먼저 찾은 발견(GET 비밀번호)은 남는다
    get_form = '<form action="/login" method="get"><input name="user"><input name="pw" type="password"></form>'

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            raise httpx.ConnectError("port 80 closed", request=req)
        if req.url.path == "/":
            return httpx.Response(200, html=get_form)
        return httpx.Response(200, html="<p>ok</p>")

    result = _run_sn_https(tmp_path, handler)
    assert any("URL 쿼리" in f.title for f in result.findings)
    assert [f for f in result.findings if "HTTPS 강제" in f.title] == []
    assert result.errors == []


def test_sn_explicit_port_skips_http_probe(tmp_path):
    # https://lab.test:8443 -> http 포트를 알 수 없으니 재요청 안 함 (같은 포트로 평문 보내면 400 오탐)
    from scanner.verify.checks.headers import PlaintextCredential
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [https://lab.test:8443/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    seen_http = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            seen_http.append(str(req.url))
            return httpx.Response(400, text="plain HTTP sent to HTTPS port")
        if req.url.path == "/":
            return httpx.Response(200, html=LOGIN_FORM_HTTPS)
        return httpx.Response(200, html="<p>ok</p>")

    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    result = Engine([PlaintextCredential()], Context(client=client, observed=list(client.observed))).run(endpoints, plans)
    assert seen_http == []
    assert [f for f in result.findings if "HTTPS 강제" in f.title] == []
    assert result.errors == []


def test_send_does_not_follow_redirect_out_of_scope(tmp_path):
    """?to=https://외부 처럼 스코프 밖으로 가는 리다이렉트에서 점검이 '스코프 차단 오류' 로 끝나지 않고
    3xx 응답 그대로 받는다 (Juice Shop /redirect 실측: SI·CI·OW-HP 가 오류로 기록됐음)."""
    from scanner.models import Endpoint, Param
    from scanner.verify.request import send

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/redirect":
            return httpx.Response(302, headers={"location": req.url.params.get("to", "/")})
        return httpx.Response(200, text="ok")

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    client = ScopedClient(load_config(p), transport=httpx.MockTransport(handler))
    ep = Endpoint("GET", "http://lab.test/redirect", [Param("to", "query", "/")])
    resp = send(Context(client=client), ep, {"to": "https://evil.example/"})
    assert resp.status_code == 302 and resp.headers["location"] == "https://evil.example/"
