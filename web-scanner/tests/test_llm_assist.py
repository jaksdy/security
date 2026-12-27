"""검증기 LLM 보조(제안→검증 루프) 테스트. 실제 LLM 없이 가짜 provider 로 확인한다.

핵심 보증
  - 규칙 페이로드가 막힌 '고 레벨 필터' 서버에서, LLM 이 제안한 우회 입력(|sleep)을
    시간 지연 오라클이 '결정적으로' 확인해 탐지로 이어진다.
  - provider 없으면(규칙만) 그 서버는 미탐 → LLM 이 실제 차별점임을 같은 서버로 보여 준다.
  - LLM 이 파괴적 입력을 제안하면 버려진다 (payload_policy).
"""

import re
import time

import httpx

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.verify import Context, Engine
from scanner.verify.checks.ci import CommandInjection
from scanner.verify.llm_assist import payload_safe_for_delay, suggest_delay_templates


class FakeProvider:
    """ask() 에 미리 정한 답을 돌려주는 가짜 LLM."""
    name = "fake"
    disabled = False

    def __init__(self, answer):
        self.answer = answer
        self.calls = 0

    def ask(self, prompt):
        self.calls += 1
        return self.answer


# ── 안전 정책 ────────────────────────────────────────

def test_payload_policy():
    assert payload_safe_for_delay("|sleep 5")
    assert payload_safe_for_delay("%0asleep 5")
    assert not payload_safe_for_delay("|sleep 5; rm -rf /")   # 파괴 명령 섞임
    assert not payload_safe_for_delay("|cat /etc/passwd")      # sleep 아님
    assert not payload_safe_for_delay("; sleep 5 > /tmp/x")    # 리다이렉트
    assert not payload_safe_for_delay("nothing here")


def test_payload_policy_blocks_unlisted_commands():
    """예전 차단 목록이 통과시키던 입력(2026-11-30 확인)을 이제는 막는다."""
    for bad in [
        "|sleep 5;find / -delete",     # 목록에 없던 find
        "|sleep 5|xargs -0 unlink",    # 목록에 없던 xargs·unlink
        "|sleep 5;ls -la /",
        "|sleep 5 && id",
        "id;sleep 5",                  # 앞부분에 다른 명령
        "|sleep 5 #; whoami",          # 주석 뒤 글자도 금지
        "|sleep 500",                  # 지연은 두 자리까지
        "|sleep 5 2>&1",
    ]:
        assert not payload_safe_for_delay(bad), bad


def test_payload_policy_allows_bypass_shapes():
    """필터 우회에 쓰이는 정상 모양은 통과한다."""
    for ok in [
        "|sleep 5", "||sleep 5", "&sleep 5", "`sleep 5`", "$(sleep 5)",
        "127.0.0.1|sleep 5", "%0asleep 5", "|sleep${IFS}5", "|sleep$IFS$95",
        "'; sleep 5 #", "|sleep 1.5",
    ]:
        assert payload_safe_for_delay(ok), ok


def test_rule_templates_pass_policy():
    """규칙 템플릿도 같은 관문을 지나므로 전부 허용 모양이어야 한다 (안 그러면 CI 가 건너뜀)."""
    from scanner.verify.checks.ci import DELAY_TEMPLATES
    from scanner.verify.llm_assist import fill_delay, template_safe_for_delay
    for tpl in DELAY_TEMPLATES:
        assert template_safe_for_delay(tpl), tpl
        assert payload_safe_for_delay(fill_delay(tpl, 3)), tpl


# ── 윈도우(ping 기반) 지연 안전 정책 ──────────────────

def test_windows_payload_policy():
    from scanner.verify.llm_assist import windows_payload_safe_for_delay as safe
    assert safe("&ping -n 5 127.0.0.1")
    assert safe("'&ping -n 5 127.0.0.1")
    assert not safe("&ping -n 5 8.8.8.8")        # 127.0.0.1 고정 — 다른 주소는 실제 네트워크로 나감
    assert not safe("&ping -n 5.5 127.0.0.1")    # ping 횟수는 정수만(초 단위 쪼갤 수 없음)
    assert not safe("&ping -n 5 127.0.0.1 & del x")  # 뒤에 다른 명령이 더 붙음
    assert not safe("&sleep 5")                   # ping 이 아님


def test_windows_rule_templates_pass_policy():
    """WINDOWS_DELAY_TEMPLATES 도 같은 관문을 지나야 한다 (안 그러면 CI 가 조용히 건너뜀)."""
    from scanner.verify.checks.ci import WINDOWS_DELAY_TEMPLATES
    from scanner.verify.llm_assist import (
        fill_delay, windows_payload_safe_for_delay, windows_template_safe_for_delay,
    )
    for tpl in WINDOWS_DELAY_TEMPLATES:
        assert windows_template_safe_for_delay(tpl), tpl
        assert windows_payload_safe_for_delay(fill_delay(tpl, 3)), tpl


def test_fill_delay_keeps_braces():
    """${IFS} 같은 중괄호가 있어도 {d} 만 바뀐다 (str.format 이면 에러)."""
    from scanner.verify.llm_assist import fill_delay
    assert fill_delay("|sleep${IFS}{d}", 3) == "|sleep${IFS}3"
    assert fill_delay("|sleep {d}", 1.5) == "|sleep 1.5"


def test_suggest_filters_and_keeps_placeholder():
    ctx = Context(client=None, provider=FakeProvider(
        '["|sleep {d}", "|rm -rf / {d}", "no-placeholder sleep 5", "`sleep {d}`"]'))
    out = suggest_delay_templates(ctx, "ip", "127.0.0.1", "blocked", tried=["; sleep {d}"])
    # {d} 없는 것·파괴 명령 제외, 통과한 것만
    assert "|sleep {d}" in out
    assert "`sleep {d}`" in out
    assert all("{d}" in t for t in out)
    assert not any("rm" in t for t in out)


def test_no_provider_returns_empty():
    assert suggest_delay_templates(Context(client=None, provider=None), "ip", "x", "y", []) == []


# ── 가짜 서버: DVWA high 처럼 규칙 구분자는 막고 '|'(공백 없는 파이프)만 통과 ──

BLOCKED = (";", "&&", "&", "$(", ")", "`")   # 고 레벨 필터가 지우는 토큰


def make_handler():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<form action="/exec" method="post">'
                                            '<input name="ip"><input type="submit" name="go" value="run"></form>')
        ip = req.url.params.get("ip") if req.method == "GET" else dict(req.stream and {})  # noqa
        if req.method == "POST":
            # httpx MockTransport: 폼 바디 파싱
            from urllib.parse import parse_qs
            ip = parse_qs(req.content.decode()).get("ip", [""])[0]
        payload = ip or ""
        # 1) 고 레벨 필터: 막힌 토큰을 지운다
        filtered = payload
        for tok in BLOCKED:
            filtered = filtered.replace(tok, "")
        # 2) 남은 입력에서 '|sleep N' 또는 'sleep N'(선행 공백없는 파이프 등)으로 지연을 흉내
        import re
        m = re.search(r"sleep\s+(\d+(?:\.\d+)?)", filtered)
        if m and "|" in filtered and "| " not in filtered:   # 공백 없는 파이프만 통과(DVWA high 동작)
            time.sleep(float(m.group(1)))
        return httpx.Response(200, html=f"<pre>PING {payload}</pre>")
    return handler


def run_ci(tmp_path, provider):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\n"
                 "max_requests_per_second: 1000\nsubmit_forms: true\n", encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_handler()))
    endpoints = Crawler(client).crawl()
    # 분류기 없이 ip 파라미터에 CI 를 직접 붙인다
    plans = []
    for ep in endpoints:
        plans.append([{"name": p.name, "type": "other", "by": "test",
                       "checks": [{"code": "CI"}]} for p in ep.params if p.name == "ip"])
    ctx = Context(client=client, observed=list(client.observed), provider=provider)
    # 지연값을 작게 잡아 테스트를 빠르게 (실제 sleep 0.4/0.8초)
    return Engine([CommandInjection(delays=(0.4, 0.8))], ctx).run(endpoints, plans)


def test_rules_only_miss_high_filter(tmp_path):
    # provider 없음 → 규칙 구분자가 다 막혀 미탐
    result = run_ci(tmp_path, provider=None)
    assert result.findings == []


def test_llm_bypass_confirmed_by_timing(tmp_path):
    # LLM 이 공백 없는 파이프를 제안 → 시간 지연 오라클이 확인 → 탐지
    provider = FakeProvider('["|sleep {d}"]')
    result = run_ci(tmp_path, provider=provider)
    assert len(result.findings) == 1
    assert "LLM 제안" in result.findings[0].evidence
    assert provider.calls == 1


# ── JSON 바디 API 파라미터에서도 같은 루프가 도는지 (SPA 공격면, 2026-12-02) ──
# 지금까지 attack_loop 는 쿼리·폼 파라미터로만 실제로 확인돼 있었다. request.send() 는
# ep.json_body 가 있으면 override 를 그 바디에 얹어 보내므로 이론상 전송 경로는 같지만,
# JSON 파라미터 하나에 실제로 end-to-end 로 돈 적은 없었다 — 이 테스트로 고정한다.
# 서버는 "and sleep(" 구문(규칙 고정 템플릿이 쓰는 모양)만 걸러내는 WAF 를 흉내 내,
# 규칙 단계가 전부 막히고 LLM 제안(다른 연결 방식)만 통하게 만든다.

def make_json_handler():
    import json as jsonlib

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method != "POST" or req.url.path != "/api/login":
            return httpx.Response(404)
        try:
            body = jsonlib.loads(req.content.decode())
        except ValueError:
            body = {}
        v = str(body.get("id", ""))
        filtered = re.sub(r"(?i)and\s+sleep", "", v)   # "and sleep(" 구문만 걸러냄 (규칙 고정 템플릿이 이 모양)
        m = re.search(r"sleep\((\d+(?:\.\d+)?)\)", filtered)
        if m:
            time.sleep(float(m.group(1)))
        return httpx.Response(200, json={"ok": True})
    return handler


def run_json_sqli(tmp_path, provider):
    from scanner.models import Endpoint, Param
    from scanner.verify.checks.sqli import SQLInjection

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\n"
                 "max_requests_per_second: 1000\nsubmit_forms: true\n", encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_json_handler()))
    ep = Endpoint("POST", "http://lab.test/api/login", [Param("id", "json", "1")])
    ep.json_body = {"id": "1"}
    plan = [{"name": "id", "type": "other", "by": "test", "checks": [{"code": "SI"}]}]
    ctx = Context(client=client, observed=[], provider=provider)
    return Engine([SQLInjection(delays=(0.3, 0.6))], ctx).run([ep], [plan])


def test_json_body_param_rules_only_miss_waf(tmp_path):
    # provider 없음 → "and sleep(" 고정 템플릿만 쓰므로 WAF 에 전부 막혀 미탐
    result = run_json_sqli(tmp_path, provider=None)
    assert result.findings == []
    assert result.errors == []


def test_json_body_param_llm_bypass_confirmed_by_timing(tmp_path):
    # LLM 이 "and sleep(" 을 안 쓰는 다른 연결 방식을 제안 → 시간 지연 오라클이 JSON 바디로 보내
    # 보낸 요청에서도 그대로 확인됨 → 탐지. JSON 파라미터 하나에 end-to-end 루프가 도는지 확인.
    provider = FakeProvider('["||sleep({d})||\'"]')
    result = run_json_sqli(tmp_path, provider=provider)
    assert len(result.findings) == 1
    assert result.findings[0].code == "SI"
    assert "제안: LLM" in result.findings[0].evidence
    assert result.errors == []
