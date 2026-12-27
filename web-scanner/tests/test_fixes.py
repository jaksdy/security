"""TODO.md 에서 고친 항목들이 실제로 고쳐졌는지 확인하는 테스트.

실행:  python -m pytest -q
pytest 는 test_ 로 시작하는 함수를 찾아서 하나씩 실행하고, assert 가 거짓이면 실패로 표시한다.
"""

import os

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import dangerous_word
from scanner.http_client import OutOfScopeError, ScopedClient, is_excluded_path
from scanner.llm import planner
from scanner.llm.provider import ClaudeProvider, OllamaProvider
from scanner.models import Endpoint, Param

BASE = """\
targets: [http://127.0.0.1:8000/]
allowed_hosts: [127.0.0.1:8000]
"""


def write_scope(tmp_path, text):
    """임시 폴더에 scope 파일을 만든다. (tmp_path 는 pytest 가 테스트마다 새로 만들어 주는 폴더)"""
    p = tmp_path / "scope.yaml"
    p.write_text(text, encoding="utf-8")
    return p


# ── 설정 ─────────────────────────────────────────────

def test_allowed_hosts_uppercase_is_normalized(tmp_path):
    cfg = load_config(write_scope(tmp_path, "targets: [http://example.com/]\nallowed_hosts: [Example.COM]\n"))
    assert cfg.allowed_hosts == ["example.com"]
    ScopedClient(cfg).check_scope("GET", "http://EXAMPLE.com/a")  # 에러가 안 나면 통과


def test_allowed_hosts_as_string_is_rejected(tmp_path):
    # 목록 대신 문자열로 쓰면 부분 문자열 비교가 되어 스코프가 뚫리므로 거부해야 한다
    with pytest.raises(ValueError, match="목록"):
        load_config(write_scope(tmp_path, "targets: [http://127.0.0.1:8000/]\nallowed_hosts: 127.0.0.1:8000\n"))


@pytest.mark.parametrize("text, msg", [
    ("", "비어"),
    (BASE + "max_requests_per_second: 0\n", "0보다"),
    (BASE + "alowed_hosts: [x]\n", "alowed_hosts"),
    (BASE + "llm:\n  provider: cluade\n", "provider"),
])
def test_bad_config_gives_clear_error(tmp_path, text, msg):
    with pytest.raises(ValueError, match=msg):
        load_config(write_scope(tmp_path, text))


# ── 스코프 ───────────────────────────────────────────

@pytest.mark.parametrize("path, excluded", [
    ("/logout", True),
    ("/logout/", True),
    ("/logout/confirm", True),
    ("/logout-history", False),
    ("/logouts", False),
])
def test_exclude_path_is_segment_based(path, excluded):
    assert is_excluded_path(path, "/logout") is excluded


def test_userinfo_trick_is_blocked(tmp_path):
    client = ScopedClient(load_config(write_scope(tmp_path, BASE)))
    with pytest.raises(OutOfScopeError):
        client.check_scope("GET", "http://127.0.0.1:8000@evil.com/")


# ── 크롤러 ───────────────────────────────────────────

@pytest.mark.parametrize("url, word", [
    ("http://a/board/delete?id=3", "delete"),
    ("http://a/user?action=remove", "remove"),
    ("http://a/products?id=1", None),
    ("http://remove.example.com/products", None),  # 호스트 이름은 보지 않음
])
def test_dangerous_word(url, word):
    assert dangerous_word(url, ["delete", "remove"]) == word


# ── provider ────────────────────────────────────────

def make_claude(monkeypatch, error):
    """API 호출 부분만 가짜로 바꾼 ClaudeProvider. (실제 API는 부르지 않음)"""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    p = ClaudeProvider("claude-opus-5-5", "low")

    def fake_create(**kwargs):
        raise error

    monkeypatch.setattr(p.client.beta.messages, "create", fake_create)
    return p


def test_missing_auth_typeerror_disables(monkeypatch):
    p = make_claude(monkeypatch, TypeError('"Could not resolve authentication method..."'))
    assert p.ask("x") is None
    assert p.disabled


def test_other_typeerror_is_not_hidden(monkeypatch):
    # 우리 코드 실수로 생긴 TypeError 는 숨기지 않고 그대로 올라와야 한다
    p = make_claude(monkeypatch, TypeError("create() got an unexpected keyword argument 'efort'"))
    with pytest.raises(TypeError, match="efort"):
        p.ask("x")


def test_ollama_not_running_gives_up_once(monkeypatch, capsys):
    def refuse(*a, **kw):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(httpx, "post", refuse)
    p = OllamaProvider("qwen")
    assert p.ask("x") is None
    assert p.ask("y") is None
    assert capsys.readouterr().out.count("연결할 수 없음") == 1  # 메시지는 한 번만


def test_ollama_non_json_does_not_crash(monkeypatch):
    req = httpx.Request("POST", "http://localhost:11434/api/generate")
    monkeypatch.setattr(httpx, "post", lambda *a, **kw: httpx.Response(200, text="<html>", request=req))
    assert OllamaProvider("qwen").ask("x") is None


# ── ClaudeCodeProvider (claude -p 헤드리스) ───────────

def _cc_run(monkeypatch, stdout="", returncode=0, stderr="", raises=None):
    """subprocess.run 을 가짜로 바꾸고, 호출 인자를 기록해 돌려준다."""
    import subprocess
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["kw"] = cmd, kw
        if raises:
            raise raises
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return seen


def _cc_json(result="[1]", **extra):
    import json
    return json.dumps({"result": result, "is_error": False, "total_cost_usd": 0.01,
                       "stop_reason": "end_turn", **extra})


def test_claude_code_returns_result_and_isolates(monkeypatch):
    from scanner.llm.provider import ClaudeCodeProvider
    seen = _cc_run(monkeypatch, stdout=_cc_json('["a"]'))
    p = ClaudeCodeProvider("claude-sonnet-5-5")
    assert p.ask("질문") == '["a"]'
    cmd = seen["cmd"]
    assert seen["kw"]["input"] == "질문"                         # 프롬프트는 인자가 아니라 stdin 으로
    i = cmd.index("--tools")
    assert cmd[i + 1] == ""                                       # 도구 전부 끔 (응답 속 지시문을 따를 수단 없음)
    assert "--no-session-persistence" in cmd and "--system-prompt" in cmd
    assert "--bare" not in cmd                                    # --bare 는 로그인(OAuth)을 못 읽는다
    if os.name == "nt":
        assert cmd[:1] == ["wsl"] and "-e" in cmd and "--" not in cmd[:4]   # 셸 재해석 없이 인자 그대로 (실측 버그)
    assert "질문" not in " ".join(cmd)
    assert p.calls == 1 and p.cost_usd == pytest.approx(0.01)


def test_claude_code_not_logged_in_gives_up(monkeypatch, capsys):
    from scanner.llm.provider import ClaudeCodeProvider
    _cc_run(monkeypatch, stdout=_cc_json("Not logged in · Please run /login", is_error=True), returncode=1)
    p = ClaudeCodeProvider("m")
    assert p.ask("x") is None and p.disabled          # 다시 해도 소용없으므로 이후 호출은 바로 None
    assert p.ask("y") is None
    assert capsys.readouterr().out.count("claude -p 사용 불가") == 1


def test_claude_code_timeout_and_refusal_do_not_disable(monkeypatch):
    import subprocess
    from scanner.llm.provider import ClaudeCodeProvider
    _cc_run(monkeypatch, raises=subprocess.TimeoutExpired("claude", 1))
    p = ClaudeCodeProvider("m", timeout=1)
    assert p.ask("x") is None and not p.disabled
    _cc_run(monkeypatch, stdout=_cc_json("", stop_reason="refusal"))
    assert p.ask("x") is None and not p.disabled


def test_claude_code_missing_cli_gives_up(monkeypatch):
    from scanner.llm.provider import ClaudeCodeProvider
    _cc_run(monkeypatch, raises=FileNotFoundError())
    p = ClaudeCodeProvider("m")
    assert p.ask("x") is None and p.disabled


def test_claude_code_non_json_does_not_crash(monkeypatch):
    from scanner.llm.provider import ClaudeCodeProvider
    _cc_run(monkeypatch, stdout="<html>")
    assert ClaudeCodeProvider("m").ask("x") is None


def test_claude_code_selectable_in_config(tmp_path):
    cfg = load_config(write_scope(tmp_path, BASE + "llm:\n  provider: claude-code\n  model: claude-sonnet-5-5\n"))
    from scanner.llm.provider import get_provider
    assert get_provider(cfg.llm).name == "claude-code"


def test_ollama_caps_output_length(monkeypatch):
    # 출력 길이 상한이 없으면 작은 모델이 JSON 모드에서 끝없이 출력해 5분 제한까지 붙잡힌다 (노트북 실측)
    sent = {}
    req = httpx.Request("POST", "http://localhost:11434/api/generate")

    def fake_post(url, json, timeout):
        sent.update(json)
        return httpx.Response(200, json={"response": "[]"}, request=req)

    monkeypatch.setattr(httpx, "post", fake_post)
    OllamaProvider("qwen").ask("x")
    assert 0 < sent["options"]["num_predict"] <= 1024


# ── planner ─────────────────────────────────────────

class RecordingLLM:
    """받은 프롬프트를 기록만 하고 답은 안 하는 가짜 provider."""
    name = "fake"

    def __init__(self, answer=None):
        self.prompts = []
        self.answer = answer

    def ask(self, prompt):
        self.prompts.append(prompt)
        return self.answer


def test_credentials_and_tokens_are_not_sent():
    ep = Endpoint("POST", "http://a/login", [
        Param("username", "form", "admin"),
        Param("password", "form", "SuperSecret!"),
        Param("session_data", "form", "eyJhbGciOiJIUzI1NiJ9abcdefgh"),
    ])
    llm = RecordingLLM()
    planner.classify_endpoint(ep, llm)
    prompt = llm.prompts[0]
    # credential 은 아예 안 보냄 (타입 설명 문구에 "password" 단어가 있어서 "password=" 로 확인)
    assert "SuperSecret" not in prompt and "password=" not in prompt
    assert "eyJhbGci" not in prompt and "<token>" in prompt            # 토큰처럼 보이는 값은 가림
    assert "<untrusted_data>" in prompt


def test_only_unknown_skips_llm_when_rules_are_sure():
    ep = Endpoint("GET", "http://a/p", [Param("id", "query", "1")])
    llm = RecordingLLM()
    planner.classify_endpoint(ep, llm, only_unknown=True)
    assert llm.prompts == []  # id 는 규칙으로 확실하므로 LLM 호출 없음


def test_llm_cannot_override_unasked_params():
    # LLM 이 묻지도 않은 password 의 타입을 바꾸려 해도 무시되어야 한다
    ep = Endpoint("POST", "http://a/login", [Param("q", "form", ""), Param("password", "form", "")])
    llm = RecordingLLM('{"params": [{"name": "password", "type": "search"}, {"name": "q", "type": "text"}]}')
    result = {r["name"]: (r["type"], r["by"]) for r in planner.classify_endpoint(ep, llm)}
    assert result["password"] == ("credential", "rule")
    # q 는 규칙(search)과 다르게 분류돼 'llm+rule'(합쳐짐) — 규칙이 주던 점검이 사라지지 않는다
    assert result["q"] == ("text", "llm+rule")
