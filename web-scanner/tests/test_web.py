"""브라우저 점검 화면(scanner/web.py) 테스트: 입력 검증·비밀번호 취급·자기 방어(Host/Origin)."""

import json
import threading
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

import pytest

from scanner import web
from scanner.verify import Context, Engine
from scanner.verify.base import Check, Finding, Target
from scanner.models import Endpoint

BASE = {"url": "http://127.0.0.1:4300/index.jsp", "authorized": True}


# ── 입력 → scope ─────────────────────────────────────

def test_scope_only_allows_target_host():
    scope, env, shown, _ = web.build_scope({**BASE, "max_pages": "30", "submit_forms": True})
    assert scope["targets"] == [BASE["url"]] and scope["allowed_hosts"] == ["127.0.0.1:4300"]
    assert scope["max_pages"] == 30 and scope["submit_forms"] is True and scope["upload_files"] is False
    assert env == {} and shown["login"] is False


@pytest.mark.parametrize("form, msg", [
    ({**BASE, "authorized": False}, "권한"),
    ({**BASE, "authorized": "true"}, "권한"),                         # 문자열 true 는 체크로 안 봄
    ({**BASE, "url": "file:///etc/passwd"}, "http"),
    ({**BASE, "url": "javascript:alert(1)"}, "http"),
    ({**BASE, "max_pages": 9999}, "1~500"),
    ({**BASE, "username": "a", "login_url": "http://evil.example/login"}, "같은 호스트"),
    ({**BASE, "username": "a", "login_url": "http://127.0.0.1:4300/l", "logout_url": "http://evil.example/o"}, "같은 호스트"),
])
def test_bad_input_rejected(form, msg):
    with pytest.raises(web.BadRequest, match=msg):
        web.build_scope(form)


def test_password_goes_to_env_not_scope():
    form = {**BASE, "login_url": "http://127.0.0.1:4300/login.jsp", "username": "user1", "password": "s3cret!",
            "username_b": "user2", "password_b": "s3cret2", "success_text": "로그아웃"}
    scope, env, shown, _ = web.build_scope(form)
    text = json.dumps(scope, ensure_ascii=False) + json.dumps(shown, ensure_ascii=False)
    assert "s3cret" not in text                                    # scope 파일·화면 표시용 정보에 비밀번호 없음
    assert scope["auth"]["password_env"] == "WS_WEB_PW_A" and env["WS_WEB_PW_A"] == "s3cret!"
    assert scope["second_account"]["password_env"] == "WS_WEB_PW_B" and env["WS_WEB_PW_B"] == "s3cret2"
    assert scope["auth"]["username_field"] == "username"           # 비워 두면 기본값


# ── HTTP 자기 방어 ───────────────────────────────────

@pytest.fixture()
def server(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "WORK", tmp_path)
    monkeypatch.setattr(web, "JOBS", {})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def call(port, method, path, host=None, origin=None, body=None, ctype="application/json"):
    c = HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Host": host or f"127.0.0.1:{port}"}
    if origin:
        headers["Origin"] = origin
    if body is not None:
        headers["Content-Type"] = ctype
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
    r = c.getresponse()
    return r.status, r.read().decode("utf-8"), dict(r.getheaders())


def test_ui_page_and_headers(server):
    status, body, headers = call(server, "GET", "/")
    assert status == 200 and "WEBSCANNER" in body and "LIVE SCAN" in body
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"] and headers["X-Frame-Options"] == "DENY"


def test_foreign_host_header_rejected(server):
    # DNS 리바인딩: 남의 도메인 이름으로 내 PC 의 이 서버에 붙는 경우
    assert call(server, "GET", "/", host="evil.example")[0] == 403
    assert call(server, "GET", "/api/jobs", host=f"evil.example:{server}")[0] == 403


def test_post_needs_same_origin_and_json(server):
    me = f"http://127.0.0.1:{server}"
    assert call(server, "POST", "/api/scan", body=BASE)[0] == 403                          # Origin 없음
    assert call(server, "POST", "/api/scan", origin="https://evil.example", body=BASE)[0] == 403  # 다른 사이트
    assert call(server, "POST", "/api/scan", origin=me, body=BASE, ctype="text/plain")[0] == 403  # 단순 요청(form/text)
    status, body, _ = call(server, "POST", "/api/scan", origin=me, body={**BASE, "authorized": False})
    assert status == 400 and "권한" in json.loads(body)["error"]                             # 통과 후 입력 검증


def test_unknown_or_malformed_job(server):
    assert call(server, "GET", "/api/scan/0123456789abcdef")[0] == 404
    assert call(server, "GET", "/api/scan/..%2f..%2fetc")[0] == 404
    assert call(server, "GET", "/scan/../report")[0] == 404


# ── 진행 신호 ────────────────────────────────────────

class Dummy(Check):
    code = "OW-SH"
    unit = "site"

    def run(self, ctx, target):
        return [Finding(code="OW-SH", url=target.host, title="t", evidence="e", proof_kind="observed")]


def test_engine_reports_progress():
    calls = []
    ep = Endpoint(url="http://a.test/x", method="GET", params=[], found_on="http://a.test/")
    Engine([Dummy()], Context(client=None, observed=[])).run([ep], [[]], progress=lambda *a: calls.append(a))
    [(done, total, code, target, new)] = calls
    assert (done, total, code, target) == (1, 1, "OW-SH", "http://a.test") and len(new) == 1


def test_emit_line_format(capsys):
    from scanner.__main__ import emit
    emit(False, ev="phase", phase="crawl")
    emit(True, ev="phase", phase="crawl")
    assert capsys.readouterr().out == '@@ {"ev": "phase", "phase": "crawl"}\n'


def test_llm_choice_limited_to_installed_models(monkeypatch):
    monkeypatch.setattr(web, "ollama_models", lambda: ["qwen3:14b"])
    scope, *_ = web.build_scope({**BASE, "llm": "ollama:qwen3:14b"})
    assert scope["llm"] == {"provider": "ollama", "model": "qwen3:14b"}
    assert web.build_scope(BASE)[0]["llm"] == {"provider": "none"}
    for bad in ("ollama:not-installed", "claude", "ollama:qwen3:14b; rm -rf /"):
        with pytest.raises(web.BadRequest, match="Ollama"):
            web.build_scope({**BASE, "llm": bad})
