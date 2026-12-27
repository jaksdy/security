"""파일 업로드(FU)·쿠키 변조(CC)·프로세스 검증(PV) 점검 테스트. 가짜 서버로 확인한다."""

import re
from types import SimpleNamespace

import httpx

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.logic import CookieTampering, ProcessValidation
from scanner.verify.checks.upload import FileUpload


# ── oracle ───────────────────────────────────────────

def test_uploaded_path():
    assert oracle.uploaded_path("저장: hackable/uploads/wsmark_a.php 완료", "wsmark_a.php") == "hackable/uploads/wsmark_a.php"
    assert oracle.uploaded_path("실패", "wsmark_a.php") is None


def test_tamper_values():
    assert "admin" in oracle.tamper_values("role", "user")
    assert "admin" in oracle.tamper_values("role", "guest")
    assert oracle.tamper_values("userid", "5")           # 숫자 ±1
    assert oracle.tamper_values("q", "user") == []       # 권한 의미 없는 이름
    assert oracle.tamper_values("role", "admin") == []   # 이미 admin, 바꿀 값 없음


def test_response_changed():
    assert oracle.response_changed((200, "user home"), (200, "ADMIN PANEL xxxxxxxxxx"))
    assert not oracle.response_changed((200, "같은 내용 페이지"), (200, "같은 내용 페이지"))
    assert oracle.response_changed((200, "ok"), (403, "ok"))   # 상태코드 변화


def test_process_candidates():
    assert oracle.process_candidates("/cart", ["amount", "name"])
    assert oracle.process_candidates("/checkout/step2", ["x"])
    assert oracle.process_candidates("/search", ["q"]) == []


# ── FU: 업로드한 PHP 가 실행되는 가짜 서버 ────────────

def make_upload_server():
    store: dict[str, bytes] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/":
            return httpx.Response(200, html=(
                '<form action="/upload.php" method="post" enctype="multipart/form-data">'
                '<input type="hidden" name="MAX_FILE_SIZE" value="100000">'
                '<input type="file" name="uploaded">'
                '<input type="submit" name="Upload" value="Upload"></form>'))
        if path == "/upload.php" and req.method == "POST":
            body = req.content
            m = re.search(rb'filename="([^"]+)"', body)
            fname = m.group(1).decode() if m else "x"
            # 멀티파트에서 파일 내용만 거칠게 추출
            content = body.split(b"\r\n\r\n", 2)[-1].rsplit(b"\r\n--", 1)[0]
            store["/hackable/uploads/" + fname] = content
            return httpx.Response(200, html=f"<p>업로드 성공: hackable/uploads/{fname}</p>")
        if path in store:
            content = store[path]
            # .php 계열이면 '실행': echo "WS"."xxx" 를 이어 붙여 출력
            if re.search(r"\.(php|phtml|pHp)", path, re.I):
                mm = re.search(rb'echo\s*"WS"\."([A-Za-z0-9]+)"', content)
                if mm:
                    return httpx.Response(200, text="WS" + mm.group(1).decode())
            return httpx.Response(200, content=content)   # 그 외는 원본 그대로
        return httpx.Response(404, text="nf")

    return handler


def run_fu(tmp_path, upload_files=True):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\n"
                 f"max_requests_per_second: 1000\nsubmit_forms: true\nupload_files: {str(upload_files).lower()}\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_upload_server()))
    endpoints = Crawler(client).crawl()
    plans = []
    for ep in endpoints:
        plans.append([{"name": pr.name, "type": "file", "by": "test", "checks": [{"code": "FU"}]}
                      for pr in ep.params if pr.input_type == "file"])
    ctx = Context(client=client, observed=list(client.observed), available={"auth"},
                  session=SimpleNamespace(landing_url="http://lab.test/",
                                          is_login_redirect=lambda resp: False))
    return Engine([FileUpload()], ctx).run(endpoints, plans)


def test_fu_confirmed_execution(tmp_path):
    result = run_fu(tmp_path)
    assert len(result.findings) == 1
    assert "실행됨" in result.findings[0].title
    assert result.findings[0].grade == "proven" and result.findings[0].proof_kind == "exec"
    assert result.errors == []


def test_fu_skipped_when_disabled(tmp_path):
    result = run_fu(tmp_path, upload_files=False)
    assert result.findings == []
    assert any(s["code"] == "FU" for s in result.skipped)


# ── CC: role 쿠키로 응답이 바뀌는 가짜 서버 ───────────

def make_cc_server():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/app":
            role = ""
            for part in req.headers.get("cookie", "").split(";"):
                if part.strip().startswith("role="):
                    role = part.strip()[5:]
            if role == "admin":
                return httpx.Response(200, html="<h1>ADMIN PANEL</h1> 관리자 전용 기능이 모두 보입니다")
            return httpx.Response(200, html="<p>일반 사용자 홈</p>")
        return httpx.Response(404, text="nf")
    return handler


def test_cc_candidate(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/app]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(make_cc_server()))
    client.set_cookie("role", "user", "http://lab.test/app")
    client.get("http://lab.test/app")      # observed 에 호스트가 생겨 site 대상이 만들어짐
    ctx = Context(client=client, observed=list(client.observed), available={"auth"},
                  session=SimpleNamespace(landing_url="http://lab.test/app"))
    result = Engine([CookieTampering()], ctx).run([], [])
    assert len(result.findings) == 1
    assert result.findings[0].grade == "signal"
    assert "role" in result.findings[0].title
    # 점검 후 원래 쿠키로 복원됐는지
    assert client.cookie_dict().get("role") == "user"


# ── PV: 금액 파라미터가 있는 엔드포인트 ───────────────

def test_pv_candidate(tmp_path):
    def handler(req):
        if req.url.path == "/":
            return httpx.Response(200, html='<form action="/pay" method="post">'
                                            '<input name="amount"><input name="step">'
                                            '<input type="submit" name="go" value="go"></form>')
        return httpx.Response(200, html="ok")
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    ctx = Context(client=client, observed=list(client.observed), available={"auth"},
                  session=SimpleNamespace(landing_url="http://lab.test/"))
    result = Engine([ProcessValidation()], ctx).run(endpoints, [[] for _ in endpoints])
    assert len(result.findings) == 1
    assert result.findings[0].grade == "signal"
    assert "amount" in result.findings[0].evidence


# ── PV: 능동 확인(submit_forms: true) — 금액 변조가 실제로 처리되는지 ──

def _pay_handler(accept_tampered: bool):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path == "/":
            return httpx.Response(200, html='<form action="/pay" method="post">'
                                            '<input name="amount" value="100">'
                                            '<input type="submit" name="go" value="결제"></form>')
        if req.method == "POST" and req.url.path == "/pay":
            amount = httpx.QueryParams(req.content.decode()).get("amount", "")
            ok = accept_tampered or amount == "100"
            return httpx.Response(200, text="결제 완료, 주문이 확정되었습니다" if ok
                                  else "결제 실패: 금액이 올바르지 않습니다")
        return httpx.Response(404, text="nf")
    return handler


def _run_pv_active(tmp_path, accept_tampered: bool, provider=None):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n"
                 "submit_forms: true\n", encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_pay_handler(accept_tampered)))
    endpoints = Crawler(client).crawl()
    ctx = Context(client=client, observed=list(client.observed), available={"auth"}, provider=provider,
                  session=SimpleNamespace(landing_url="http://lab.test/", is_login_redirect=lambda resp: False))
    return Engine([ProcessValidation()], ctx).run(endpoints, [[] for _ in endpoints])


def test_pv_rejected_tamper_stays_signal_without_llm(tmp_path):
    # 정상적으로 막는 서버 + LLM 없음 -> 능동 확인은 됐지만(건수 1), 판정은 못 해 signal
    result = _run_pv_active(tmp_path, accept_tampered=False)
    pv = [f for f in result.findings if f.code == "PV"]
    assert len(pv) == 1
    assert pv[0].grade == "signal" and "amount" in pv[0].title
    assert result.errors == []


def test_pv_accepted_tamper_becomes_ai_judged(tmp_path):
    from test_ai_judge import ScriptProvider
    judge = ('{"verdict": "vulnerable", "reason": "음수 금액도 결제가 확정됨", '
             '"quotes": [{"exhibit": "R2", "text": "결제 완료, 주문이 확정되었습니다"}]}')
    result = _run_pv_active(tmp_path, accept_tampered=True, provider=ScriptProvider(judge))
    pv = [f for f in result.findings if f.code == "PV"]
    assert len(pv) == 1
    assert pv[0].grade == "ai_judged" and "그대로 처리됨" in pv[0].title


def test_pv_rejected_tamper_stays_signal_with_llm(tmp_path):
    from test_ai_judge import ScriptProvider
    provider = ScriptProvider('{"verdict": "not_vulnerable", "reason": "전부 거부됨", "quotes": []}')
    result = _run_pv_active(tmp_path, accept_tampered=False, provider=provider)
    pv = [f for f in result.findings if f.code == "PV"]
    assert len(pv) == 1
    assert pv[0].grade == "signal" and pv[0].note is not None
