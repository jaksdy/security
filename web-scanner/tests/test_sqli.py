"""SQL 인젝션 점검 테스트. 가짜 서버가 진짜 sqlite3 메모리 DB 를 쓴다.

  /item    숫자형, 문자열 이어 붙이기, DB 에러를 화면에 출력   -> 에러 기반
  /blind   숫자형, 이어 붙이기, 에러 숨김, 없으면 404          -> 불리언 기반(숫자형)
  /str     문자형 '...', 이어 붙이기, 에러 숨김                -> 불리언 기반(문자형)
  /safe    파라미터 바인딩(?), 입력값을 화면에 다시 출력        -> 안전
  /noisy   파라미터 바인딩, 매번 바뀌는 값이 페이지에 있음       -> 안전 (비교 불가로 판단)
  /msg     select 폼, 긴 페이지에서 메시지 한 줄만 바뀜, 항상 200 -> 불리언 기반(숫자형)
"""

import html
import secrets
import sqlite3

import httpx
import pytest

from scanner.config import load_config
from scanner.crawler import Crawler
from scanner.http_client import ScopedClient
from scanner.llm.planner import classify_endpoint
from scanner.llm.provider import get_provider
from scanner.verify import Context, Engine
from scanner.verify import oracle
from scanner.verify.checks.sqli import SQLInjection

# ── oracle ───────────────────────────────────────────

def test_sql_error_signatures():
    assert oracle.sql_errors("You have an error in your SQL syntax; check the manual") == ["MySQL/MariaDB"]
    assert oracle.sql_errors("<p>정상 페이지</p>") == []


def test_error_already_on_page_is_not_new():
    page = "도움말: SQLSTATE[HY000] 에러가 나면 관리자에게 문의"
    assert oracle.new_sql_errors(page, page) == []


def test_strip_sent_removes_echoed_input():
    assert oracle.strip_sent("ID: 1 AND 1=2 결과", ["1", "1 AND 1=2"]) == "ID:  결과"
    assert oracle.strip_sent("ID: 1&#x27; AND", ["1' AND"]) == "ID: "


@pytest.mark.parametrize("true_, false_, vulnerable", [
    ((200, "A" * 100), (404, "B" * 100), True),    # 거짓일 때만 상태코드가 바뀜
    ((200, "A" * 100), (200, "A" * 100), False),   # 둘 다 같음 = 조건이 쿼리에 안 들어감
    ((200, "B" * 100), (200, "B" * 100), False),   # 둘 다 다름 = 값이 망가졌을 뿐
])
def test_boolean_verdict(true_, false_, vulnerable):
    base = (200, "A" * 100)
    assert bool(oracle.boolean_verdict(base, base, true_, false_)) is vulnerable


@pytest.mark.parametrize("true_, false_, vulnerable", [
    ((200, "A" * 100), (200, "B" * 10), True),      # 강제 전체 매치가 강제 없음보다 뚜렷이 큼
    ((200, "A" * 100), (200, "A" * 100), False),    # 완전히 같음 = OR·AND 가 영향을 못 줌
    ((200, "A" * 10), (200, "A" * 100), False),     # 반대 방향(없음이 더 큼)은 증거로 안 봄
    ((500, "A" * 100), (200, "B" * 10), False),     # 참 조건 응답 자체가 비정상(에러)
])
def test_absolute_boolean_verdict(true_, false_, vulnerable):
    assert bool(oracle.absolute_boolean_verdict(true_, false_)) is vulnerable


# ── 가짜 서버 ──────────────────────────────────────────

INDEX = "".join(f'<a href="/{p}?id=1">{p}</a>' for p in ("item", "blind", "str", "safe", "noisy")) + \
    '<form action="/msg" method="get"><select name="id"><option value="1">1</option></select></form>'

# 긴 공통 부분 + 한 줄 메시지만 바뀌는 페이지 (DVWA medium sqli_blind 와 같은 모양). 유사도로는 0.99 이상
LONG_PAGE = "<div>" + "메뉴 " * 2000 + "</div><pre>{msg}</pre>"


def make_db():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
    db.executemany("INSERT INTO items VALUES (?, ?)", [(1, "apple"), (2, "banana")])
    return db


def fake_server(db):
    def handler(req: httpx.Request) -> httpx.Response:
        path, v = req.url.path, req.url.params.get("id", "")
        if path == "/":
            return httpx.Response(200, html=INDEX)
        try:
            if path == "/item":
                rows = db.execute(f"SELECT name FROM items WHERE id = {v}").fetchall()
            elif path == "/blind":
                rows = db.execute(f"SELECT name FROM items WHERE id = {v}").fetchall()
                return httpx.Response(200 if rows else 404, html="<p>있음</p>" if rows else "<p>없음</p>")
            elif path == "/str":
                rows = db.execute(f"SELECT name FROM items WHERE id = '{v}'").fetchall()
            elif path == "/msg":  # 숫자형, 에러 숨김, 상태코드 항상 200, 한 줄만 바뀜
                try:
                    rows = db.execute(f"SELECT name FROM items WHERE id = {v}").fetchall()
                except sqlite3.Error:
                    rows = []
                msg = "User ID exists" if rows else "User ID is MISSING"
                return httpx.Response(200, html=LONG_PAGE.format(msg=msg))
            elif path == "/safe":
                rows = db.execute("SELECT name FROM items WHERE id = ?", (v,)).fetchall()
                return httpx.Response(200, html=f"<p>ID: {html.escape(v)}</p><p>{rows}</p>")
            elif path == "/noisy":
                rows = db.execute("SELECT name FROM items WHERE id = ?", (v,)).fetchall()
                return httpx.Response(200, html=f"<p>{rows}</p><p>{secrets.token_hex(200)}</p>")
            else:
                return httpx.Response(404)
        except sqlite3.Error as e:
            if path == "/item":  # 에러를 그대로 보여 주는 페이지
                return httpx.Response(500, html=f"<pre>sqlite3.OperationalError: {e}</pre>")
            rows = []            # 나머지는 에러를 숨기고 "결과 없음"처럼 보임
        body = "".join(f"<li>{r[0]}</li>" for r in rows) or "<p>결과 없음</p>"
        return httpx.Response(200, html=f"<ul>{body}</ul>")
    return handler


def run_sqli(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(fake_server(make_db())))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    return Engine([SQLInjection()], Context(client=client, observed=list(client.observed))).run(endpoints, plans)


def test_sqli_found_only_on_vulnerable_pages(tmp_path):
    result = run_sqli(tmp_path)
    found = {f.url.rsplit("/", 1)[1]: f.title for f in result.findings}
    assert set(found) == {"item", "blind", "str", "msg"}
    assert "숫자형" in found["msg"]  # 한 줄 차이 + select 기본값(1) 을 제대로 읽어야 잡힘
    assert "에러 기반" in found["item"] and "SQLite" in found["item"]
    assert "숫자형" in found["blind"]
    assert "문자형" in found["str"]
    assert result.errors == []
    # 판정 등급: 에러 기반은 신호(signal), 불리언 기반은 응답 비교로 재현되므로 증명(proven)
    grade = {f.url.rsplit("/", 1)[1]: f.grade for f in result.findings}
    assert grade["item"] == "signal"
    assert grade["blind"] == "proven" and grade["str"] == "proven" and grade["msg"] == "proven"


# ── 원래 값이 비어 있는 검색어 칸: 절대 조건(강제 매치)이 있어야만 잡히는 경우 ──
# name LIKE '%{v}%' 로 찾는 검색 칸. 상품 이름(apple·banana)에 "1" 이 안 들어 있어서,
# 상대 조건("1' AND '1'='1" 등, 원래 값 "1" 뒤에 붙임)으로는 참·거짓 모두 "검색 결과 없음"이 되어
# 구별이 안 된다 — 절대 조건(' OR '1'='1 로 강제 전체, ' AND '1'='2 로 강제 없음)만 잡아낼 수 있다.

SEARCH_INDEX = '<a href="/search?q=">검색</a>'


def _search_handler(db):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html=SEARCH_INDEX)
        if req.url.path == "/search":
            v = req.url.params.get("q", "")
            try:
                rows = db.execute(f"SELECT name FROM items WHERE name LIKE '%{v}%'").fetchall()
            except sqlite3.Error:
                rows = []
            body = "".join(f"<li>{r[0]}</li>" for r in rows) or "<p>검색 결과 없음</p>"
            return httpx.Response(200, html=f"<ul>{body}</ul>")
        return httpx.Response(404)
    return handler


def test_sqli_empty_value_needs_absolute_boolean(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(_search_handler(make_db())))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    result = Engine([SQLInjection()], Context(client=client, observed=list(client.observed))).run(endpoints, plans)

    si = [f for f in result.findings if f.code == "SI"]
    assert len(si) == 1
    assert si[0].grade == "proven" and "강제 매치" in si[0].title
    assert result.errors == []


def test_absolute_boolean_not_tried_when_value_present(tmp_path):
    # 원래 값이 있으면(빈 칸이 아니면) 절대 조건 단계 자체를 시도하지 않는다.
    # 이 가짜 서버는 절대 조건 payload 를 실제로 받으면 "강제 매치"로 뚜렷이 잡힐 응답을 주지만,
    # q 의 원래 값이 "apple"(있음)이라 그 단계 자체가 아예 호출되지 않아야 한다
    # (가드가 깨지면 이 테스트가 "강제 매치"를 보고 실패한다).
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<a href="/search?q=apple">검색</a>')
        if req.url.path == "/search":
            v = req.url.params.get("q", "")
            if v == "' OR '1'='1":
                return httpx.Response(200, html="<p>전체 결과 " * 50 + "</p>")
            if v == "' AND '1'='2":
                return httpx.Response(200, html="<p>없음</p>")
            return httpx.Response(200, html="<p>보통 검색 결과 페이지 " * 10 + "</p>")
        return httpx.Response(404)

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    result = Engine([SQLInjection()], Context(client=client, observed=list(client.observed))).run(endpoints, plans)
    assert "강제 매치" not in [f.title for f in result.findings]
    assert result.errors == []


def test_fixed_delay_timeout_does_not_abort_check(tmp_path):
    # 고정 지연 요청이 타임아웃 나도(행이 많아 지연이 쌓인 상황) SI 전체가 오류로 끝나지 않는다
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, html='<a href="/item?id=1">item</a>')
        if "sleep" in req.url.params.get("id", ""):
            raise httpx.ReadTimeout("too slow", request=req)
        return httpx.Response(200, html="<p>item 1</p>")

    p = tmp_path / "scope.yaml"
    p.write_text("targets: [http://lab.test/]\nallowed_hosts: [lab.test]\nmax_requests_per_second: 1000\n",
                 encoding="utf-8")
    cfg = load_config(p)
    client = ScopedClient(cfg, transport=httpx.MockTransport(handler))
    endpoints = Crawler(client).crawl()
    plans = [classify_endpoint(ep, get_provider(cfg.llm, no_llm=True)) for ep in endpoints]
    result = Engine([SQLInjection(delays=(0.1, 0.2))],
                    Context(client=client, observed=list(client.observed))).run(endpoints, plans)
    assert result.errors == []
