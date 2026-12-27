"""XSS 실행 증명(헤드리스 브라우저) 테스트.

Playwright·Chromium 이 없는 PC 에서는 통째로 건너뛴다 (pip install playwright → python -m playwright install chromium).

핵심 보증
  - 마커 함수가 실제로 불릴 때만 True (이스케이프된 입력·CSP 로 막힌 입력은 False)
  - 브라우저는 네트워크에 나가지 않는다 (외부 요청은 실패)
  - XSS 점검에 연결하면 /echo 는 proven/exec, < > 를 막는 /attr 은 signal 로 남는다
"""

import pytest

from scanner.verify.browser import Browser, new_marker_fn
from scanner.verify import oracle

from test_xss import run_xss


@pytest.fixture(scope="module")
def browser():
    b = Browser.start()
    if b is None:
        pytest.skip("Playwright/Chromium 없음")
    yield b
    b.close()


URL = "http://lab.test/page"


def test_marker_function_called(browser):
    fn = new_marker_fn()
    page = f"<p>검색어: <img src=x onerror={fn}()></p>"
    assert browser.executes(URL, page, {"content-type": "text/html"}, fn)


def test_escaped_input_not_executed(browser):
    fn = new_marker_fn()
    page = f"<p>검색어: &lt;img src=x onerror={fn}()&gt;</p>"
    assert not browser.executes(URL, page, {"content-type": "text/html"}, fn)


def test_csp_blocks_execution(browser):
    """원래 응답의 CSP 를 그대로 적용하므로, CSP 가 인라인 실행을 막으면 증명 실패."""
    fn = new_marker_fn()
    page = f"<p><img src=x onerror={fn}()></p>"
    headers = {"content-type": "text/html", "content-security-policy": "script-src 'none'"}
    assert not browser.executes(URL, page, headers, fn)


def test_browser_never_reaches_network(browser):
    """외부 요청은 전부 막힌다 → fetch 가 실패해야만 마커 함수가 불린다."""
    fn = new_marker_fn()
    page = f"<script>fetch('http://127.0.0.1:9/').then(() => 0, () => {fn}())</script>"
    assert browser.executes(URL, page, {"content-type": "text/html"}, fn)


def test_run_vectors_per_context():
    fn = "__wsx_test"
    assert all(fn + "()" in v for v in oracle.xss_run_vectors("html", fn))
    assert oracle.xss_run_vectors("script", fn)          # JS 문자열 탈출도 지원
    assert oracle.xss_run_vectors("comment", fn) == []   # 주석 문맥은 지원 안 함


def test_xss_check_proves_execution_with_browser(tmp_path, browser):
    result, _ = run_xss(tmp_path, browser=browser)
    echo = next(f for f in result.findings if "/echo" in f.url)
    attr = next(f for f in result.findings if "/attr" in f.url)
    # /echo: 본문에 그대로 반사 → 브라우저에서 마커 함수 호출 → 실행 증명
    assert echo.grade == "proven" and echo.proof_kind == "exec"
    assert "브라우저 실행 확인" in echo.evidence
    # /attr: < > 가 이스케이프돼 태그를 못 만듦 → 실행 안 됨 → 신호로 남음
    assert attr.grade == "signal" and "호출되지 않음" in attr.evidence


def test_stored_xss_proven_with_browser(tmp_path, browser):
    result, site = run_xss(tmp_path, submit_forms=True, browser=browser)
    stored = [f for f in result.findings if f.title.startswith("Stored")]
    assert len(stored) == 1 and stored[0].grade == "proven"
    # 게시판에 남는 건 마커 문자열·태그뿐 (마커 함수는 대상 사이트에 없어 다른 사용자에겐 아무 일도 없음)
    assert all("wsx" in p for p in site.posts)
