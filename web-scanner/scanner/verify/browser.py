"""XSS 실행 증명용 헤드리스 브라우저 (판정 구조 v2, 3단계).

무엇을 증명하나
  응답 HTML 을 진짜 브라우저(Chromium)로 열었을 때, 우리가 넣은 입력 때문에
  '미리 정해 둔 무해한 마커 함수' 가 실제로 호출되는가. 호출되면 스크립트 실행 증명(proven/exec).
  마커 함수는 페이지 안의 플래그 하나만 바꾼다. 아무것도 읽거나 보내지 않는다.

안전 설계 — 브라우저는 네트워크에 절대 나가지 않는다
  - 요청은 지금처럼 ScopedClient(스코프 가드·속도 제한·안전 규칙)로 보내고, 받은 응답(본문 + 헤더)을
    브라우저에 '그대로 넣어 보여 주기' 만 한다 (page.route 로 첫 문서만 우리가 채워 줌).
  - 그 외 모든 요청(이미지·스크립트·다른 사이트)은 route.abort() 로 막는다.
    → 스코프 밖으로 나갈 수 없고, 대상 서버에 추가 요청도 생기지 않는다.
  - 원래 응답의 Content-Security-Policy 헤더는 그대로 넘긴다 → CSP 가 막으면 실행 안 됨 = 증명 안 됨 (정확한 판정).

한계 (보고서·근거에 그대로 적는다)
  - 외부 스크립트를 막으므로, 외부 JS(jQuery 등)가 만드는 DOM XSS 는 여기서 보지 않는다.
  - 사용자 클릭이 필요한 이벤트(onclick 등)는 보지 않는다. 자동으로 실행되는 것만.

Playwright 가 없거나 브라우저를 못 띄우면 Browser.start() 가 None 을 돌려주고, XSS 점검은 예전처럼 신호(signal)로 남는다.
"""

import secrets

# 브라우저에 넘겨줄 원래 응답 헤더 (실행 여부에 영향을 주는 것만)
PASS_HEADERS = ("content-type", "content-security-policy", "x-content-type-options")


def new_marker_fn() -> str:
    """예) __wsx_3fa9c1e0  — 대상 사이트에 원래 있을 리 없는 함수 이름 (영문·숫자·밑줄만)"""
    return "__wsx_" + secrets.token_hex(4)


class Browser:
    """Chromium 하나를 띄워 두고 페이지만 새로 열어 쓴다 (매번 띄우면 느림)."""

    def __init__(self, pw, browser):
        self._pw = pw
        self._browser = browser

    @classmethod
    def start(cls) -> "Browser | None":
        """브라우저를 띄운다. Playwright 가 없거나 실패하면 None (점검은 브라우저 없이 계속)."""
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return None
        pw = None
        try:
            pw = sync_playwright().start()
            return cls(pw, pw.chromium.launch(headless=True))
        except Exception:
            if pw is not None:
                pw.stop()
            return None

    def executes(self, url: str, body: str, headers: dict, marker_fn: str, wait_ms: int = 400) -> bool:
        """body(응답 HTML)를 url 주소의 문서로 열었을 때 marker_fn() 이 호출되는가.

        url     : 원래 응답 주소. 상대 경로·origin 계산용일 뿐, 실제로 접속하지 않는다.
        headers : 원래 응답 헤더 (CSP 등을 그대로 적용하려고)
        wait_ms : onerror 같은 비동기 이벤트가 일어날 시간
        """
        context = self._browser.new_context(java_script_enabled=True, service_workers="block")
        try:
            page = context.new_page()
            served = {"done": False}

            def handle(route):
                # 첫 문서 요청 한 번만 우리가 가진 응답으로 채운다. 나머지는 전부 차단.
                if not served["done"] and route.request.resource_type == "document":
                    served["done"] = True
                    keep = {k: v for k, v in headers.items() if k.lower() in PASS_HEADERS}
                    keep.setdefault("content-type", "text/html; charset=utf-8")
                    route.fulfill(status=200, headers=keep, body=body)
                else:
                    route.abort()

            page.route("**/*", handle)
            # 페이지의 어떤 스크립트보다 먼저 마커 함수를 만든다. 하는 일은 플래그 하나 세우기뿐.
            page.add_init_script(
                f"window.__wsx_hit = false; window.{marker_fn} = function () {{ window.__wsx_hit = true; }};")
            page.on("dialog", lambda d: d.dismiss())  # 혹시 뜨는 대화상자는 바로 닫는다 (멈춤 방지)
            try:
                page.goto(url, wait_until="load", timeout=5000)
            except Exception:
                return False  # 열리지 않으면 증명 실패로 본다 (신호로 남음)
            page.wait_for_timeout(wait_ms)
            return bool(page.evaluate("window.__wsx_hit === true"))
        finally:
            context.close()

    @property
    def chromium(self):
        """띄워 둔 Chromium 본체. 크롤링용 브라우저를 따로 띄우지 않고 같이 쓰게 한다
        (Playwright 동기 API 는 한 프로세스에 하나만 시작할 수 있다)."""
        return self._browser

    def close(self) -> None:
        try:
            self._browser.close()
        finally:
            self._pw.stop()
