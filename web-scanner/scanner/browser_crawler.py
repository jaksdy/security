"""브라우저 크롤러: SPA(React·Angular 등)를 헤드리스 브라우저로 렌더링해 엔드포인트를 모은다.

정적 크롤러(crawler.py)는 서버가 준 HTML 만 보기 때문에, JS 가 그리는 SPA 는 링크도 API 주소도 못 찾는다
(Juice Shop 실측: 요청 1회, 엔드포인트 1개). 여기서는 페이지를 실제로 열어
  1) 화면에 그려진 링크(a href, routerlink — '#/login' 같은 해시 경로 포함)를 따라가고
  2) 브라우저가 스스로 보내는 XHR/fetch(API) 요청을 엔드포인트로 기록한다.

안전 규칙 — 정적 크롤러보다 더 보수적으로
  - 브라우저의 모든 요청은 ScopedClient.gate_browser_request 를 거친다 (스코프·속도 제한·요청 수).
    스코프 밖(다른 사이트의 이미지·스크립트 등)이나 위험 키워드 URL 은 요청 자체를 막는다.
  - 메서드 기준 — 자원을 바꾸거나 지우는 PUT·PATCH·DELETE 는 항상 실제로 보내지 않고 '이런 요청이
    있다'고만 기록한다. GET·HEAD 는 원래부터 실제로 보냈고, POST 는 scope 의 submit_forms(점검
    때 쓰는 그 플래그) 가 true 일 때만 실제로 보낸다 — 꺼져 있으면(기본값) 예전처럼 기록만 한다.
    (사용자 결정 2026-12-02: "클릭 자체를 막기보다 PUT·DELETE 같이 위험한 메서드만 막자" — 전엔
    모든 비-GET 을 똑같이 안 보냈는데, 그러면 클릭으로 열리는 상품 상세 등도 늘 '기록만' 상태였다.)
  - 폼은 무해한 값만 채우고(_dry_run_forms), 폼 밖의 일반 클릭 대상(_click_buttons)도 위험 키워드
    라벨(삭제·로그아웃 등)이 있으면 누르지 않는다 — '어떤 메서드가 나갈지' 는 위 규칙이, '라벨이
    위험해 보이는지' 는 이 필터가 맡는다. submit_forms 를 켜지 않으면 클릭으로 POST가 나가려 해도
    기록만 되므로, 기본값은 여전히 보수적이다.
  - 로그인한 세션의 쿠키를 브라우저에도 넣는다 (크롤러와 같은 계정으로 보이도록).

한계 (TODO.md)
  - JSON 바디로 보내는 API 는 파라미터를 못 만든다(점검 도구가 쿼리·폼만 지원) — 주소만 기록되고
    skipped 에 json 으로 남는다.
  - 폼 밖 검색창은 타이핑+Enter 로(_dry_run_search), 폼 밖 버튼·클릭형 요소는 일반 클릭으로
    (_click_buttons) 자동화한다. 그 결과로 나가는 요청이 안전한지는 위 메서드·라벨 규칙이 막는다.
"""

import json
import re
from collections import deque
from urllib.parse import parse_qsl, urljoin, urlsplit

from .crawler import dangerous_word, endpoint_from_url
from .http_client import OutOfScopeError, ScopedClient
from .models import Endpoint, Observed, Param

# 기록할 요청 종류. 이미지·폰트·스타일·스크립트 같은 정적 자원은 공격면이 아니다
RECORD_TYPES = ("xhr", "fetch", "document")
# 페이지 하나를 열고 네트워크가 잠잠해질 때까지 기다리는 최대 시간(ms)
PAGE_TIMEOUT_MS = 15000
SETTLE_TIMEOUT_MS = 5000   # 로드 뒤 네트워크가 잠잠해지길 더 기다리는 시간 (안 잠잠해도 계속 진행)
# 소켓·번역 파일처럼 어느 페이지에서나 같은 모양으로 나오는 잡음
NOISE_PATHS = ("/socket.io/", "/assets/i18n/")


def start_playwright():
    """Playwright 로 Chromium 을 띄워 (pw, browser) 를 돌려준다. 없거나 실패하면 None."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    pw = None
    try:
        pw = sync_playwright().start()
        return pw, pw.chromium.launch(headless=True)
    except Exception:
        if pw is not None:
            pw.stop()
        return None


def page_key(url: str) -> str:
    """방문 중복 판단용. 해시 경로('#/login')는 SPA 의 서로 다른 화면이라 남기고, 그 밖의 # 는 버린다."""
    p = urlsplit(url)
    frag = p.fragment if p.fragment.startswith("/") else ""
    return p._replace(fragment=frag).geturl()


# 폼 모의 제출 때 칸 종류별로 채울 무해한 값. 여기 없는 종류(체크박스·라디오·hidden·submit 등)는 건드리지 않는다.
# 서버로 가지 않는 가짜 값이다 (비밀번호도 마찬가지 — 제출 요청은 막히고, 비밀번호 칸 값은 기록에 남기지 않는다)
FILL_VALUES = {
    "text": "test", "search": "test", "email": "test@example.com", "password": "Test-pass-1234",
    "number": "1", "tel": "0100000000", "url": "http://example.com", "textarea": "test",
}
MAX_FORMS_PER_PAGE = 3
MAX_CLICKS_PER_PAGE = 15  # 폼 밖 일반 클릭 대상(상품 카드 등) — 비용·중복 클릭 방지용 상한
                          # 네비게이션 바의 토글류 버튼(검색·계정 아이콘 등)이 DOM 순서상 상품
                          # 카드보다 앞에 있어, 상한이 너무 낮으면 상품 카드까지 못 간다

# 쿠키 동의·웰컴 배너 같은 오버레이가 화면을 덮어 다른 클릭을 막는 경우가 많다(Juice Shop 실측으로
# 확인: 웰컴 배너가 상품 버튼을 덮고 있어 클릭이 전부 타임아웃으로 조용히 실패함). 'close'/'dismiss'
# 류 라벨만 — 정보성 안내창을 닫는 동작이라 확인(confirm)·동의 같은 건 포함하지 않는다(그건 '무엇에
# 동의하는지' 모르는 위험한 클릭이라 여기 넣지 않는다).
OVERLAY_DISMISS_HINT = re.compile(r"\bclose\b|\bdismiss\b|닫기", re.I)
MAX_OVERLAY_DISMISS = 3

# 검색창 자동화: SPA 는 검색 칸이 <form> 밖에 혼자 있는 경우가 많아 _dry_run_forms 가 못 본다.
# type·name·id·aria-label·placeholder·role 중 하나에 'search'(또는 '검색')가 있으면 검색창으로 본다.
# 입력 뒤 Enter 만 누른다 — 어떤 요청이 나갈지 몰라도 GET 외엔 _on_route 가 그대로 막아 주므로
# (버튼 클릭과 달리) 클릭 대상이 '무슨 동작인지' 미리 몰라도 되는, 안전하게 자동화할 수 있는 입력이다.
SEARCH_HINT = re.compile(r"search|검색", re.I)
SEARCH_QUERY = "wstest"
MAX_SEARCH_PER_PAGE = 2


def _looks_like_search_input(f) -> bool:
    kind = (f.get_attribute("type") or "text").lower()
    if kind not in ("text", "search"):
        return False
    hints = " ".join(filter(None, [
        f.get_attribute("type"), f.get_attribute("name"), f.get_attribute("id"),
        f.get_attribute("aria-label"), f.get_attribute("placeholder"), f.get_attribute("role"),
    ]))
    return bool(SEARCH_HINT.search(hints))

# 이 이름의 칸은 값을 저장하지 않는다 (결과 파일·보고서에 남지 않게). 비밀번호 류는 점검 도구가
# 보내지도 않게(verify/request.py check_safe 가 password 칸이 있는 폼을 막는다) input_type 도 password 로 둔다
PASSWORD_NAME = re.compile(r"pass|pwd|secret|(^|[_.-])pw($|[_.-])", re.I)
SECRET_NAME = re.compile(r"token|otp|cvv|card|ssn|key", re.I)
JSON_SCALARS = (str, int, float, bool, type(None))


def json_endpoint(method: str, url: str, body: str, found_on: str) -> Endpoint | None:
    """가로챈 JSON 바디에서 엔드포인트를 만든다. 최상위 칸 중 값이 단순한 것(문자열·숫자·불리언·null)만
    점검 대상 파라미터가 되고, 중첩 객체·배열 칸은 원래 바디에 그대로 둔다. 객체가 아니면 None."""
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    params, kept = [], {}
    for name, value in data.items():
        # 이름으로 못 알아봐도(예: "pw", "k") 폼 모의 제출 때 비밀번호 칸에 우리가 넣은 값이 실려 있으면 비밀번호 칸이다
        is_password = bool(PASSWORD_NAME.search(name)) or value == FILL_VALUES["password"]
        if is_password or SECRET_NAME.search(name):
            value = ""   # 값 자체를 저장하지 않는다
        kept[name] = value
        if isinstance(value, JSON_SCALARS) and not isinstance(value, bool):
            params.append(Param(name, "json", "" if value is None else str(value), "password" if is_password else ""))
    if not params:
        return None
    ep = Endpoint(method, url, params, found_on)
    ep.json_body = kept
    return ep


def _is_noise(url: str) -> bool:
    path = urlsplit(url).path + "/"
    return any(n in path for n in NOISE_PATHS)


class BrowserCrawler:
    def __init__(self, client: ScopedClient, progress=None):
        self.client = client
        self.progress = progress
        self.endpoints: dict[tuple, Endpoint] = {}
        self.skipped: list[dict] = []
        self._found_on = ""
        self._redirects: list[str] = []   # 브라우저가 만난 리다이렉트 목적지 (다음에 방문할 후보)

    def _skip(self, url: str, kind: str, reason: str) -> None:
        self.skipped.append({"url": url, "kind": kind, "reason": reason})

    def _add(self, ep: Endpoint) -> None:
        self.endpoints.setdefault(ep.key(), ep)

    # ── 브라우저 요청 관문 ────────────────────────────────
    # PUT·PATCH·DELETE 는 자원을 바꾸거나 지우는 메서드라 submit_forms 와 무관하게 항상 기록만 하고
    # 절대 실제로 보내지 않는다(사용자 결정, 2026-12-02: "PUT·DELETE 같이 위험한 행위만 제한"). GET·HEAD 는
    # 원래부터 안전하게 실제로 보냈고, POST 는 scope 의 submit_forms(점검 때 쓰는 그 플래그와 같은 것) 가
    # true 일 때만 실제로 보낸다 — 켜지 않으면 기존처럼 기록만 하는 보수적 동작 그대로.
    DANGEROUS_METHODS = ("PUT", "PATCH", "DELETE")

    def _on_route(self, route) -> None:
        req = route.request
        url, method = req.url, req.method
        word = dangerous_word(url, self.client.config.skip_link_words)
        if word:
            self._skip(url, "danger", f"위험 키워드: {word}")
            route.abort()
            return
        if method in self.DANGEROUS_METHODS:
            self._record_unsent(req)
            route.abort()
            return
        if method == "POST" and not self.client.config.submit_forms:
            # submit_forms 꺼짐(기본값) — 예전처럼 보내지 않고 기록만 한다
            self._record_unsent(req)
            route.abort()
            return
        if method not in ("GET", "HEAD", "POST"):
            self._record_unsent(req)   # 모르는 메서드는 안전하게 기록만
            route.abort()
            return
        if not self.client.gate_browser_request(method, url):
            self._skip(url, "host", "스코프 밖 (브라우저 요청 차단)")
            route.abort()
            return
        if req.resource_type in RECORD_TYPES and not _is_noise(url):
            if method == "POST":
                ep = self._endpoint_from_post_body(req)
                if ep is not None:
                    self._add(ep)
                else:
                    self._skip(url, "json", "POST 요청의 바디가 폼·JSON 모양이 아니거나 점검할 칸이 없음")
            else:
                self._add(endpoint_from_url(url, found_on=self._found_on))
        # route.continue_() 로 그냥 보내면 브라우저가 리다이렉트를 '자기가' 따라가서, 스코프 밖으로 가는
        # 리다이렉트(?to=https://외부)가 관문을 거치지 않고 실제로 나간다 (Juice Shop 실측: github.com 이 열렸음).
        # 3xx 응답을 브라우저에 그대로 넘겨도 마찬가지로 관문 없이 따라간다(실험으로 확인).
        # 그래서 우리가 직접 받아(max_redirects=0) 3xx 면 따라가지 않는 빈 200 으로 바꿔 넘기고,
        # Location 은 '다음에 방문할 주소' 로만 적어 둔다 — 방문할 때 goto 가 이 관문을 다시 지난다.
        try:
            resp = route.fetch(max_redirects=0)
            if 300 <= resp.status < 400:
                loc = resp.headers.get("location")
                if loc:
                    self._redirects.append(urljoin(url, loc))
                headers = {k: v for k, v in resp.headers.items() if k.lower() not in ("location", "content-length")}
                route.fulfill(status=200, headers=headers, body="")
            else:
                route.fulfill(response=resp)
        except Exception:
            try:
                route.abort()
            except Exception:
                pass

    def _record_unsent(self, req) -> None:
        """실제로 보내지 않는 요청을 기록한다. POST 는 전송만 안 할 뿐 몸체를 파싱해 엔드포인트로
        남긴다(점검 때 request.send() 가 submit_forms 를 다시 확인하므로 여기선 못 보내도 상관없다).
        PUT·PATCH·DELETE 등은 엔드포인트로 만들면 점검 때 GET 으로 잘못 보내게 될 수 있어 주소만
        skipped 에 남긴다."""
        url = req.url
        try:
            self.client.check_scope(req.method, url)
        except OutOfScopeError:
            return
        if req.resource_type not in RECORD_TYPES or _is_noise(url):
            return
        if req.method == "POST":
            ep = self._endpoint_from_post_body(req)
            if ep is not None:
                self._add(ep)
            else:
                self._skip(url, "json", "POST 요청의 바디가 폼·JSON 모양이 아니거나 점검할 칸이 없음")
            return
        self._skip(url, "unsent", f"{req.method} 요청은 보내지 않고 주소만 확인")

    def _endpoint_from_post_body(self, req) -> Endpoint | None:
        """submit_forms 가 켜져 실제로 보내는 POST 의 몸체(폼 인코딩·JSON)에서 파라미터를 뽑는다.
        몸체 형식을 모르면(파일 업로드 multipart 등) None — 그 요청은 실제로 보내지되 점검 대상은 안 된다."""
        url = req.url.split("?")[0]
        ctype = (req.headers.get("content-type") or "").lower()
        body = req.post_data or ""
        if "application/x-www-form-urlencoded" in ctype:
            params = {n: Param(n, "form", v) for n, v in parse_qsl(body, keep_blank_values=True)}
            return Endpoint(req.method, url, list(params.values()), self._found_on)
        if "json" in ctype:
            return json_endpoint(req.method, url, body, self._found_on)
        return None

    def _on_response(self, resp) -> None:
        try:
            raw = resp.headers_array()
            self.client.record_observed(Observed(
                method=resp.request.method, url=resp.url, status=resp.status,
                headers={h["name"].lower(): h["value"] for h in raw},
                set_cookies=[h["value"] for h in raw if h["name"].lower() == "set-cookie"],
            ))
        except Exception:
            pass

    # ── 폼 모의 제출 (전송 차단) ───────────────────────────
    def _dry_run_forms(self, page) -> None:
        """페이지의 폼에 무해한 값을 채우고 제출 버튼을 눌러, 앱이 보내려는 요청을 가로채 기록한다.

        SPA 의 로그인·가입·검색·주문 같은 요청은 사용자가 폼을 제출해야 나타난다. GET 폼은 평소처럼
        스코프·위험 키워드 관문만 거쳐 실제로 나간다. POST 폼은 submit_forms 가 꺼져 있으면(기본값)
        _on_route 가 실제로 보내지 않고 '무엇을 보내려 했는지' 만 기록하고, 켜져 있으면 무해한 값
        그대로 실제로 전송된다(가입·주문 등이 실제로 접수될 수 있음 — scope.yaml 에서 명시적으로
        켠 경우에만). 비밀번호 칸 값은 어느 경우든 기록에 남지 않는다.
        """
        cfg = self.client.config
        try:
            forms = page.query_selector_all("form")[:MAX_FORMS_PER_PAGE]
        except Exception:
            return
        for form in forms:
            try:
                fields = form.query_selector_all("input, textarea")
                has_password = any((f.get_attribute("type") or "").lower() == "password" for f in fields)
                method = (form.get_attribute("method") or "").lower()
                # action 이 있는 일반 GET 폼에 비밀번호를 넣어 누르면 비밀번호가 주소에 실려 나간다 — 건너뜀
                if has_password and form.get_attribute("action") and method != "post":
                    continue
                if any((f.get_attribute("type") or "").lower() == "file" for f in fields):
                    continue
                for f in fields:
                    kind = (f.get_attribute("type") or "text").lower()
                    value = FILL_VALUES.get(kind)
                    if value is None or not f.is_visible() or not f.is_enabled():
                        continue
                    f.fill(value, timeout=1500)
                btn = form.query_selector("button[type=submit], input[type=submit], button:not([type])")
                if btn is None or not btn.is_visible():
                    continue
                label = " ".join(filter(None, [btn.inner_text() if btn.is_visible() else "",
                                               btn.get_attribute("aria-label"), btn.get_attribute("id"),
                                               btn.get_attribute("name"), btn.get_attribute("value")])).lower()
                if any(w in label for w in cfg.skip_link_words):
                    self._skip(page.url, "danger", f"위험 키워드가 있는 제출 버튼: {label.strip()[:40]}")
                    continue
                if not btn.is_enabled():
                    continue
                btn.click(timeout=2000)
                try:
                    page.wait_for_load_state("networkidle", timeout=2000)
                except Exception:
                    pass
            except Exception:
                continue   # 폼 하나가 이상해도 크롤링은 계속

    # ── 검색창 자동화 (폼 밖의 입력 칸) ────────────────────
    def _dry_run_search(self, page) -> None:
        """<form> 밖에 혼자 있는 검색창에 무해한 글자를 넣고 Enter 를 눌러, 입력해야만 나오는
        요청(검색 API 등)을 끌어낸다. GET 요청만 실제로 보내진다 — _on_route 가 그대로 지킨다.
        """
        try:
            inputs = page.query_selector_all("input")
        except Exception:
            return
        tried = 0
        for f in inputs:
            if tried >= MAX_SEARCH_PER_PAGE:
                break
            try:
                if not _looks_like_search_input(f) or not f.is_visible() or not f.is_enabled():
                    continue
                f.fill(SEARCH_QUERY, timeout=1500)
                f.press("Enter", timeout=1500)
                tried += 1
                try:
                    page.wait_for_load_state("networkidle", timeout=2000)
                except Exception:
                    pass
            except Exception:
                continue   # 입력 칸 하나가 이상해도 크롤링은 계속

    # ── 오버레이(쿠키 동의·웰컴 배너) 치우기 ────────────────
    def _dismiss_overlays(self, page) -> None:
        """'close'/'dismiss' 류 라벨이 있는 버튼만 먼저 눌러 화면을 가리는 안내창을 치운다.

        다른 자동화(폼·검색·클릭)보다 먼저 불러야 한다 — 안 그러면 안내창이 실제 버튼을 덮어
        클릭이 전부 (조용히 실패하는) 타임아웃으로 끝난다.
        """
        try:
            candidates = page.query_selector_all('button, [role="button"]')
        except Exception:
            return
        dismissed = 0
        for el in candidates:
            if dismissed >= MAX_OVERLAY_DISMISS:
                break
            try:
                label = " ".join(filter(None, [
                    el.get_attribute("aria-label"), el.inner_text(), el.get_attribute("title"),
                ]))
                if not OVERLAY_DISMISS_HINT.search(label) or not el.is_visible() or not el.is_enabled():
                    continue
                el.click(timeout=1500)
                dismissed += 1
                page.wait_for_timeout(200)
            except Exception:
                continue

    # ── 폼 밖 일반 클릭(상품 카드 등) ──────────────────────
    def _click_buttons(self, page) -> None:
        """<form> 밖에 있는 버튼류(button, role=button)를 눌러, 클릭해야만 열리는 화면·호출되는
        API(상품 상세의 리뷰 조회 등)를 끌어낸다.

        a href·routerlink 는 이미 링크로 따라가므로 대상이 아니다. 라벨(글자·aria-label·title)에
        위험 키워드(삭제·로그아웃 등, scope 의 skip_link_words)가 있으면 누르지 않는다 — '무엇이
        나갈지' 는 _on_route 의 메서드 규칙(PUT·PATCH·DELETE 항상 차단, POST 는 submit_forms 일 때만)
        이 막고, '라벨이 위험해 보이는지' 는 여기서 거른다.

        클릭마다 버튼 목록을 다시 읽는다 — 언어 전환처럼 화면 전체를 다시 그리는 클릭이 섞여 있으면
        이전에 모아둔 핸들이 전부 DOM 에서 떨어져나가, 그 뒤 후보들을 전부 놓치게 된다.
        """
        cfg = self.client.config
        clicked = 0
        seen_labels: set[str] = set()
        attempts = 0
        max_attempts = MAX_CLICKS_PER_PAGE * 5
        while clicked < MAX_CLICKS_PER_PAGE and attempts < max_attempts:
            try:
                buttons = page.query_selector_all('button, [role="button"]')
            except Exception:
                return
            progressed = False
            for btn in buttons:
                attempts += 1
                if attempts > max_attempts:
                    break
                try:
                    if btn.evaluate("el => el.closest('form') !== null"):
                        continue   # 폼 안의 버튼은 _dry_run_forms 가 이미 처리
                    if not btn.is_visible() or not btn.is_enabled():
                        continue
                    if btn.get_attribute("aria-haspopup"):
                        continue   # 메뉴·목록을 여는 토글일 뿐이다 — 화면 전체를 다시 그려
                                   # 그 뒤 후보 핸들을 깨뜨리기도 하고, 거기서 새 API 호출도 안 나온다
                    if btn.evaluate(
                        "el => !!el.closest('mat-toolbar, mat-sidenav, [role=\"toolbar\"], nav, header')"
                    ):
                        continue   # 내비게이션 바·사이드 드로어 토글 — Esc 로도 안 닫히는 경우가
                                   # 있어 화면을 계속 가린 채로 남고, 콘텐츠도 아니다
                    label = " ".join(filter(None, [
                        btn.inner_text(), btn.get_attribute("aria-label"),
                        btn.get_attribute("title"), btn.get_attribute("id"),
                    ])).lower()
                    if label in seen_labels:
                        continue   # 다시 그려진 뒤 같은 버튼을 또 누르지 않도록
                    seen_labels.add(label)
                    if any(w in label for w in cfg.skip_link_words):
                        self._skip(page.url, "danger", f"위험 키워드가 있는 버튼: {label.strip()[:40]}")
                        continue
                    btn.click(timeout=2000)
                    clicked += 1
                    progressed = True
                    try:
                        page.wait_for_load_state("networkidle", timeout=2000)
                    except Exception:
                        pass
                    # 클릭이 상세 다이얼로그 등 새 오버레이를 띄웠다면 닫아본다
                    try:
                        page.keyboard.press("Escape")
                    except Exception:
                        pass
                    break   # DOM 이 바뀌었을 수 있으니 목록을 다시 읽는다
                except Exception:
                    continue   # 버튼 하나가 이상해도(사라짐·가려짐 등) 크롤링은 계속
            if not progressed:
                break

    # ── 크롤링 ────────────────────────────────────────────
    def crawl(self, browser, cookies: dict[str, str] | None = None) -> list[Endpoint]:
        cfg = self.client.config
        ctx = browser.new_context(user_agent=self.client.user_agent)
        try:
            if cookies:
                host = urlsplit(cfg.targets[0]).hostname or ""
                ctx.add_cookies([{"name": k, "value": v, "domain": host, "path": "/"} for k, v in cookies.items()])
            page = ctx.new_page()
            page.route("**/*", self._on_route)
            page.on("response", self._on_response)

            queue = deque(cfg.targets)
            visited: set[str] = set()
            # 페이지 수는 방문 수로 제한한다 (브라우저 요청은 페이지 하나에도 수십 개라 요청 수로는 못 센다)
            while queue and len(visited) < cfg.max_pages:
                url = queue.popleft()
                key = page_key(url)
                if key in visited:
                    continue
                visited.add(key)
                if dangerous_word(url, cfg.skip_link_words):
                    self._skip(url, "danger", "위험 키워드")
                    continue
                self._found_on = url
                try:
                    page.goto(url, wait_until="load", timeout=PAGE_TIMEOUT_MS)
                except Exception as e:  # 시간 초과·연결 실패. 한 페이지 때문에 전체가 멈추지 않게
                    self._skip(url, "error", f"페이지 열기 실패: {type(e).__name__}")
                    continue
                # JS 가 API 를 부르고 화면을 그릴 시간을 준다. 웹소켓·롱폴링이 있는 앱은 네트워크가
                # 영영 잠잠해지지 않으니, 시간 안에 안 끝나도 실패로 보지 않고 지금까지 모은 것으로 간다
                try:
                    page.wait_for_load_state("networkidle", timeout=SETTLE_TIMEOUT_MS)
                except Exception:
                    pass
                if self.progress:
                    self.progress(url, 200)
                self._add(endpoint_from_url(url, found_on=url))
                self._dismiss_overlays(page)
                # 일부 앱은 웰컴 배너를 로드 후 지연 렌더링한다. 첫 치우기 이후에 뜨는
                # 배너를 잡기 위해 잠깐 기다렸다가 한 번 더 치운다.
                page.wait_for_timeout(1000)
                self._dismiss_overlays(page)
                self._dry_run_forms(page)
                self._dry_run_search(page)
                self._click_buttons(page)
                try:
                    hrefs = page.eval_on_selector_all(
                        "a[href],[routerlink]",
                        "els => els.map(e => e.getAttribute('href') || e.getAttribute('routerlink'))")
                except Exception:
                    hrefs = []
                hrefs += self._redirects   # 리다이렉트 목적지도 후보로 (스코프 밖이면 아래 같은 호스트 조건에서 빠진다)
                self._redirects = []
                for h in hrefs:
                    if not h or h.lower().startswith(("javascript:", "mailto:", "tel:")):
                        continue
                    link = urljoin(page.url, h)
                    if urlsplit(link).netloc == urlsplit(url).netloc and page_key(link) not in visited:
                        queue.append(link)
        finally:
            ctx.close()
        return list(self.endpoints.values())
