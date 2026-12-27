"""크롤러: 시작 주소부터 링크를 따라가며 엔드포인트(공격면)를 모은다.

지금은 정적 HTML만 본다 (a 태그, form 태그).
JS로 그리는 SPA는 나중에 Playwright로 확장할 예정.
"""

import re
from collections import deque
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .auth import Session
from .http_client import OutOfScopeError, ScopedClient
from .models import Endpoint, Param


def strip_query(url: str) -> str:
    """http://a/b?x=1#top  ->  http://a/b"""
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


BUTTON_TYPES = ("submit", "button", "image", "reset")


def dangerous_word(url: str, words: list[str]) -> str | None:
    """경로·쿼리에 위험 키워드가 있으면 그 단어를, 없으면 None 을 돌려준다.

    예) /board/delete?id=3  -> "delete"
    호스트 이름은 보지 않는다 (remove.example.com 같은 도메인 때문에 전부 막히지 않게).
    """
    p = urlsplit(url)
    text = (p.path + "?" + p.query).lower()
    for w in words:
        if w in text:
            return w
    return None


# 경로에 값이 들어가는 API(예: /rest/products/1/reviews 의 '1') 변조 대상.
# 순수 숫자 조각만 — 안전하게 "이웃 값"을 만들 수 있고(AC 의 id_tamper_candidates), 영문 slug 등은
# 추측이 불가능해 대상으로 삼지 않는다(기존 AC 문자열 식별자 처리와 같은 원칙).
_NUMERIC_SEGMENT = re.compile(r"^\d+$")


def path_id_params(path: str) -> list[Param]:
    """URL 경로의 순수 숫자 조각마다 변조용 Param 을 만든다.

    이름은 'id_<조각 순번>' — planner.classify_by_rule 이 'id_' 로 시작하는 이름을 'id' 타입으로
    보므로(startswith(h+'_')), 분류기를 손대지 않고도 그 타입에 달린 점검(SI·AC)이 그대로 붙는다.
    location 은 'path:<조각 순번>' — request.send() 가 쿼리·폼으로 보내지 않고 그 자리의 URL
    경로 조각을 바꿔 보낸다(순번은 '/' 로 나눈 조각의 인덱스, 맨 앞 빈 조각 포함).
    """
    parts = path.split("/")
    return [Param(f"id_{i}", f"path:{i}", seg) for i, seg in enumerate(parts) if _NUMERIC_SEGMENT.match(seg)]


def endpoint_from_url(url: str, found_on: str) -> Endpoint:
    """URL의 경로 숫자 조각 + 쿼리스트링을 파라미터로 분해해서 GET 엔드포인트로 만든다."""
    u = urlsplit(url)
    params: dict[str, Param] = {p.name: p for p in path_id_params(u.path)}
    for name, value in parse_qsl(u.query, keep_blank_values=True):
        params.setdefault(name, Param(name, "query", value))  # ?a=1&a=2 처럼 같은 이름이면 처음 것만
    return Endpoint("GET", strip_query(url), list(params.values()), found_on)


def endpoints_from_forms(soup: BeautifulSoup, page_url: str) -> list[Endpoint]:
    """페이지 안의 <form> 마다 엔드포인트 하나씩 만든다."""
    result = []
    for form in soup.find_all("form"):
        action = urljoin(page_url, form.get("action") or page_url)
        method = (form.get("method") or "GET").upper()
        location = "form" if method == "POST" else "query"

        params: dict[str, Param] = {}  # 이름 -> Param (같은 이름의 라디오 버튼 등은 하나만)
        buttons: dict[str, str] = {}
        for field in form.find_all(["input", "textarea", "select", "button"]):
            name = field.get("name")
            if not name or name in params:  # name 없는 칸은 전송 안 됨, 같은 이름은 이미 있음
                continue
            # <input> 은 type 속성, <textarea>/<select> 는 태그 이름을 입력 종류로 쓴다
            if field.name == "button":
                input_type = (field.get("type") or "submit").lower()  # <button> 의 기본 type 은 submit
            elif field.name == "input":
                input_type = (field.get("type") or "text").lower()
            else:
                input_type = field.name
            if input_type in BUTTON_TYPES:
                # 버튼은 점검 대상이 아니라 따로 둔다. 브라우저는 누른 버튼 하나만 보내므로 첫 submit 만
                if input_type in ("submit", "image") and not buttons:
                    buttons[name] = field.get("value", "")
                continue
            if field.name == "select":
                # 브라우저는 선택된 항목(없으면 첫 항목)의 값을 보낸다
                option = field.find("option", selected=True) or field.find("option")
                value = (option.get("value") or option.text) if option else ""
            else:
                value = field.get("value", "")
            params[name] = Param(name, location, value, input_type)

        result.append(Endpoint(method, strip_query(action), list(params.values()), page_url, buttons))
    return result


def login_form_endpoints(session: Session) -> list[Endpoint]:
    """session.login() 이 로그인 '전' 에 받아 둔 로그인 페이지를 다시 파싱해, 비밀번호 칸이 있는
    폼만 엔드포인트로 돌려준다.

    크롤러는 이미 로그인된 세션으로 돌기 때문에 login.php 를 다시 열어도 이미 로그인됐다며
    튕기거나 폼이 사라져, 로그인 폼 자체를 엔드포인트로 못 찾는 경우가 많다(SN 등 비밀번호 폼을
    보는 점검이 로그인 폼 자체는 놓치게 됨, DVWA 실측으로 확인). login() 이 호출된 적 없으면 빈 목록.
    """
    if not session.login_page_html:
        return []
    soup = BeautifulSoup(session.login_page_html, "html.parser")
    forms = endpoints_from_forms(soup, session.login_page_url)
    found = [ep for ep in forms if any(p.input_type == "password" for p in ep.params)]
    for ep in found:
        ep.login_form = True   # 파라미터 공격 점검 제외 표시 (engine.targets_for)
    return found


def merge_login_forms(endpoints: list[Endpoint], *sessions: "Session | None") -> list[Endpoint]:
    """크롤링한 endpoints 에, 주어진 세션들의 로그인 폼을 중복 없이 더한 새 목록을 돌려준다.

    None 인 세션은 그냥 건너뛴다(둘째 계정을 안 쓰는 스캔 등). 보통 계정마다 로그인 페이지가
    같아서 첫 세션 것만 실제로 더해지지만, 다를 수도 있으니 전부 확인한다.
    """
    merged = list(endpoints)
    known = {ep.key() for ep in merged}
    for session in sessions:
        if session is None:
            continue
        for extra in login_form_endpoints(session):
            if extra.key() not in known:
                merged.append(extra)
                known.add(extra.key())
    return merged


class Crawler:
    def __init__(self, client: ScopedClient, session: Session | None = None, progress=None):
        self.client = client
        self.progress = progress                    # 진행 알림 함수 (웹 UI 용). progress(방문한 URL, 상태코드)
        self.session = session                      # 로그인 세션 (없으면 비로그인 크롤링)
        self.endpoints: dict[tuple, Endpoint] = {}  # key -> Endpoint (중복 제거용)
        # 건너뛴 URL: {"url", "kind", "reason"}
        #   kind = host(스코프 밖 호스트) / path / method / scheme / danger(위험 키워드) / error(요청 실패)
        self.skipped: list[dict] = []

    def _skip(self, url: str, kind: str, reason: str) -> None:
        self.skipped.append({"url": url, "kind": kind, "reason": reason})

    def _fetch(self, url: str):
        """GET 요청. 로그인 페이지로 튕기면 다시 로그인하고 한 번 더 요청한다."""
        resp = self.client.get(url)
        if self.session and self.session.is_login_redirect(resp) and self.session.relogin():
            resp = self.client.get(url)
        return resp

    def _add(self, ep: Endpoint) -> None:
        self.endpoints.setdefault(ep.key(), ep)

    def crawl(self) -> list[Endpoint]:
        cfg = self.client.config
        queue = deque(cfg.targets)  # 방문할 URL 대기열 (BFS: 가까운 페이지부터)
        visited: set[str] = set()
        start_count = self.client.request_count

        # 실제로 보낸 요청 수로 센다. (스코프 밖·위험 링크는 요청을 안 보내므로 max_pages 에 안 들어감)
        while queue and self.client.request_count - start_count < cfg.max_pages:
            url = queue.popleft()
            if url in visited:
                continue
            visited.add(url)

            word = dangerous_word(url, cfg.skip_link_words)
            if word:
                self._skip(url, "danger", f"위험 키워드: {word}")
                continue

            try:
                resp = self._fetch(url)
            except OutOfScopeError as e:
                self._skip(url, e.kind, str(e))
                continue
            except Exception as e:  # 연결 실패 등. 한 페이지 실패로 전체가 멈추지 않게
                self._skip(url, "error", f"요청 실패: {e}")
                continue

            if self.progress:
                self.progress(url, resp.status_code)

            # 쿼리스트링이 있는 URL 자체도 공격면이다
            self._add(endpoint_from_url(url, found_on=url))

            # 리다이렉트면 Location 을 대기열에 넣는다 (스코프 검사는 다음 요청 때 자동으로)
            if resp.is_redirect and "location" in resp.headers:
                queue.append(urljoin(url, resp.headers["location"]))
                continue

            if "text/html" not in resp.headers.get("content-type", ""):
                continue

            soup = BeautifulSoup(resp.text, "html.parser")

            for form_ep in endpoints_from_forms(soup, url):
                self._add(form_ep)

            for a in soup.find_all("a", href=True):
                link = urljoin(url, a["href"]).split("#")[0]
                if link not in visited:
                    queue.append(link)

        return list(self.endpoints.values())
