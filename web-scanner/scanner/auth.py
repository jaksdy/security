"""로그인 세션: 폼으로 로그인한 뒤 세션 쿠키를 ScopedClient 에 유지한다.

흐름
  1) 로그인 페이지를 GET 해서 비밀번호 칸이 있는 <form> 을 찾는다
  2) 폼의 모든 입력값(숨은 CSRF 토큰, submit 버튼 값 포함)을 그대로 두고 아이디·비밀번호만 채워 제출
  3) 로그인 됐는지 확인 (success_text 가 보이는지, 또는 로그인 폼이 사라졌는지)
  4) 크롤링 중 로그인 페이지로 튕기면 다시 로그인 (최대 MAX_RELOGINS 번)

모든 요청은 ScopedClient 를 거치므로 로그인 요청도 스코프 검사·속도 제한을 받는다.
"""

import os
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from .config import AuthConfig
from .http_client import OutOfScopeError, ScopedClient

MAX_RELOGINS = 3


class LoginError(Exception):
    """로그인에 실패했을 때 발생하는 에러."""


def form_values(form) -> dict[str, str]:
    """폼이 그대로 제출될 때 브라우저가 보내는 값들을 모은다.

    hidden 필드(CSRF 토큰)와 submit 버튼 값도 포함한다.
    서버가 "Login=Login" 같은 버튼 값을 확인하는 경우가 있어서 빼면 로그인이 안 된다.
    """
    data: dict[str, str] = {}
    for field in form.find_all(["input", "textarea", "select"]):
        name = field.get("name")
        if not name:
            continue
        ftype = (field.get("type") or "").lower()
        if field.name == "select":
            option = field.find("option", selected=True) or field.find("option")
            data[name] = (option.get("value") or option.text) if option else ""
        elif ftype in ("checkbox", "radio") and not field.has_attr("checked"):
            continue  # 체크 안 된 항목은 브라우저도 보내지 않음
        else:
            data[name] = field.get("value", "")
    return data


class Session:
    def __init__(self, client: ScopedClient, auth: AuthConfig):
        self.client = client
        self.auth = auth
        self.login_path = urlsplit(auth.login_url).path
        self.relogins = 0
        self.landing_url = ""   # 로그인 후 도착한 페이지. 인증 상태 확인(IS)에 쓴다
        # 로그인 '전' 에 받은 로그인 페이지 원문. 크롤러는 이미 로그인된 세션으로 돌기 때문에
        # login.php 를 다시 열어도 폼이 없을 수 있어, 로그인 폼 자체를 엔드포인트로 못 찾는 경우가
        # 많다(SN 등). crawler.login_form_endpoints() 가 이걸로 로그인 폼을 엔드포인트로 되살린다.
        self.login_page_html = ""
        self.login_page_url = ""

    def _password(self) -> str:
        if self.auth.password_env:
            value = os.environ.get(self.auth.password_env)
            if not value:
                raise LoginError(f"환경변수 {self.auth.password_env} 에 비밀번호가 없습니다.")
            return value
        return self.auth.password

    def is_login_redirect(self, resp: httpx.Response) -> bool:
        """응답이 로그인 페이지로 보내는 리다이렉트인가? (= 세션이 끊김)"""
        if not resp.is_redirect:
            return False
        target = urljoin(str(resp.url), resp.headers.get("location", ""))
        return urlsplit(target).path == self.login_path

    def _has_login_form(self, html: str) -> bool:
        soup = BeautifulSoup(html, "html.parser")
        return soup.find("input", attrs={"name": self.auth.password_field}) is not None

    def looks_like_login(self, resp: httpx.Response) -> bool:
        """이 응답이 '로그인으로 막힌 것'인가? (AC 점검에서 '인증이 필요한 페이지'인지 판단용)

        로그인 페이지로의 리다이렉트, 401/403, 또는 본문에 로그인 폼이 있으면 True.
        """
        if self.is_login_redirect(resp) or resp.status_code in (401, 403):
            return True
        return not resp.is_redirect and self._has_login_form(resp.text)

    def login(self) -> None:
        """로그인한다. 실패하면 LoginError."""
        resp = self.client.get(self.auth.login_url)
        self.login_page_html, self.login_page_url = resp.text, str(resp.url)
        soup = BeautifulSoup(resp.text, "html.parser")
        form = next(
            (f for f in soup.find_all("form") if f.find("input", attrs={"name": self.auth.password_field})),
            None,
        )
        if form is None:
            raise LoginError(
                f"{self.auth.login_url} 에서 비밀번호 칸(name=\"{self.auth.password_field}\")이 있는 폼을 찾지 못했습니다."
            )

        data = form_values(form)
        data[self.auth.username_field] = self.auth.username
        data[self.auth.password_field] = self._password()

        action = urljoin(self.auth.login_url, form.get("action") or self.auth.login_url)
        if (form.get("method") or "GET").upper() == "POST":
            resp = self.client.post(action, data=data)
        else:
            resp = self.client.get(action, params=data)

        # 로그인 후 리다이렉트는 몇 번까지 직접 따라간다 (스코프 검사를 거치도록)
        for _ in range(5):
            if not resp.is_redirect:
                break
            target = urljoin(str(resp.url), resp.headers["location"])
            try:
                resp = self.client.get(target)
            except OutOfScopeError as e:
                raise LoginError(f"로그인 후 {target} 로 이동하려 했지만 스캔 범위 밖이라 멈췄습니다 ({e})")

        if self.is_login_redirect(resp) or self._has_login_form(resp.text):
            raise LoginError("로그인 실패: 아이디·비밀번호를 확인하세요. (로그인 후에도 로그인 폼이 보임)")
        if self.auth.success_text and self.auth.success_text not in resp.text:
            raise LoginError(f"로그인 실패: 성공 확인 문구 '{self.auth.success_text}' 가 페이지에 없습니다.")
        self.landing_url = str(resp.url)   # 로그인 성공 시 도착한 인증된 페이지

        # 로그인 과정에서 서버가 쿠키를 덮어쓸 수 있으므로 추가 쿠키는 로그인 '후'에 넣는다
        for name, value in self.auth.cookies.items():
            self.client.set_cookie(name, value, self.auth.login_url)

    def relogin(self) -> bool:
        """세션이 끊겼을 때 다시 로그인. 횟수를 넘으면 False."""
        if self.relogins >= MAX_RELOGINS:
            return False
        self.relogins += 1
        print(f"[*] 세션이 끊겨 다시 로그인합니다 ({self.relogins}/{MAX_RELOGINS})")
        self.login()
        return True

    # ── 세션 관리 점검(IS)용 도우미 ─────────────────────
    # 모두 ScopedClient 를 거치므로 스코프·속도 제한을 받는다. IS 점검이 쿠키를 바꾸므로
    # 점검 쪽에서 cookie_snapshot()/restore_cookies() 로 원래 로그인 상태를 되돌려 준다.

    def session_cookie_value(self) -> str | None:
        """현재 쿠키 중 '세션 ID' 로 보이는 것의 값. 없으면 None.

        JWT(토큰) 쿠키도 이름 규칙에는 걸리지만 세션 ID 수집용으로는 부적절하므로,
        JWT 모양이 아닌 세션 쿠키를 먼저 고른다 (PHPSESSID 등).
        """
        from .verify import oracle
        matches = [v for n, v in self.client.cookie_dict().items() if oracle.is_session_cookie(n)]
        non_jwt = [v for v in matches if not oracle.JWT_RX.match(v)]
        return (non_jwt or matches or [None])[0]

    def fresh_login_ids(self) -> tuple[str | None, str | None]:
        """빈 쿠키로 시작해 (로그인 전 세션ID, 로그인 후 세션ID) 를 돌려준다.

        세션 고정(fixation) 판정용: 둘이 같으면 로그인해도 세션 ID 를 새로 발급하지 않는 것.
        """
        self.client.clear_cookies()
        self.client.get(self.auth.login_url)       # 로그인 전 세션 쿠키 발급 유도
        before = self.session_cookie_value()
        self.login()
        return before, self.session_cookie_value()

    def is_authenticated(self) -> bool:
        """지금 쿠키로 로그인 상태인가?

        로그인 후 도착했던 페이지(landing_url)를 다시 열어 판별한다. login_url 은 앱에 따라
        로그인 상태에서도 폼을 그대로 보여 줘(DVWA) 판별에 못 쓴다. 비로그인 상태면 보통
        그 페이지가 로그인 폼으로 되돌려 보낸다.
        """
        url = self.landing_url or urljoin(self.auth.login_url, "/")
        resp = self.client.get(url)
        for _ in range(3):                          # 비로그인이면 보통 login 으로 리다이렉트
            if not resp.is_redirect:
                break
            target = urljoin(str(resp.url), resp.headers.get("location", ""))
            try:
                resp = self.client.get(target)
            except OutOfScopeError:
                break
        if urlsplit(str(resp.url)).path == self.login_path:
            return False                            # 로그인 페이지로 되돌려졌으면 비로그인
        if self.auth.success_text:
            return self.auth.success_text in resp.text
        return not self._has_login_form(resp.text)

    def logout(self) -> None:
        """로그아웃 URL 을 연다 (설정에 있을 때만 점검 쪽에서 호출)."""
        resp = self.client.get(self.auth.logout_url)
        for _ in range(3):
            if not resp.is_redirect:
                break
            target = urljoin(str(resp.url), resp.headers.get("location", ""))
            try:
                resp = self.client.get(target)
            except OutOfScopeError:
                break


class SessionKeeper:
    """검증(verify) 중 로그인 상태를 지켜 주는 도우미. (긴 실행에서 세션 만료 → AC·IS 미탐 방지)

    왜 필요한가
      로컬 LLM 처럼 느린 모델을 쓰면 검증이 30분을 넘기도 한다. 그 사이
        - 계정 A: IS 점검의 로그아웃·서버 타임아웃으로 끊길 수 있고
        - 계정 B: 처음에 한 번 로그인한 뒤 요청이 없어 '유휴 만료'로 먼저 끊긴다
      끊긴 쿠키로 AC 를 돌리면 "B 도 막힘" 으로 보여 IDOR 를 놓친다.

    방법
      로그인이 필요한 점검을 돌리기 직전에 ensure() 를 부른다.
      마지막 확인 뒤 interval 초가 지났을 때만 실제로 확인한다 (점검마다 요청을 늘리지 않으려고).
      확인 요청 자체가 세션을 살려 두는 효과(유휴 만료 방지)도 있다.
    """

    MAX_RELOGINS = 10   # 계정마다 재로그인 상한. 로그인이 계속 실패하면 무한 반복하지 않게

    def __init__(self, a: Session, b: Session | None = None, interval: float = 120.0, clock=None):
        import time
        self.a = a
        self.b = b                  # B 는 자기 ScopedClient 를 계속 들고 있어야 한다 (닫지 말 것)
        self.interval = interval
        self.clock = clock or time.monotonic
        self.last_check = self.clock()       # 막 로그인한 상태에서 시작하므로 지금을 '확인함' 으로 둔다
        self.relogins = {"A": 0, "B": 0}
        self.events: list[dict] = []         # 결과 파일용 기록: {"account", "before", "ok"}
        self.disabled: set[str] = set()      # 재로그인이 실패한 계정. 더는 시도하지 않음

    def b_cookies(self):
        """AC 점검이 쓸 B 의 현재 쿠키."""
        return self.b.client.cookie_snapshot() if self.b else None

    def ensure(self, before: str = "", force: bool = False) -> bool:
        """필요하면 A·B 로그인 상태를 확인하고 끊겼으면 다시 로그인. 무언가 갱신했으면 True."""
        if not force and self.clock() - self.last_check < self.interval:
            return False
        self.last_check = self.clock()
        changed = False
        for name, sess in (("A", self.a), ("B", self.b)):
            if sess is None or name in self.disabled:
                continue
            if sess.is_authenticated():
                continue
            changed |= self._relogin(name, sess, before)
        return changed

    def _relogin(self, name: str, sess: Session, before: str) -> bool:
        if self.relogins[name] >= self.MAX_RELOGINS:
            self.disabled.add(name)
            print(f"[!] 계정 {name} 재로그인 상한({self.MAX_RELOGINS}회) 도달 → 더는 시도하지 않음")
            return False
        self.relogins[name] += 1
        try:
            sess.client.clear_cookies()          # 만료된 쿠키를 지우고 깨끗하게 로그인
            sess.login()
        except LoginError as e:
            self.disabled.add(name)
            self.events.append({"account": name, "before": before, "ok": False})
            print(f"[!] 계정 {name} 재로그인 실패 → 이후 이 계정이 필요한 점검 결과는 불완전할 수 있음: {e}")
            return False
        self.events.append({"account": name, "before": before, "ok": True})
        print(f"[*] 세션 만료 감지 → 계정 {name} 다시 로그인 ({before or '점검 전'})")
        return True
