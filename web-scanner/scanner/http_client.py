"""스코프 가드가 붙은 HTTP 클라이언트.

스캐너의 모든 요청은 반드시 이 클래스를 거친다.
그래서 여기서 막으면 프로그램 전체에서 막힌다 (LLM이 뭐라고 하든 상관없이).
"""

import time
from urllib.parse import urlsplit

import httpx

from .config import ScanConfig
from .models import Observed

MAX_OBSERVED = 1000  # 응답 기록 최대 개수 (메모리를 너무 쓰지 않도록)


class OutOfScopeError(Exception):
    """허용 범위 밖으로 요청하려 할 때 발생하는 에러.

    kind: 어떤 규칙에 걸렸는지 (scheme / host / method / path). 결과를 묶어서 보여 줄 때 쓴다.
    """

    def __init__(self, message: str, kind: str = "other"):
        super().__init__(message)
        self.kind = kind


def is_excluded_path(path: str, excluded: str) -> bool:
    """경로 단위로 비교한다.

    excluded="/logout" 이면  /logout, /logout/x 는 제외  /logout-history 는 제외 안 함
    (단순 startswith 로 비교하면 /logout-history 까지 막힌다)
    """
    base = excluded.rstrip("/")
    return path == excluded or path == base or path.startswith(base + "/")


class ScopedClient:
    # 우리 스캐너의 User-Agent. SF 점검이 "리스너에 온 요청이 우리 자신이 보낸 것인지" 가릴 때도 쓴다
    user_agent = "webscanner-study/0.1"

    def __init__(self, config: ScanConfig, transport: httpx.BaseTransport | None = None):
        """transport 는 테스트용. 가짜 서버를 끼워 넣을 때만 쓰고, 평소에는 비워 둔다."""
        self.config = config
        self.request_count = 0
        self.observed: list[Observed] = []  # 받은 응답 요약 (헤더 점검용)
        self._last_request_at = 0.0
        # httpx.Client: 연결을 재사용해서 빠르고, 쿠키(세션)도 유지해 줌
        self._client = httpx.Client(
            timeout=10,
            follow_redirects=False,  # 리다이렉트도 스코프 검사를 거치도록 직접 처리
            headers={"User-Agent": self.user_agent},
            transport=transport,
        )

    def set_cookie(self, name: str, value: str, url: str) -> None:
        """url 의 호스트에 쿠키를 넣는다. 스코프 밖 호스트에는 넣지 않는다."""
        self.check_scope("GET", url)
        self._client.cookies.set(name, value, domain=urlsplit(url).hostname or "")

    def cookie_snapshot(self) -> httpx.Cookies:
        """지금 쿠키(세션)의 복사본. 세션 점검(IS·CC)이 쿠키를 바꿨다가 되돌릴 때 쓴다."""
        return httpx.Cookies(self._client.cookies)

    def restore_cookies(self, jar: httpx.Cookies) -> None:
        self._client.cookies = httpx.Cookies(jar)

    def cookie_dict(self) -> dict[str, str]:
        return {c.name: c.value for c in self._client.cookies.jar}

    def clear_cookies(self) -> None:
        self._client.cookies.clear()

    def check_scope(self, method: str, url: str) -> None:
        """허용되지 않은 요청이면 OutOfScopeError 를 던진다."""
        parts = urlsplit(url)
        host = parts.netloc.lower()

        if parts.scheme not in ("http", "https"):
            raise OutOfScopeError(f"지원하지 않는 스킴: {url}", "scheme")
        if host not in self.config.allowed_hosts:
            raise OutOfScopeError(f"허용되지 않은 호스트: {host}", "host")
        if method.upper() in self.config.blocked_methods:
            raise OutOfScopeError(f"차단된 메서드: {method}", "method")
        for excluded in self.config.exclude_paths:
            if is_excluded_path(parts.path or "/", excluded):
                raise OutOfScopeError(f"제외 경로: {parts.path}", "path")

    def _wait_for_rate_limit(self) -> None:
        """초당 요청 수를 넘지 않도록 필요한 만큼 잠깐 쉰다."""
        min_gap = 1.0 / self.config.max_requests_per_second
        elapsed = time.monotonic() - self._last_request_at
        if elapsed < min_gap:
            time.sleep(min_gap - elapsed)
        self._last_request_at = time.monotonic()

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        self.check_scope(method, url)   # 1) 범위 검사 (통과 못 하면 여기서 끝)
        self._wait_for_rate_limit()     # 2) 속도 제한
        self.request_count += 1
        resp = self._client.request(method, url, **kwargs)  # 3) 실제 전송
        self._record(resp)                                  # 4) 응답 요약 기록
        return resp

    def gate_browser_request(self, method: str, url: str) -> bool:
        """브라우저(크롤링용)가 보내려는 요청을 허용해도 되는가. 스코프 검사 + 속도 제한 + 요청 수 집계를 한다.

        브라우저의 모든 요청이 반드시 여기를 거치게 해서, httpx 로 보낼 때와 같은 안전 규칙을 받는다.
        허용 범위 밖이면 False (호출한 쪽이 요청을 막는다).
        """
        try:
            self.check_scope(method, url)
        except OutOfScopeError:
            return False
        self._wait_for_rate_limit()
        self.request_count += 1
        return True

    def record_observed(self, obs: Observed) -> None:
        """브라우저가 받은 응답 요약도 헤더 점검(OW-SH, OW-CK)이 볼 수 있게 남긴다."""
        if len(self.observed) < MAX_OBSERVED:
            self.observed.append(obs)

    def _record(self, resp: httpx.Response) -> None:
        if len(self.observed) >= MAX_OBSERVED:
            return
        self.observed.append(Observed(
            method=resp.request.method,
            url=str(resp.request.url),
            status=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            set_cookies=resp.headers.get_list("set-cookie"),
        ))

    def get(self, url: str, **kwargs) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> httpx.Response:
        return self.request("POST", url, **kwargs)

    def close(self) -> None:
        self._client.close()
