"""OOB(Out-of-Band) 콜백 리스너 — SSRF(SF) 점검용.

SSRF 는 "서버가 내가 준 주소로 직접 요청을 보내는가"를 봐야 하는데,
그 요청은 응답 화면에 안 나타날 때가 많다 (서버가 받아온 내용을 안 보여 주는 경우).
그래서 우리 쪽에 작은 웹 서버(리스너)를 띄워 두고, 점검 값으로 그 주소를 넣은 뒤
"리스너에 요청이 실제로 들어왔는가"로 판정한다.

  1) new_token()  : 점검마다 겹치지 않는 표식(토큰)을 만든다 → 주소 끝에 붙인다
  2) url_for(tok) : 대상 서버가 접근할 콜백 주소  예) http://host.docker.internal:8765/ws-ab12...
  3) wait(tok, s) : 최대 s 초 동안 그 토큰으로 들어온 요청을 기다린다

안전
  - 기본은 127.0.0.1 에만 묶는다 (같은 네트워크 다른 사람이 접속 못 하게)
  - 받은 요청에는 항상 짧은 고정 문자열만 돌려준다 (공격 내용을 되돌려 주지 않음)
"""

import secrets
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX = "ws-"  # 우리 토큰임을 알아보는 접두사


def body_for(token: str) -> str:
    """리스너가 돌려주는 응답 내용. 토큰이 들어가 있어서 다른 응답과 헷갈리지 않는다."""
    return f"wsoob:{token}"


@dataclass
class Hit:
    """리스너에 들어온 요청 하나."""
    token: str
    method: str
    path: str
    source: str       # 요청을 보낸 쪽 IP
    user_agent: str   # 대상 서버가 어떤 도구로 요청했는지 (curl, PHP, python-requests ...)


class OobListener:
    def __init__(self, listen: str = "127.0.0.1:0", callback_base: str = ""):
        host, _, port = listen.rpartition(":")
        self.hits: list[Hit] = []
        self._lock = threading.Lock()          # 여러 스레드가 hits 를 동시에 고치지 않게
        self._arrived = threading.Condition(self._lock)  # 새 요청이 오면 기다리는 쪽을 깨움
        self._server = ThreadingHTTPServer((host, int(port)), self._handler_class())
        self._thread: threading.Thread | None = None
        # 포트 0 이면 운영체제가 빈 포트를 고른다 → 실제 포트로 콜백 주소를 만든다
        real = f"http://{host}:{self.port}"
        self.callback_base = (callback_base or real).rstrip("/")

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    def _handler_class(self):
        listener = self  # 아래 클래스 안에서 리스너 객체를 쓰기 위해 붙잡아 둠

        class Handler(BaseHTTPRequestHandler):
            def _record(self):
                first = self.path.lstrip("/").split("/")[0].split("?")[0]
                if first.startswith(PREFIX):
                    listener._add(Hit(
                        token=first,
                        method=self.command,
                        path=self.path,
                        source=self.client_address[0],
                        user_agent=self.headers.get("User-Agent", ""),
                    ))
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                if self.command != "HEAD":
                    # 토큰별 고정 문자열. 대상 응답에 이게 보이면 "받아온 내용까지 보여 주는" SSRF
                    self.wfile.write(body_for(first).encode())

            do_GET = do_POST = do_HEAD = _record

            def log_message(self, *args):  # 콘솔에 접속 로그를 찍지 않음
                pass

        return Handler

    def _add(self, hit: Hit) -> None:
        with self._arrived:
            self.hits.append(hit)
            self._arrived.notify_all()

    # ── 점검에서 쓰는 함수 ──────────────────────────────

    def start(self) -> "OobListener":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def new_token(self) -> str:
        return PREFIX + secrets.token_hex(6)

    def url_for(self, token: str) -> str:
        return f"{self.callback_base}/{token}"

    def wait(self, token: str, seconds: float) -> list[Hit]:
        """token 으로 들어온 요청을 최대 seconds 초 기다린다. 이미 왔으면 바로 돌려준다."""
        with self._arrived:
            self._arrived.wait_for(lambda: self._matching(token), timeout=seconds)
            return self._matching(token)

    def _matching(self, token: str) -> list[Hit]:
        return [h for h in self.hits if h.token == token]
