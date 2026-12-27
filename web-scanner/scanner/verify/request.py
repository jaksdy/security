"""점검 값을 넣어 요청을 보내는 도우미.

점검(Check)이 직접 ctx.client 를 쓰지 않고 이 함수를 쓰는 이유
  1) 안전 규칙을 한 곳에서 강제한다 (점검마다 깜빡할 수 있으니까)
       - URL 에 위험 키워드(delete, logout ...)가 있으면 보내지 않음
       - 비밀번호 칸이 있는 폼은 보내지 않음 (비밀번호 변경 폼일 수 있음)
       - POST 폼은 scope 의 submit_forms: true 일 때만
  2) 폼의 나머지 칸은 원래 값을 채워서, 바꾸려는 파라미터만 점검 값으로 바꾼다
  3) 세션이 끊겼으면 다시 로그인하고 한 번 더 보낸다
"""

import copy
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import httpx

from ..crawler import dangerous_word
from ..http_client import OutOfScopeError
from ..models import Endpoint
from .base import Context

MAX_REDIRECTS = 3


class UnsafeRequest(Exception):
    """안전 규칙 때문에 보내지 않은 요청. 엔진이 받아서 '건너뜀'으로 기록한다."""


def check_safe(ctx: Context, ep: Endpoint) -> None:
    cfg = ctx.client.config
    word = dangerous_word(ep.url, cfg.skip_link_words)
    if word:
        raise UnsafeRequest(f"위험 키워드가 있는 URL: {word}")
    if any(p.input_type == "password" for p in ep.params):
        raise UnsafeRequest("비밀번호 칸이 있는 폼 (계정 정보가 바뀔 수 있음)")
    if ep.method == "POST" and not cfg.submit_forms:
        raise UnsafeRequest("POST 폼 제출이 꺼져 있음 (scope 의 submit_forms: true 로 허용)")


def _set_path_segment(url: str, index: int, value: str) -> str:
    """url 의 경로를 '/' 로 나눈 조각 중 index 번째를 value 로 바꾼다 (쿼리·조각(fragment)은 그대로).

    quote(safe="") 로 인코딩해 '/'·물음표 등이 섞여도 다른 경로 조각이나 쿼리로 새지 않는다
    (스코프는 호스트 기준이라 이 자체로 스코프를 벗어나진 않지만, 의도한 조각 하나만 바뀌어야 한다).
    """
    p = urlsplit(url)
    parts = p.path.split("/")
    if 0 <= index < len(parts):
        parts[index] = quote(str(value), safe="")
    return urlunsplit((p.scheme, p.netloc, "/".join(parts), p.query, p.fragment))


def send(ctx: Context, ep: Endpoint, overrides: dict[str, str], timeout: float | None = None,
         follow: bool = True, files: dict | None = None) -> httpx.Response:
    """ep 의 파라미터를 원래 값으로 채우고, overrides 에 있는 것만 바꿔서 보낸다.

    timeout: 이 요청만 쓸 읽기 제한(초). 시간 지연 점검처럼 응답이 일부러 늦는 경우 늘려 쓴다.
    files  : {"칸 이름": (파일명, 바이트, Content-Type)} — 파일 업로드(multipart) 점검용. 그 칸은 data 에서 뺀다.
    follow : False 면 리다이렉트를 따라가지 않고 3xx 응답을 그대로 돌려준다 (오픈 리다이렉트 점검용).
    """
    check_safe(ctx, ep)

    # 경로 조각 파라미터(location "path:N", crawler.path_id_params)는 쿼리·폼 값이 아니라
    # URL 경로 자체를 바꿔서 보낸다 — 원래 값이면 이미 ep.url 에 들어 있으니 손대지 않는다.
    url = ep.url
    path_params = {p.name: p for p in ep.params if p.location.startswith("path:")}
    for name, value in overrides.items():
        p = path_params.get(name)
        if p is not None:
            url = _set_path_segment(url, int(p.location.split(":", 1)[1]), value)

    values = dict(ep.buttons)  # 버튼 값 먼저 (서버가 "폼이 제출됐는지" 확인하는 용도)
    values.update({p.name: p.sample_value for p in ep.params if p.name not in path_params})
    values.update({k: v for k, v in overrides.items() if k not in path_params})
    extra = {"timeout": timeout} if timeout is not None else {}
    if files:
        for name in files:
            values.pop(name, None)
        extra["files"] = files

    # 시도 기록: 무엇을 넣어 봤는지 남긴다 (발견이 없을 때 '미검출 — 이만큼 시도함' 의 근거)
    ctx.trail.append({"family": ctx.family,
                      "values": {k: str(v)[:80] for k, v in overrides.items()} or ({"files": ",".join(files)} if files else {})})

    json_body = None
    if ep.json_body is not None:
        # JSON API: 원래 바디를 복사해 두고 점검 칸만 바꾼다 (다른 칸의 타입·중첩 구조는 그대로 보존).
        # 점검 값은 문자열로 들어간다 — 서버가 숫자만 받으면 거부할 수 있지만, 주입 점검은 문자열이어야 의미가 있다
        json_body = copy.deepcopy(ep.json_body)
        for p in ep.params:
            if p.name not in path_params:
                json_body.setdefault(p.name, p.sample_value)   # OW-HP 가 더한 칸 등 원래 바디에 없던 것
        json_body.update({k: v for k, v in overrides.items() if k not in path_params})

    def once() -> httpx.Response:
        if json_body is not None:
            return ctx.client.post(url, json=json_body, **extra)
        if ep.method == "POST":
            return ctx.client.post(url, data=values, **extra)
        return ctx.client.get(url, params=values, **extra)

    resp = once()
    if ctx.session and ctx.session.is_login_redirect(resp) and ctx.session.relogin():
        resp = once()

    # POST 후 결과 페이지로 보내는 경우가 많아서 리다이렉트는 따라간다 (GET, 스코프 검사 거침)
    for _ in range(MAX_REDIRECTS if follow else 0):
        if not resp.is_redirect:
            break
        target = urljoin(str(resp.url), resp.headers["location"])
        if dangerous_word(target, ctx.client.config.skip_link_words):
            break  # 로그아웃 페이지 등으로 보내면 따라가지 않고 리다이렉트 응답 그대로 돌려준다
        try:
            resp = ctx.client.get(target)
        except OutOfScopeError:
            break  # 스코프 밖으로 가는 리다이렉트(예: ?to=https://외부)는 따라가지 않고 3xx 응답 그대로 돌려준다
    return resp
