"""스캐너 전체에서 주고받는 데이터 형태 정의."""

from dataclasses import dataclass, field


@dataclass
class Param:
    name: str
    location: str        # "query" (URL ?a=b), "form" (POST 폼 바디), "json" (JSON 바디의 최상위 칸)
                          # 또는 "path:N" (URL 경로의 N 번째 조각, 예: /rest/products/1/reviews 의 '1')
    sample_value: str = ""
    input_type: str = ""  # 폼 입력 칸 종류 (text, password, file, hidden, textarea, select ...). URL 파라미터는 ""


@dataclass
class Observed:
    """스캐너가 받은 응답 하나의 요약. 헤더 점검(OW-SH, OW-CK)은 요청을 새로 보내지 않고 이것만 본다."""
    method: str
    url: str
    status: int
    headers: dict[str, str]                                # 헤더 이름은 소문자
    set_cookies: list[str] = field(default_factory=list)  # Set-Cookie 는 여러 줄일 수 있어서 따로 목록으로


@dataclass
class Endpoint:
    """공격면 하나 = 메서드 + URL + 파라미터 목록."""
    method: str
    url: str             # 쿼리스트링을 뺀 순수 경로 (http://host/search)
    params: list[Param] = field(default_factory=list)
    found_on: str = ""   # 이 엔드포인트를 발견한 페이지
    # 폼의 submit 버튼 이름=값. 점검 대상은 아니지만 요청 때 같이 보낸다.
    # (DVWA 처럼 isset($_POST['btnSign']) 로 버튼 값이 왔는지 확인하는 서버가 많음)
    buttons: dict[str, str] = field(default_factory=dict)
    # 크롤러가 아니라 로그인 전 페이지에서 되살린 로그인 폼이면 True (crawler.login_form_endpoints).
    # SN·CF 같은 엔드포인트 점검은 보지만, 파라미터 공격 점검(SI·XS·CI 등)은 하지 않는다 —
    # 로그인된 계정 A 세션으로 로그인 폼에 공격 입력을 보내면 세션이 다른 사용자로 바뀔 수 있어서.
    login_form: bool = False
    # JSON 바디로 보내는 API 의 원래 바디 (브라우저 크롤링이 가로챈 것). 값의 타입(숫자·불리언·null)과 점검 대상이
    # 아닌 칸(중첩 객체 등)을 그대로 보존하려고 통째로 들고 있다. None 이면 폼/쿼리 방식이다.
    # 점검 때는 이 바디를 복사해 점검 대상 칸만 바꿔 보낸다 (verify/request.py send)
    json_body: dict | None = None

    def key(self) -> tuple:
        """중복 판단용 키. 같은 경로·같은 파라미터 이름이면 같은 엔드포인트로 본다."""
        names = tuple(sorted(p.name for p in self.params))
        return (self.method, self.url, names)
