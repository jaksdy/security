"""scope.yaml 을 읽어서 파이썬 객체로 바꿔주는 모듈."""

from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit

import yaml

PROVIDERS = ("none", "claude", "claude-code", "ollama")

# 크롤러가 따라가지 않을 링크 키워드 (GET 으로 데이터를 지우거나 세션을 끊는 링크 방지)
DEFAULT_SKIP_LINK_WORDS = [
    "delete", "remove", "logout", "logoff", "signout",
    "drop", "destroy", "unsubscribe", "withdraw",
]


# @dataclass: 값을 담는 "상자" 클래스를 짧게 만들어 주는 문법.
# 아래처럼 쓰면 __init__ 같은 기본 코드를 파이썬이 자동으로 만들어 줌.
@dataclass
class LLMConfig:
    provider: str = "none"
    model: str = "claude-opus-5-5"
    effort: str = "low"
    only_unknown: bool = False  # True: 규칙으로 분류 못 한(other) 파라미터만 LLM에 묻는다 (비용 절약)


@dataclass
class AuthConfig:
    """폼 로그인 설정. 로그인 후 세션 쿠키를 유지한 채 크롤링한다."""
    login_url: str
    username: str
    password: str = ""          # 직접 쓰기 (연습용 앱의 공개된 기본 계정 정도만)
    password_env: str = ""      # 또는 환경변수 이름 (실제 계정은 이쪽 권장: 파일에 비밀번호가 남지 않음)
    username_field: str = "username"
    password_field: str = "password"
    success_text: str = ""      # 로그인 성공 후 페이지에 보이는 문구 (예: Logout). 비우면 로그인 폼이 사라졌는지로 판단
    cookies: dict[str, str] = field(default_factory=dict)  # 로그인 후 추가로 넣을 쿠키 (예: DVWA security=low)
    logout_url: str = ""        # IS 점검용: 로그아웃 후 세션 재사용 확인. 비우면 그 부분만 건너뜀
    # AC(IDOR) 의 둘째 계정(second_account)에서: 이 계정 본인의 식별자 값 (파라미터 이름 -> 값).
    # 예: {"email": "gordonb@dvwa.test"}. 이메일·UUID 같은 문자열 식별자는 숫자 id(±1)처럼 안전하게
    # 추측할 수 없어서, 추측 대신 '이미 알고 있는 둘째 계정 본인의 진짜 값' 을 쓴다 (이것도 추측이 아니라
    # username/password 처럼 사용자가 미리 아는 값을 적어 주는 것).
    identifiers: dict[str, str] = field(default_factory=dict)


@dataclass
class OobConfig:
    """SF(SSRF) 점검용 콜백 리스너 설정. scope 에 oob 항목이 없으면 SF 는 자동으로 건너뜀."""
    listen: str = "127.0.0.1:8765"   # 우리 PC 에서 리스너를 띄울 주소:포트 (기본은 내 PC 에서만 접속 가능)
    callback_url: str = ""           # 대상 서버가 리스너에 접속할 때 쓰는 주소. 비우면 http://{listen}
                                     # 예) 대상이 도커 컨테이너면 http://host.docker.internal:8765
    wait_seconds: float = 3.0        # 점검 값 보낸 뒤 콜백을 기다리는 시간


@dataclass
class ScanConfig:
    targets: list[str]
    allowed_hosts: list[str]
    max_requests_per_second: float = 5
    max_pages: int = 50
    blocked_methods: list[str] = field(default_factory=lambda: ["DELETE", "PUT", "PATCH"])
    exclude_paths: list[str] = field(default_factory=list)
    skip_link_words: list[str] = field(default_factory=lambda: list(DEFAULT_SKIP_LINK_WORDS))
    # 검증(--verify) 때 POST 폼에 점검 값을 넣어 제출해도 되는가.
    # 제출하면 게시글 등록처럼 서버 데이터가 바뀔 수 있어서 기본은 False (GET 만 점검)
    submit_forms: bool = False
    # FU(파일 업로드) 점검 때 무해한 마커 파일을 실제로 올려도 되는가. 서버에 파일이 남으므로 기본 False
    upload_files: bool = False
    # XSS 실행 증명에 헤드리스 브라우저(Playwright Chromium)를 쓸 것인가. 브라우저는 네트워크를 막은 채
    # 이미 받은 응답만 열어 보므로 대상에 추가 요청이 없다. Playwright 가 없으면 true 여도 자동으로 건너뜀
    browser_verify: bool = True
    # 크롤링에 헤드리스 브라우저를 쓸 것인가. SPA(React·Angular 등)는 정적 HTML 에 링크·API 가 없어서
    # 일반 크롤러가 거의 못 찾는다. 켜면 페이지를 렌더링해 화면의 링크와 브라우저가 보내는 XHR/fetch(API)
    # 요청을 엔드포인트로 모은다 (GET 만 실제 전송, 클릭·입력 없음). 기본 False
    browser_crawl: bool = False
    llm: LLMConfig = field(default_factory=LLMConfig)
    auth: AuthConfig | None = None  # 없으면 로그인 없이 크롤링
    second_account: AuthConfig | None = None  # AC(IDOR) 점검용 둘째 계정. 없으면 AC 자동 skip
    oob: OobConfig | None = None              # SF(SSRF) 점검용 콜백 리스너. 없으면 SF 자동 skip


def _field_names(cls) -> set[str]:
    """dataclass 에 정의된 필드 이름 목록. 설정 파일의 오타를 찾는 데 쓴다."""
    return {f.name for f in fields(cls)}


def _check_unknown_keys(data: dict, cls, where: str) -> None:
    unknown = set(data) - _field_names(cls)
    if unknown:
        raise ValueError(f"{where}에 알 수 없는 항목: {', '.join(sorted(unknown))} (오타인지 확인하세요)")


def _check_str_list(cfg: ScanConfig, name: str) -> None:
    """문자열 목록인지 확인한다.

    특히 allowed_hosts 를 실수로 목록이 아닌 문자열로 쓰면
    `"127.0.0.1" in "127.0.0.1:8000"` 처럼 부분 문자열 비교가 되어 스코프 검사가 뚫린다.
    """
    value = getattr(cfg, name)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"'{name}' 는 목록이어야 합니다. 예)\n  {name}:\n    - 값1\n    - 값2")


def load_config(path: str | Path) -> ScanConfig:
    """YAML 파일을 읽어 검증한 뒤 ScanConfig 객체를 돌려준다. 문제가 있으면 ValueError."""
    # utf-8-sig: 윈도우 메모장/PowerShell 이 파일 앞에 붙이는 BOM 문자를 무시하고 읽음
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8-sig"))

    if not isinstance(data, dict):
        raise ValueError("scope 파일이 비어 있거나 형식이 잘못되었습니다.")

    llm_data = data.pop("llm", None) or {}
    if not isinstance(llm_data, dict):
        raise ValueError("'llm' 항목 형식이 잘못되었습니다.")

    auth_data = data.pop("auth", None)
    if auth_data is not None and not isinstance(auth_data, dict):
        raise ValueError("'auth' 항목 형식이 잘못되었습니다.")

    _check_unknown_keys(data, ScanConfig, "scope 파일")
    _check_unknown_keys(llm_data, LLMConfig, "llm 항목")
    auth = _load_auth(auth_data) if auth_data else None

    sa_data = data.pop("second_account", None)
    if sa_data is not None and not isinstance(sa_data, dict):
        raise ValueError("'second_account' 항목 형식이 잘못되었습니다.")
    second_account = _load_auth(sa_data) if sa_data else None

    oob_data = data.pop("oob", None)
    if oob_data is not None and not isinstance(oob_data, dict):
        raise ValueError("'oob' 항목 형식이 잘못되었습니다.")
    oob = _load_oob(oob_data) if oob_data is not None else None

    # 필수 항목이 없으면 바로 멈춘다. 스코프 없이 실행되는 일이 없게 하려는 것.
    for key in ("targets", "allowed_hosts"):
        if not data.get(key):
            raise ValueError(f"scope 파일에 '{key}' 항목이 비어 있습니다.")

    cfg = ScanConfig(**data, llm=LLMConfig(**llm_data), auth=auth, second_account=second_account, oob=oob)

    for name in ("targets", "allowed_hosts", "blocked_methods", "exclude_paths", "skip_link_words"):
        _check_str_list(cfg, name)

    # 비교할 때 대소문자 때문에 어긋나지 않도록 한 가지 형태로 맞춘다 (정규화)
    cfg.allowed_hosts = [h.strip().lower() for h in cfg.allowed_hosts]
    cfg.blocked_methods = [m.strip().upper() for m in cfg.blocked_methods]
    cfg.skip_link_words = [w.strip().lower() for w in cfg.skip_link_words]

    if not cfg.max_requests_per_second > 0:
        raise ValueError("'max_requests_per_second' 는 0보다 커야 합니다.")
    if not isinstance(cfg.submit_forms, bool):
        raise ValueError("'submit_forms' 는 true 또는 false 여야 합니다.")
    if not isinstance(cfg.upload_files, bool):
        raise ValueError("'upload_files' 는 true 또는 false 여야 합니다.")
    if not isinstance(cfg.browser_crawl, bool):
        raise ValueError("'browser_crawl' 는 true 또는 false 여야 합니다.")
    if not isinstance(cfg.browser_verify, bool):
        raise ValueError("'browser_verify' 는 true 또는 false 여야 합니다.")
    if not cfg.max_pages >= 1:
        raise ValueError("'max_pages' 는 1 이상이어야 합니다.")
    if cfg.llm.provider not in PROVIDERS:
        raise ValueError(f"'llm.provider' 는 {', '.join(PROVIDERS)} 중 하나여야 합니다. (현재: {cfg.llm.provider})")

    # 로그인 주소도 스코프 안이어야 한다 (로그인 정보를 엉뚱한 서버로 보내지 않도록)
    if cfg.auth and urlsplit(cfg.auth.login_url).netloc.lower() not in cfg.allowed_hosts:
        raise ValueError(f"'auth.login_url' 의 호스트가 allowed_hosts 에 없습니다: {cfg.auth.login_url}")
    if cfg.second_account and not cfg.auth:
        raise ValueError("'second_account' 를 쓰려면 'auth'(첫째 계정)도 있어야 합니다.")
    if cfg.second_account and urlsplit(cfg.second_account.login_url).netloc.lower() not in cfg.allowed_hosts:
        raise ValueError(f"'second_account.login_url' 의 호스트가 allowed_hosts 에 없습니다: {cfg.second_account.login_url}")

    return cfg


def _load_oob(data: dict) -> OobConfig:
    _check_unknown_keys(data, OobConfig, "oob 항목")
    cfg = OobConfig(**data)
    if not isinstance(cfg.listen, str):  # listen: 8765 처럼 숫자만 쓰면 YAML 이 숫자로 읽는다
        raise ValueError(f"'oob.listen' 은 '주소:포트' 형태의 문자열이어야 합니다. (현재: {cfg.listen})")
    host, sep, port = cfg.listen.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ValueError(f"'oob.listen' 은 '주소:포트' 형태여야 합니다. (현재: {cfg.listen})")
    if cfg.callback_url and urlsplit(cfg.callback_url).scheme not in ("http", "https"):
        raise ValueError(f"'oob.callback_url' 은 http:// 또는 https:// 로 시작해야 합니다. (현재: {cfg.callback_url})")
    if not cfg.wait_seconds > 0:
        raise ValueError("'oob.wait_seconds' 는 0보다 커야 합니다.")
    return cfg


def _load_auth(data: dict) -> AuthConfig:
    _check_unknown_keys(data, AuthConfig, "auth 항목")
    for key in ("login_url", "username"):
        if not data.get(key):
            raise ValueError(f"auth 항목에 '{key}' 가 비어 있습니다.")
    if not data.get("password") and not data.get("password_env"):
        raise ValueError("auth 항목에 'password' 또는 'password_env' 중 하나가 필요합니다.")
    cookies = data.get("cookies") or {}
    if not isinstance(cookies, dict):
        raise ValueError("'auth.cookies' 는 '이름: 값' 형태여야 합니다.")
    data["cookies"] = {str(k): str(v) for k, v in cookies.items()}
    identifiers = data.get("identifiers") or {}
    if not isinstance(identifiers, dict):
        raise ValueError("'auth.identifiers' 는 '파라미터이름: 값' 형태여야 합니다.")
    data["identifiers"] = {str(k): str(v) for k, v in identifiers.items()}
    return AuthConfig(**data)
