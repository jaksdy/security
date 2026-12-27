"""검증기 안에서 LLM이 '다음 공격 입력'을 제안하게 하는 공용 도우미.

규칙 페이로드가 전부 실패했지만 '막혀 있다'는 신호가 보일 때만 부른다.
LLM은 응답을 읽고 어떤 필터가 걸렸는지 추론해 우회 입력을 제안한다.
판정은 LLM이 하지 않는다 — 제안된 입력도 결정적 오라클(시간 지연·계산값 등)로만 확인한다.

이 파일이 지키는 선
  - LLM 출력은 '값 목록(JSON)' 으로만 받는다. 설명·판정은 무시한다.
  - 제안된 값은 파괴적 토큰(rm, 리다이렉트 등)이 있으면 버린다(payload_policy).
  - 실제 전송은 각 점검이 기존 send() 안전 규칙으로 하고, 횟수 상한(max_payloads)을 둔다.
  - provider 가 없거나(None/NoLLM) 응답이 깨지면 조용히 빈 목록을 돌려준다 → 규칙만으로 진행.
"""

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlsplit

# ── 시간 지연 입력의 허용 목록(allowlist) ──
# 예전에는 '위험한 명령 목록(차단 목록)'에 걸리면 버렸다. 그런데 목록에 없는 명령
# (find -delete, xargs unlink, ls, id …)은 그대로 통과했다. 차단 목록은 빠진 게 하나만 있어도 뚫린다.
# 그래서 거꾸로 '허용하는 모양'만 정해 두고, 그 모양과 정확히 같을 때만 통과시킨다.
#
#   [앞부분]  +  sleep [간격] 숫자  +  [뒷부분]
#
#   앞부분 : 원래 값 자리의 숫자·점(예: 127.0.0.1) + 문맥을 빠져나오는 기호만
#            (따옴표, ; | & ` $( ), 줄바꿈 %0a·%0d, 공백·탭 %09 %20)
#            영문자는 넣지 않는다 → "id;" "ls|" 같은 다른 명령이 들어갈 자리가 없다.
#   간격   : sleep 과 숫자 사이. 공백 필터 우회용 ${IFS}·$IFS$9·%09·%20 까지만.
#   뒷부분 : 닫는 기호와 주석(#)만. # 뒤에 글자가 오는 것도 막는다.
# 문자 하나하나가 이 목록 안에 있어야 하므로 sleep 말고는 어떤 명령도 끼어들 수 없다.
_PREFIX = r"[0-9.]{0,40}(?:\s|'|\"|;|\||&|`|\$\(|\)|%0[aAdD]|%09|%20|\\n)*"
_GAP = r"(?:[ \t]+|\$\{IFS\}|\$IFS\$9|\$IFS|%09|%20)"
_SUFFIX = r"(?:\s|'|\"|;|\||&|`|\)|#|%0[aAdD]|%23)*"

# 템플릿 검사용: 숫자 자리에 {d} 가 그대로 있어야 한다
DELAY_TEMPLATE = re.compile(rf"^{_PREFIX}sleep{_GAP}\{{d\}}{_SUFFIX}$")
# 실제 값 검사용: 숫자 자리에 지연 초(최대 두 자리, 소수 가능)
DELAY_VALUE = re.compile(rf"^{_PREFIX}sleep{_GAP}\d{{1,2}}(?:\.\d+)?{_SUFFIX}$")


def template_safe_for_delay(tpl: str) -> bool:
    """LLM 이 준 지연 템플릿('{d}' 포함)이 허용 모양과 정확히 같은가?"""
    return bool(DELAY_TEMPLATE.match(tpl))


def payload_safe_for_delay(value: str) -> bool:
    """실제로 보낼 지연 입력이 허용 모양과 정확히 같은가? (sleep 외 명령·리다이렉트·글자가 있으면 False)"""
    return bool(DELAY_VALUE.match(value))


# 윈도우(cmd.exe)는 기본 sleep 명령이 없다. ping 은 기본이 4번만 보내고 끝나므로(리눅스 ping 과
# 다름 — 리눅스는 -c 없으면 무한 반복) 안전하게 지연시킬 수 있다. 대상은 127.0.0.1 로 고정한다
# (다른 주소를 허용하면 그 주소로 실제 네트워크 요청이 나갈 수 있어서).
WINDOWS_DELAY_TEMPLATE = re.compile(rf"^{_PREFIX}ping{_GAP}-n{_GAP}\{{d\}}{_GAP}127\.0\.0\.1{_SUFFIX}$")
WINDOWS_DELAY_VALUE = re.compile(rf"^{_PREFIX}ping{_GAP}-n{_GAP}\d{{1,2}}{_GAP}127\.0\.0\.1{_SUFFIX}$")


def windows_template_safe_for_delay(tpl: str) -> bool:
    """LLM 이 준 윈도우 지연 템플릿('{d}' 포함)이 허용 모양과 정확히 같은가?"""
    return bool(WINDOWS_DELAY_TEMPLATE.match(tpl))


def windows_payload_safe_for_delay(value: str) -> bool:
    """실제로 보낼 윈도우 지연 입력이 허용 모양과 정확히 같은가?"""
    return bool(WINDOWS_DELAY_VALUE.match(value))


def fill_delay(tpl: str, d: float) -> str:
    """템플릿의 {d} 를 지연 초로 바꾼다.

    str.format 을 쓰지 않는 이유: ${IFS} 처럼 중괄호가 든 우회 입력이 있으면
    format 이 그걸 자리표시로 오해해 에러가 난다. {d} 글자만 그대로 바꾼다.
    """
    return tpl.replace("{d}", f"{d:g}")  # 3.0 -> "3", 1.5 -> "1.5"


def extract_list(text: str) -> list[str]:
    """LLM 응답에서 문자열 배열(JSON) 만 꺼낸다. 코드블록·설명이 섞여 있어도 배열만 파싱.

    Ollama 는 format=json 이면 객체만 내보내므로 {"payloads": [...]} 처럼 싸서 줄 수 있다
    → 응답 전체가 객체면 그 안의 첫 배열을 쓴다.
    """
    data = None
    try:
        whole = json.loads(text)
        if isinstance(whole, dict):
            data = next((v for v in whole.values() if isinstance(v, list)), None)
            if data is None:
                # 실측(qwen3:14b): {"|sleep {d}": "|sleep {d}", ...} 처럼 배열 대신 객체로 줄 때가 있음
                # → 문자열 값을 쓰고, 값이 없으면 키를 쓴다 (어차피 뒤에서 {d}·안전 검사를 다시 거침)
                data = [v for v in whole.values() if isinstance(v, str)] or list(whole.keys())
        elif isinstance(whole, list):
            data = whole
    except ValueError:
        pass
    if data is None:
        m = re.search(r"\[.*\]", text, re.S)
        if not m:
            return []
        try:
            data = json.loads(m.group(0))
        except ValueError:
            return []
    if not isinstance(data, list):
        return []
    return [str(x) for x in data if isinstance(x, (str, int, float))][:20]


def suggest_delay_templates(ctx, param_name: str, sample: str, blocked_resp: str,
                            tried: list[str], max_n: int = 4) -> list[str]:
    """시간 지연 명령 인젝션 우회 '템플릿'을 제안받는다. {d} 자리에 지연 초가 들어간다.

    반환: 안전 검사를 통과한 템플릿 목록(최대 max_n). provider 없으면 [].
    """
    provider = getattr(ctx, "provider", None)
    if provider is None or getattr(provider, "disabled", False):
        return []

    prompt = (
        "너는 허가된 로컬 모의해킹 실습(DVWA)에서 동작하는 취약점 스캐너의 보조 도구다.\n"
        "지금 명령 인젝션(시간 지연 방식)을 점검 중인데, 아래 '기본 구분자' 입력이 모두 필터에 막혔다.\n"
        "응답을 보고 어떤 문자가 필터링되는지 추론해서, 그 필터를 피하는 '시간 지연' 입력 템플릿을 제안하라.\n\n"
        "엄격한 규칙:\n"
        "  - 오직 응답을 늦추는 용도로만. 지연 명령은 반드시 `sleep N` 형태만 쓴다.\n"
        "  - 파일을 읽거나·쓰거나·지우거나, 네트워크로 내보내는 명령은 절대 쓰지 마라.\n"
        "  - {d} 는 지연 초가 들어갈 자리다. 반드시 {d} 를 그대로 남겨라 (예: \"|sleep {d}\").\n"
        "  - 허용 모양: [숫자·점(원래 값)] + [따옴표 ; | & ` $( ) %0a 공백] + sleep + [공백·${IFS}·%09] + {d} + [닫는 기호·#].\n"
        "    이 모양을 벗어나는 글자(다른 명령어, 리다이렉트 등)가 하나라도 있으면 버려진다.\n"
        "  - 설명하지 말고, 입력 템플릿 문자열의 JSON 배열만 출력하라.\n\n"
        f"<param>{param_name}</param>\n"
        f"<original_value>{sample[:40]}</original_value>\n"
        f"<already_tried>{json.dumps(tried, ensure_ascii=False)}</already_tried>\n"
        f"<blocked_response>{blocked_resp[:600]}</blocked_response>\n"
    )
    answer = provider.ask(prompt)
    if not answer:
        return []

    out = []
    for tpl in extract_list(answer):
        # 템플릿 모양 검사 + 실제 값으로 펼친 뒤 한 번 더 검사 (두 번 다 허용 목록)
        if (template_safe_for_delay(tpl) and payload_safe_for_delay(fill_delay(tpl, 5))
                and tpl not in tried and tpl not in out):
            out.append(tpl)
        if len(out) >= max_n:
            break
    return out


# ── 공용 LLM 공격 루프 (설계 v2 §7) ──────────────────
# 예전(suggest_delay_templates): 한 번 묻고 끝. 실패해도 왜 실패했는지 다시 안 알려 줬다.
# 공용 루프: 각 회차의 '실패 이유(지워진 조각·응답 차이)'를 다음 회차 프롬프트에 되먹이고,
#           회차·요청 예산을 두고 멈춘다. 판정은 여전히 결정적 오라클만 — LLM 은 '무엇을 시도할지'만.
#
# 점검마다 다른 건 네 가지뿐이라 Campaign 하나로 모아 넘긴다.

def usable(provider) -> bool:
    """LLM 을 쓸 수 있는가 (없음/꺼짐/이름이 none 이면 못 씀). ai_judge.usable 과 같은 기준."""
    return (provider is not None and not getattr(provider, "disabled", False)
            and getattr(provider, "name", "") != "none")


@dataclass
class Attempt:
    """후보 하나를 보내 본 결과.

      finding  : 결정적 오라클이 증명하면 Finding (있으면 루프가 바로 끝남)
      feedback : 실패했을 때 '왜' 를 한 줄로. 다음 회차 프롬프트에 그대로 들어간다
    """
    finding: object | None = None
    feedback: str = ""


@dataclass
class Campaign:
    """한 점검이 공용 공격 루프에 넘기는 '작전'. 점검마다 다른 네 가지만 담는다.

      goal    : 프롬프트 머리말 — 무엇을 점검 중이고 어떤 입력이 통하면 취약인지
      rules   : 허용 모양(allowlist) 설명 — 이 모양을 벗어난 제안은 버려진다고 모델에게 알림
      is_safe : 후보가 이 점검의 허용 목록에 맞는가. 맞지 않으면 아예 보내지 않는다 (안전의 핵심)
      attempt : 후보를 실제로 보내 결정적 오라클로 확인 → Attempt
    """
    goal: str
    rules: str
    is_safe: Callable[[str], bool]
    attempt: Callable[[str], Attempt]


def _attack_prompt(camp: Campaign, param: str, sample: str, tried: list[str],
                   feedback: str, max_n: int) -> str:
    return (
        "너는 허가된 로컬 모의해킹 실습에서 동작하는 취약점 스캐너의 보조 도구다.\n"
        f"{camp.goal}\n"
        "기본 입력이 필터에 막혔다. 아래 '직전 실패' 를 보고, 그 필터를 피하는 입력을 제안하라.\n\n"
        "엄격한 규칙:\n"
        f"{camp.rules}"
        f"  - 이미 시도한 것과 다른 것을, 최대 {max_n}개까지.\n"
        "  - 설명하지 말고, 입력 문자열의 JSON 배열만 출력하라.\n\n"
        f"<param>{param}</param>\n"
        f"<original_value>{sample[:60]}</original_value>\n"
        f"<already_tried>{json.dumps(tried, ensure_ascii=False)}</already_tried>\n"
        f"<직전_실패>{feedback[:800]}</직전_실패>\n"
    )


def attack_loop(ctx, campaign: Campaign, *, param: str, sample: str = "",
                blocked_resp: str = "", tried: list[str] | None = None,
                max_rounds: int = 3, max_candidates: int = 4, request_budget: int = 12):
    """규칙이 다 막혔을 때 LLM 에게 우회 입력을 '여러 회차' 제안받아 결정적 오라클로 확인한다.

    핵심은 되먹임이다 — 한 회차의 실패 이유를 다음 회차 프롬프트에 넣는다.
    provider 가 없거나 못 쓰면 아무것도 안 하고 None (규칙만으로 진행).
    증명되면 그 Finding, 예산을 다 써도 못 찾으면 None.
    """
    provider = getattr(ctx, "provider", None)
    if not usable(provider):
        return None

    history = list(tried or [])                       # already_tried (프롬프트에 넣을 '해 본 것')
    feedback = f"기본 입력이 모두 막혔다. 마지막 응답 일부: {blocked_resp[:400]}"
    sent = 0
    trail = getattr(ctx, "trail", None)  # 테스트용 ctx 등엔 없을 수 있음

    def log(values: dict) -> None:
        # ⑦ 벤치마크·진단용 기록. "제안을 한 건도 못 보냄" 이 왜인지(답 없음/허용목록 밖/중복)
        # 보낸 입력(family="LLM 제안")과 구분해 family 를 다르게 둔다 — 보낸 요청 수를 왜곡하지 않게.
        if trail is not None:
            trail.append({"family": "LLM 추론", "values": values})

    for round_n in range(1, max_rounds + 1):
        answer = provider.ask(_attack_prompt(campaign, param, sample, history, feedback, max_candidates))
        if not answer:
            log({"회차": str(round_n), "결과": "응답 없음(호출 실패 또는 빈 응답)"})
            break

        # 허용 모양을 통과한 새 후보만 남긴다. 버려진 수는 다음 프롬프트의 되먹임에 쓴다.
        raw = extract_list(answer)
        candidates, dropped, dup = [], 0, 0
        for c in raw:
            if c in history or c in candidates:
                dup += 1
                continue
            if campaign.is_safe(c):
                candidates.append(c)
            else:
                dropped += 1
            if len(candidates) >= max_candidates:
                break

        if not candidates:
            why = (f"허용 모양 밖이라 {dropped}개 버림" if dropped else
                   f"전부 중복({dup}개)" if dup else "응답에서 제안 목록을 못 찾음")
            log({"회차": str(round_n), "결과": f"제안 0건 전송({why}, 원응답 {len(answer)}자)"})
            feedback = (f"제안한 입력이 허용 모양을 벗어나 {dropped}개 모두 버려졌다. "
                        "반드시 허용 모양만 지켜서 다시 제안하라.")
            continue

        log({"회차": str(round_n), "결과": f"제안 {len(candidates)}건 전송(버림 {dropped}, 중복 {dup})"})
        fails = []
        for c in candidates:
            if sent >= request_budget:
                log({"회차": str(round_n), "결과": "요청 예산 소진 → 중단"})
                return None                           # 요청 예산 소진 → 미검출
            history.append(c)
            sent += 1
            result = campaign.attempt(c)
            if result.finding is not None:
                return result.finding
            fails.append(f"- {c!r}: {result.feedback}")

        feedback = ("직전 회차에서 아래가 모두 실패했다:\n" + "\n".join(fails) +
                    "\n지워지거나 무시된 부분을 피해, 다른 방식으로 우회를 시도하라.")

    return None


# ── FD(경로 조작) 허용 목록 ──────────────────────────
# 안전의 핵심: LLM 은 '인코딩·우회 모양' 만 바꾸고, 가리키는 파일은 우리가 아는 읽기 전용 파일로 고정한다.
# 그래야 (1) 쓰기·명령이 끼어들 수 없고 (2) disclosed_files 오라클이 확인할 수 있다.
_PATH_CHARS = re.compile(r"^[A-Za-z0-9._%/\\-]+$")   # 경로 글자만. 공백·; | & ` $ ( ) 따옴표 없음
_KNOWN_FILES = ("etc/passwd", "windows/win.ini", "win.ini")


def path_points_to_known_file(value: str) -> bool:
    """경로 조작 입력이 (1) 경로 글자만 쓰고 (2) 우리가 아는 읽기 전용 파일을 가리키는가.

    인코딩(%2f·%2e·%5c)·널바이트(%00)·역슬래시를 풀어 끝이 그 파일명인지 본다.
    명령·공백·따옴표가 섞이면(허용 글자 밖) False → 보내지 않는다.
    """
    if not value or not _PATH_CHARS.match(value):
        return False
    decoded = (value.replace("%2f", "/").replace("%2F", "/")
                    .replace("%5c", "/").replace("%5C", "/")
                    .replace("%2e", ".").replace("%2E", ".")
                    .replace("\\", "/").replace("%00", "")
                    .lower().rstrip("/"))
    return any(decoded.endswith(f) for f in _KNOWN_FILES)


# ── SF(SSRF) 허용 목록 ───────────────────────────────
# 안전의 핵심: 후보가 어떤 모양이든 '실제로 접속하는 대상'이 우리 리스너(IP:포트)여야만 통과한다.
# @ 우회·10진수 IP 는 허용하되(필터 우회 시연), 169.254.169.254 같은 내부망 주소는 리스너가 아니라 거부된다.

def _as_ipv4(host: str):
    """호스트를 IPv4 주소로 바꾼다. 점표기(127.0.0.1)·10진수(2130706433)·16진수(0x7f000001) 모두.

    못 바꾸면(평범한 호스트명 등) None.
    """
    host = (host or "").strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        n = int(host, 0)                   # "2130706433"(10진)·"0x7f000001"(16진)·"017..."(8진)
        return ipaddress.ip_address(n) if 0 <= n < 2 ** 32 else None
    except (ValueError, OverflowError):
        return None


def ssrf_targets_listener(value: str, listener_host: str, listener_port: int, token: str) -> bool:
    """SSRF 후보가 '우리 리스너에만' 접속하는가.

      - 토큰이 들어 있어야 (어느 파라미터 때문인지 리스너가 구분)
      - 실제 접속 호스트(@ 뒤·숫자 IP 포함)가 리스너 IP 와 같고, 포트도 리스너 포트와 같아야
    내부망·외부 주소는 리스너가 아니므로 전부 거부된다.
    """
    if not value or token not in value:
        return False
    u = urlsplit(value if "://" in value else "http://" + value)
    if u.scheme not in ("http", "https"):
        return False
    try:
        if u.port != listener_port:        # 포트 생략(None)도 거부 — 기본 포트로 새면 다른 서비스일 수 있음
            return False
    except ValueError:
        return False
    target, listener = _as_ipv4(u.hostname or ""), _as_ipv4(listener_host)
    if listener is not None:
        return target == listener          # 리스너가 IP 면 숫자 인코딩까지 비교
    return (u.hostname or "") == listener_host


# ── XS(XSS) 허용 목록 ────────────────────────────────
# 안전의 핵심: 벡터가 실행하는 것은 오직 '무해한 마커 함수'({FN} 자리) 하나뿐이어야 한다.
# 마커 함수는 우리 샌드박스 브라우저에만 정의돼 있고 아무 일도 안 하므로, 실제 사용자 브라우저에서는
# 실행돼도 무해하다. 그래도 저장형(Stored)일 수 있으니, 데이터 접근·네트워크·다른 함수 호출은 막는다.
XSS_FN = "{FN}"                                           # 마커 함수 호출이 들어갈 자리
_XSS_ALLOWED = re.compile(r"""^[\w\s<>="'/:;,.\-!?#%&(){}\[\]]*$""")   # 눈에 보이는 HTML 문자만
_XSS_CALL = re.compile(r"[A-Za-z_$][\w$]*\s*\(")          # '이름(' = 함수 호출 모양
# 데이터를 빼내거나 밖으로 내보내는 데 쓰이는 조각. 하나라도 있으면 버린다.
_XSS_BAD = ("fetch", "xmlhttp", "document", "cookie", "location", "window", "eval",
            "import", "navigator", "localstorage", "sessionstorage", "settimeout",
            "setinterval", "atob", "fromcharcode", "http", "//", "data:", "url(", "`", "\\")


def xss_vector_safe(vector: str) -> bool:
    """XSS 우회 벡터가 '마커 함수 호출만' 하는가.

      - {FN}(우리 마커 함수 자리)가 반드시 있어야 하고 (실행 확인은 이 함수 호출로만 한다)
      - {FN} 을 뺀 나머지에 다른 함수 호출(alert 등)·데이터 접근·네트워크 키워드가 없어야 하고
      - 눈에 보이는 HTML 문자만 써야 한다 (길이 제한도 둔다)
    """
    if XSS_FN not in vector or len(vector) > 200 or not _XSS_ALLOWED.match(vector):
        return False
    rest = vector.replace(XSS_FN, "")
    low = rest.lower()
    if any(bad in low for bad in _XSS_BAD):
        return False
    return not _XSS_CALL.search(rest)      # {FN} 외의 함수 호출이 남아 있으면 거부


def fill_fn(vector: str, marker_fn: str) -> str:
    """벡터의 {FN} 자리에 실제 마커 함수 호출을 넣는다. 예: {FN} -> __wsx_ab12()"""
    return vector.replace(XSS_FN, f"{marker_fn}()")


# ── SI(SQL 인젝션) 시간 기반 허용 목록 ────────────────
# 안전의 핵심: 지연 함수(sleep·pg_sleep·waitfor)만. 데이터를 읽거나(select·union) 바꾸는
# (update·drop·insert) 구문, 스택 쿼리(;)는 글자 단위로 막는다 — 영문 단어가 허용 목록에 없으면 버린다.
_SQL_DELAY_WORDS = {"and", "or", "sleep", "pg_sleep", "waitfor", "delay", "benchmark", "md5"}


def _sql_delay_ok(text: str) -> bool:
    low = text.lower()
    if ";" in text or len(text) > 120:                    # 스택 쿼리 금지·길이 제한
        return False
    if not any(fn in low for fn in ("sleep", "waitfor")):  # pg_sleep·benchmark 안의 sleep 포함
        return False
    return all(w in _SQL_DELAY_WORDS for w in re.findall(r"[a-z_]+", low))


def sql_delay_template_safe(tpl: str) -> bool:
    """LLM 이 준 SQL 지연 템플릿('{d}' 포함)이 허용 모양인가 (지연 함수만, 변경·읽기 구문 없음)."""
    return "{d}" in tpl and _sql_delay_ok(tpl.replace("{d}", "9"))


def sql_delay_value_safe(value: str) -> bool:
    """실제로 보낼 SQL 지연 입력이 허용 모양인가 (보내기 직전 마지막 관문)."""
    return _sql_delay_ok(value)
