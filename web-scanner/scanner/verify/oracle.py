"""판정 함수 모음 (Oracle).

"취약한가?"를 최종 결정하는 곳. 원칙:
  - 같은 입력이면 항상 같은 답 (결정적 코드). LLM 은 쓰지 않는다
  - 네트워크 요청도 하지 않는다. 받은 값만 보고 판단한다 → 테스트가 쉽다
  - 문제가 있으면 "무엇이 왜 문제인지" 문장 목록으로 돌려준다 (그대로 보고서 근거가 됨)
"""

import html
import binascii
import re
from difflib import SequenceMatcher

from bs4 import BeautifulSoup

# ── 보안 헤더 (OW-SH) ─────────────────────────────────

def security_header_issues(headers: dict[str, str], is_https: bool) -> list[str]:
    """빠졌거나 무력한 보안 헤더 목록. headers 의 이름은 소문자여야 한다."""
    issues = []
    csp = headers.get("content-security-policy", "")

    if not csp:
        issues.append("Content-Security-Policy 없음")
    # 클릭재킹 방어는 X-Frame-Options 또는 CSP frame-ancestors 둘 중 하나만 있으면 된다
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        issues.append("X-Frame-Options 없음 (CSP frame-ancestors 도 없음)")
    if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        issues.append("X-Content-Type-Options: nosniff 없음")
    # HSTS 는 HTTPS 응답에만 의미가 있다 (HTTP 응답의 HSTS 는 브라우저가 무시)
    if is_https and "strict-transport-security" not in headers:
        issues.append("Strict-Transport-Security 없음")
    if "referrer-policy" not in headers:
        issues.append("Referrer-Policy 없음")
    return issues


# ── 쿠키 속성 (OW-CK) ─────────────────────────────────

# 세션 쿠키로 볼 이름. 애매한 이름은 나중에 LLM 판단 영역 (web_checks.yaml OW-CK 참고)
SESSION_COOKIE = re.compile(
    r"(sess|sid$|^sid|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|auth|token|jwt)", re.I
)


def parse_set_cookie(raw: str) -> tuple[str, dict[str, str]]:
    """'PHPSESSID=abc; path=/; HttpOnly' -> ("PHPSESSID", {"path": "/", "httponly": ""})

    속성 이름은 소문자로 바꾼다. 값이 없는 속성(HttpOnly, Secure)은 빈 문자열.
    """
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for p in parts[1:]:
        if not p:
            continue
        key, _, value = p.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return name, attrs


def is_session_cookie(name: str) -> bool:
    return bool(SESSION_COOKIE.search(name))


def cookie_flag_issues(raw: str, is_https: bool) -> list[str]:
    """세션 쿠키에 빠진 보안 속성 목록. 세션 쿠키가 아니면 빈 목록."""
    name, attrs = parse_set_cookie(raw)
    if not is_session_cookie(name):
        return []
    issues = []
    if "httponly" not in attrs:
        issues.append("HttpOnly 없음")
    # HTTP 사이트에서는 Secure 를 붙이면 쿠키가 아예 안 보내지므로, HTTPS 일 때만 따진다
    # (HTTP 로 세션을 주고받는 것 자체는 SN 에서 따로 잡는다)
    if is_https and "secure" not in attrs:
        issues.append("Secure 없음")
    samesite = attrs.get("samesite", "").lower()
    if not samesite:
        issues.append("SameSite 없음")
    elif samesite == "none" and "secure" not in attrs:
        issues.append("SameSite=None 인데 Secure 없음 (브라우저가 거부하거나 CSRF 에 노출)")
    return issues


# ── 평문 전송 (SN) ────────────────────────────────────

def plaintext_credential_issue(form_url: str, input_types: list[str]) -> str | None:
    """비밀번호 칸이 있는 폼이 http:// 로 전송되면 문제 문장을, 아니면 None."""
    if "password" in input_types and form_url.lower().startswith("http://"):
        return f"비밀번호 입력 폼이 암호화되지 않은 HTTP 로 전송됨: {form_url}"
    return None


def https_redirect_enforced(resp) -> bool:
    """http:// 로 보낸 요청의 응답이 https:// 로 리다이렉트하면 True (강제됨).

    상대경로 Location(예: "/login")은 스킴을 안 바꾸므로 강제로 안 친다 — 브라우저가
    그대로 http 를 유지하기 때문. 절대경로 https:// 로 보내야만 강제된 것으로 본다.
    """
    if not (300 <= resp.status_code < 400):
        return False
    return resp.headers.get("location", "").lower().startswith("https://")


# ── 반사형 XSS (XS) ───────────────────────────────────
#
# 보내는 값:  <마커><특수문자 "'<> ><마커>      예) wsx3fa9c1"'<>wsx3fa9c1
# 응답에서 마커 두 개 사이를 보면 서버가 특수문자를 어떻게 처리했는지 알 수 있다.
#   그대로 남음 -> wsx3fa9c1"'<>wsx3fa9c1
#   이스케이프  -> wsx3fa9c1&quot;&#39;&lt;&gt;wsx3fa9c1
#   제거        -> wsx3fa9c1wsx3fa9c1
# 뒤쪽 마커가 없으면 원래 페이지의 따옴표를 "살아남은 문자"로 잘못 볼 수 있어서 양쪽에 둔다.

XSS_PROBE = "\"'<>"

# 반사 위치별로 "빠져나오려면 살아 있어야 하는 문자"
#   html   : 태그 사이 본문            -> <, > 가 있으면 새 태그를 만들 수 있음
#   rcdata : <textarea>, <title> 안    -> </textarea> 로 닫고 나와야 하므로 <, >
#   script : <script> 안               -> </script> 로 닫고 나오는 경우만 확정 판정 (JS 문자열 탈출은 TODO.md)
#   attr_dq: 큰따옴표 속성값 "..."     -> "
#   attr_sq: 작은따옴표 속성값 '...'   -> '
#   attr_uq: 따옴표 없는 속성값        -> > (태그를 닫고 새 태그)
#   comment: <!-- --> 안               -> 보내는 문자에 - 가 없어 판정하지 않음
BREAKOUT_CHARS = {
    "html": {"<", ">"},
    "rcdata": {"<", ">"},
    "script": {"<", ">"},
    "attr_dq": {'"'},
    "attr_sq": {"'"},
    "attr_uq": {">"},
}

CONTEXT_NAMES = {
    "html": "HTML 본문",
    "rcdata": "textarea/title 안",
    "script": "<script> 안",
    "attr_dq": "속성값 (\"...\")",
    "attr_sq": "속성값 ('...')",
    "attr_uq": "속성값 (따옴표 없음)",
    "comment": "HTML 주석 안",
}


def xss_payload(marker: str) -> str:
    return marker + XSS_PROBE + marker


def _inside(prefix: str, open_tag: str, close_tag: str) -> bool:
    """prefix 끝 위치가 open_tag ~ close_tag 사이인가? (마지막으로 열린 게 닫히지 않았는가)"""
    return prefix.rfind(open_tag) > prefix.rfind(close_tag)


def reflection_context(html: str, pos: int) -> str:
    """html 의 pos 위치가 어떤 문맥인지. 완전한 HTML 파서가 아니라 마지막 태그 기호로 추정한다."""
    prefix = html[:pos].lower()

    if _inside(prefix, "<!--", "-->"):
        return "comment"
    if _inside(prefix, "<script", "</script"):
        # <script src="...마커"> 처럼 아직 여는 태그 안이면 속성 문맥으로 본다
        if prefix.rfind("<") <= prefix.rfind(">"):
            return "script"
    for tag in ("textarea", "title"):
        if _inside(prefix, f"<{tag}", f"</{tag}") and prefix.rfind("<") <= prefix.rfind(">"):
            return "rcdata"

    # 마지막 < 가 마지막 > 보다 뒤 = 아직 태그 안 (<input value="...마커)
    if prefix.rfind("<") > prefix.rfind(">"):
        tag_text = html[prefix.rfind("<"):pos]
        quote = None
        for ch in tag_text:  # 열린 따옴표가 있는지 앞에서부터 센다
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "\"'":
                quote = ch
        if quote == '"':
            return "attr_dq"
        if quote == "'":
            return "attr_sq"
        return "attr_uq"

    return "html"


def xss_reflections(html: str, marker: str) -> list[dict]:
    """응답에서 마커가 반사된 곳마다 {context, survived, vulnerable, snippet} 를 돌려준다."""
    found = []
    # 마커 사이 0~40자. 그보다 길면 서버가 다른 걸 끼워 넣은 것이라 판단하지 않음
    for m in re.finditer(re.escape(marker) + r"(.{0,40}?)" + re.escape(marker), html, re.S):
        middle = m.group(1)
        survived = {c for c in XSS_PROBE if c in middle}
        context = reflection_context(html, m.start())
        need = BREAKOUT_CHARS.get(context)
        found.append({
            "context": context,
            "survived": "".join(c for c in XSS_PROBE if c in survived),
            "vulnerable": bool(need) and need <= survived,  # 필요한 문자가 전부 살아 있으면 '주입 지점'(후보)
            "snippet": html[max(0, m.start() - 30): m.end() + 10],
        })
    return found


# ── XSS 실행 문맥 확인 (2단계) ────────────────────────
#
# 1단계(특수문자 생존)는 '주입 지점'일 뿐 실행 증명이 아니다 (on* 이나 태그 이름 필터가 있을 수 있음).
# 2단계는 '실행 코드'가 아니라 '무해한 마커 커스텀 태그'(<wsx…>: 존재하지 않는 요소라 아무것도 실행 안 함)를
# 문맥에 맞게 넣어 보고, 응답을 HTML 파서(bs4)로 파싱해 그 태그가 '진짜 요소'로 들어갔는지만 확인한다.
#   - 파서가 요소로 인식 = 입력이 마크업으로 해석됨 = 스크립트 주입이 가능한 구조 (실행 증명)
#   - &lt;wsx…&gt; 처럼 이스케이프됐으면 텍스트라서 요소로 안 잡힘 = 안전
# 대상 서버에서 실제로 실행되는 것은 없고, 증거로 남는 것도 공격 코드가 아니라 '구조가 생겼다'는 사실뿐이다.

# 문맥별로, 마커 태그가 '요소'가 되게 하려면 앞에 무엇으로 빠져나와야 하는지. ({m} = 마커)
# script/comment 는 여기서 안 다룬다 (JS 문자열 탈출·주석은 TODO.md → 1단계 후보로만 둠)
XSS_EXEC_VECTORS = {
    "html":    "<{m}></{m}>",
    "rcdata":  "</textarea></title><{m}></{m}>",   # textarea/title 를 먼저 닫고 나온다
    "attr_dq": '"><{m}></{m}>',                     # 큰따옴표 속성값에서 빠져나옴
    "attr_sq": "'><{m}></{m}>",                     # 작은따옴표 속성값에서 빠져나옴
    "attr_uq": "><{m}></{m}>",                      # 따옴표 없는 속성값에서 태그를 닫고 나옴
}


def xss_exec_vector(context: str, marker: str) -> str | None:
    """문맥에 맞는 '마커 태그' 입력을 만든다. 2단계를 지원하지 않는 문맥이면 None."""
    tpl = XSS_EXEC_VECTORS.get(context)
    return tpl.format(m=marker) if tpl else None


def xss_tag_injected(html_text: str, marker: str) -> bool:
    """응답을 파싱했을 때 우리가 넣은 마커 태그가 '진짜 요소'로 들어갔는가.

    요소로 잡히면 입력이 마크업으로 해석된 것 (마크업 주입). 실행 증명은 아니다 → 아래 브라우저 확인.
    """
    if not marker:
        return False
    soup = BeautifulSoup(html_text, "html.parser")
    return soup.find(marker.lower()) is not None


# ── XSS 실행 증명 (3단계, 헤드리스 브라우저) ──────────
#
# 문맥별 '실행 확인' 입력. {f} = 브라우저 안에만 미리 정의해 둔 무해한 마커 함수 이름(__wsx_…).
#   - 호출되는 건 그 마커 함수뿐이다. 대상 사이트에는 그 함수가 없으므로, 저장형이 남아도
#     다른 사용자 브라우저에서는 '정의되지 않은 함수' 에러로 끝나고 아무 일도 일어나지 않는다.
#   - img src=x 는 브라우저가 네트워크를 막아 둬서 곧바로 onerror 가 일어난다 (사용자 조작 불필요).
XSS_RUN_VECTORS = {
    "html":    ["<img src=x onerror={f}()>", "<svg onload={f}()>"],
    "rcdata":  ["</textarea></title><img src=x onerror={f}()>"],
    "attr_dq": ['"><img src=x onerror={f}()>'],
    "attr_sq": ["'><img src=x onerror={f}()>"],
    "attr_uq": ["><img src=x onerror={f}()>"],
    # JS 문자열 안이면 문자열을 닫고 마커 함수만 부른 뒤 나머지는 주석 처리
    "script":  ["';{f}();//", '";{f}();//', "</script><img src=x onerror={f}()>"],
}


def xss_run_vectors(context: str, marker_fn: str) -> list[str]:
    """문맥에 맞는 실행 확인 입력 목록. 지원 안 하는 문맥(comment 등)이면 빈 목록."""
    return [v.format(f=marker_fn) for v in XSS_RUN_VECTORS.get(context, [])]


# ── SQL 인젝션 (SI) ───────────────────────────────────
#
# 탐지만 한다. 데이터를 읽어 오는 페이로드(UNION 등)나 쿼리를 이어 붙이는 페이로드는 쓰지 않는다.
#   에러 기반  : 따옴표 하나로 쿼리 문법을 깨뜨렸을 때 DB 에러 문구가 새로 나타나는가
#   불리언 기반: 참 조건이면 원래 응답과 같고, 거짓 조건이면 달라지는가

# DB 종류별 대표 에러 문구 (응답 본문에서 찾는다)
SQL_ERRORS = {
    "MySQL/MariaDB": re.compile(r"You have an error in your SQL syntax|mysqli?_fetch|MariaDB server version|Warning: mysql", re.I),
    "PostgreSQL": re.compile(r"PG::SyntaxError|pg_query\(\)|unterminated quoted string at or near", re.I),
    "MSSQL": re.compile(r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server", re.I),
    "Oracle": re.compile(r"\bORA-\d{5}\b|quoted string not properly terminated", re.I),
    "SQLite": re.compile(r"SQLITE_ERROR|sqlite3\.OperationalError|unrecognized token:", re.I),
    "일반(PDO)": re.compile(r"SQLSTATE\[\w+\]", re.I),
}


def sql_errors(text: str) -> list[str]:
    """응답에서 발견한 DB 에러 종류 목록. 예) ["MySQL/MariaDB"]"""
    return [db for db, pattern in SQL_ERRORS.items() if pattern.search(text)]


def new_sql_errors(baseline: str, probed: str) -> list[str]:
    """원래 응답에는 없고 따옴표를 넣은 응답에만 있는 에러. (원래부터 에러가 보이는 페이지의 오탐 방지)"""
    before = set(sql_errors(baseline))
    return [db for db in sql_errors(probed) if db not in before]


# 불리언 기반에 쓰는 참/거짓 조건 쌍. 원래 값 뒤에 붙인다.
#   number: WHERE id = 1 AND 1=1      처럼 숫자 자리에 들어가는 경우
#   string: WHERE id = '1' AND '1'='1' 처럼 따옴표 안에 들어가는 경우 (마지막 따옴표는 원래 쿼리가 닫아 줌)
BOOLEAN_PAIRS = {
    "number": (" AND 1=1", " AND 1=2"),
    "string": ("' AND '1'='1", "' AND '1'='2"),
}

# 위 BOOLEAN_PAIRS 는 "원래 값이 실제로 뭔가와 매치된다" 는 가정에 의존한다(id=1 처럼). 원래 값이
# 비어 있어 "1" 을 지어내 쓴 경우(sqli.py), 검색어 같은 칸은 "1" 이 보통 아무것도 매치 안 해서
# 참·거짓 조건을 붙여도 둘 다 "0건"이 되어 구별이 안 될 수 있다. 그래서 '원래 값에 기대지 않는'
# 절대 조건 쌍을 따로 둔다 — OR 로 강제로 전체를 매치시키고, AND 로 강제로 아무것도 매치 안 시킨다.
ABSOLUTE_BOOLEAN_PAIRS = {
    "number": (" OR 1=1", " AND 1=2"),
    "string": ("' OR '1'='1", "' AND '1'='2"),
}

SAME = 0.98       # 이 이상 비슷하면 "같은 응답"
DIFFERENT = 0.90  # 이 미만이면 "다른 응답"


def similarity(a: str, b: str) -> float:
    """두 응답 본문이 얼마나 비슷한지 0~1. (difflib: 파이썬 기본 문자열 비교 도구)"""
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


def strip_sent(text: str, sent: list[str]) -> str:
    """응답에서 우리가 보낸 값을 지운다.

    "ID: 1 AND 1=2" 처럼 입력값이 화면에 그대로 찍히면 그것만으로 응답이 달라져 보이므로
    비교 전에 지워서 '서버 동작의 차이'만 남긴다.
    """
    for s in sorted(sent, key=len, reverse=True):  # 긴 것부터 지워야 짧은 값이 긴 값 일부를 먼저 지우지 않음
        for form in (s, html.escape(s), html.escape(s, quote=False)):
            text = text.replace(form, "")
    return text


def boolean_verdict(base: tuple[int, str], base2: tuple[int, str],
                    true_: tuple[int, str], false_: tuple[int, str]) -> str | None:
    """(상태코드, 본문) 네 개를 받아 불리언 기반 SQLi 인지 판정. 취약하면 근거 문장, 아니면 None.

    base, base2 : 원래 값으로 두 번 (페이지가 원래 매번 바뀌는지 확인용)
    true_       : 참 조건을 붙인 값
    false_      : 거짓 조건을 붙인 값
    """
    if base[0] != base2[0]:
        return None

    # 원래 값으로 두 번 보낸 응답이 글자 하나까지 같으면 '안정된 페이지'.
    # 이때는 비율이 아니라 완전히 같은지로 비교한다.
    # (전체 페이지에서 "exists" -> "MISSING" 한 줄만 바뀌면 유사도가 0.99 넘게 나와 비율로는 못 잡음)
    if base == base2:
        if true_ == base and false_ != base:
            changed = "상태코드" if false_[0] != base[0] else "본문"
            return f"참 조건 응답은 원래와 글자까지 같고, 거짓 조건 응답만 {changed}가 달라짐 (상태 {base[0]} → {false_[0]})"
        return None

    if similarity(base[1], base2[1]) < SAME:
        return None  # 원래 값으로도 응답이 크게 달라지는 페이지 (광고·시간 표시 등) → 비교 불가

    # 조금씩 바뀌는 페이지: 비율로 비교
    true_same = true_[0] == base[0] and similarity(base[1], true_[1]) >= SAME
    sim_false = similarity(base[1], false_[1])
    false_diff = false_[0] != base[0] or sim_false < DIFFERENT

    if true_same and false_diff:
        return (
            f"참 조건 응답은 원래와 같고(상태 {true_[0]}), 거짓 조건 응답만 달라짐"
            f"(상태 {false_[0]}, 유사도 {sim_false:.2f})"
        )
    return None


def absolute_boolean_verdict(true_: tuple[int, str], false_: tuple[int, str]) -> str | None:
    """ABSOLUTE_BOOLEAN_PAIRS(원래 값 없이, OR 로 강제 전체 매치 vs AND 로 강제 매치 없음) 판정.

    '원래 값이 뭔가와 매치되는지' 를 몰라도 되는 게 boolean_verdict 와 다른 점 — 전체 매치가
    매치 없음과 뚜렷이 다르면서(유사도가 DIFFERENT 미만) 더 길어야(실제로 늘어난 행이 있어야)
    증거로 본다. 길이만 보면 우연히 더 긴 에러 페이지 등에 속을 수 있어 유사도도 같이 본다.
    """
    status_t, body_t = true_
    status_f, body_f = false_
    if status_t != 200:
        return None
    if len(body_t) <= len(body_f):
        return None  # 전체 매치가 매치 없음보다 커야 의미 있음 (반대면 증거 아님)
    if status_t == status_f and similarity(body_t, body_f) >= DIFFERENT:
        return None  # 노이즈(광고·시간 표시 등) 수준의 차이는 증거로 안 봄
    return (f"강제 전체 매치(OR) 응답이 강제 매치 없음(AND) 응답과 뚜렷이 다르고 더 큼 "
            f"({len(body_t)}자 vs {len(body_f)}자, 상태 {status_t} vs {status_f})")


# ── 파일 다운로드 / 경로 조작 (FD) ────────────────────
#
# 탐지만: 어느 서버에나 있는 읽기 전용 시스템 파일을 상위 경로로 지정해 읽히는지 본다.
# 파일을 바꾸거나 지우지 않고, 서버 밖으로 내용을 보내지도 않는다.
# 원래 응답에는 없던 "그 파일에만 있는 고유 문자열"이 나타나면 노출로 본다.

FILE_SIGNATURES = {
    "리눅스 /etc/passwd": re.compile(r"root:.*?:0:0:", re.S),
    "윈도우 win.ini": re.compile(r"\[fonts\]|\[extensions\]", re.I),
}


def disclosed_files(baseline: str, probed: str) -> list[str]:
    """원래 응답에는 없고 조작한 요청 응답에만 나타난 시스템 파일 시그니처 목록."""
    before = {n for n, p in FILE_SIGNATURES.items() if p.search(baseline)}
    return [n for n, p in FILE_SIGNATURES.items() if p.search(probed) and n not in before]


# ── 코드/명령 인젝션 (CI) ─────────────────────────────
#
# 탐지만: 두 가지 방식 모두 "시스템을 바꾸지 않는" 신호만 본다.
#   템플릿 인젝션(SSTI): 산술식을 넣어 서버가 '계산'하면 그 값이, 안 하면 식이 그대로 나온다.
#   시간 지연        : 응답을 잠깐 늦추는 입력이 실제로 응답 시간을 늘리는지 (여러 지연값으로 재확인)

def ssti_product(baseline: str, probed: str, product: int, expr: str) -> bool:
    """서버가 산술식을 계산했는가?

    product : 기대 계산값 (예: 7 * 13 = 91)
    expr    : 보낸 식 문자열 (예: "7*13") — 이게 그대로 보이면 계산이 아니라 단순 반사
    """
    s = str(product)
    if s in baseline:          # 원래 페이지에 우연히 그 숫자가 있으면 판단 불가
        return False
    return s in probed and expr not in probed


def delay_confirmed(probes: list[tuple[float, float]]) -> bool:
    """지연 입력이 응답 시간을 늘렸는지. 서로 다른 지연값의 '차이'로만 판단한다.

    probes : [(요청한 지연초, 실제 응답초), ...]  — 서로 다른 지연값 2개 이상

    기준 응답(원래 값)과 비교하지 않는 이유: 입력에 따라 원래 명령 비용이 크게 달라질 수 있다
    (예: ping 1 은 13초, ping 127.0.0.1 은 3초). 지연값만 바꾼 두 요청을 서로 비교하면
    공통 비용이 상쇄되고 '추가로 요청한 지연'만 남는다.

    판정: 지연값을 더 크게 요청할수록 응답도 그만큼(요청 증가분의 절반 이상) 느려지면 참.
    """
    if len(probes) < 2:
        return False
    ordered = sorted(probes)  # 요청 지연 오름차순
    for (req_a, act_a), (req_b, act_b) in zip(ordered, ordered[1:]):
        if act_b - act_a < (req_b - req_a) * 0.5:  # 요청을 늘린 만큼 느려지지 않았으면 아님
            return False
    return True


# ── 디렉터리 인덱싱 (DI) ──────────────────────────────

DIR_LISTING = re.compile(r"<title>\s*Index of /|Directory Listing For|\[To Parent Directory\]", re.I)


def is_directory_listing(text: str) -> bool:
    return bool(DIR_LISTING.search(text))


# ── 에러 페이지 정보 노출 (EP) ────────────────────────
#
# 일부러 에러를 낸 응답에 서버가 내부 정보를 흘리는지 본다. 종류별로 한 가지씩만 찾는다.
EP_LEAKS = {
    "스택 트레이스": re.compile(r"Traceback \(most recent call last\)|Stack trace:|at [\w.$]+\([\w.]+\.java:\d+\)|in <module>", re.I),
    "언어/프레임워크 에러": re.compile(r"(Fatal error|Warning|Notice|Parse error):\s|Whitelabel Error Page|System\.\w+Exception", re.I),
    "서버 버전 배너": re.compile(r"(Apache/\d|nginx/\d|PHP/\d|Microsoft-IIS/\d|Werkzeug/\d|Express)", re.I),
    "내부 절대 경로": re.compile(r"/var/www/|/home/\w+/|/usr/local/|[A-Za-z]:\\(?:inetpub|xampp|wamp|Users)\\", re.I),
}


def error_page_leaks(text: str) -> list[str]:
    return [name for name, pattern in EP_LEAKS.items() if pattern.search(text)]


# ── CORS 설정 오류 (OW-CO) ────────────────────────────

def cors_issue(sent_origin: str, acao: str | None, acac: str | None) -> str | None:
    """보낸 Origin 을 그대로 반사하거나 null 을 허용하는지. 자격증명까지 허용하면 심각.

    acao : Access-Control-Allow-Origin 응답 헤더 (없으면 None)
    acac : Access-Control-Allow-Credentials 응답 헤더
    """
    if not acao:
        return None
    creds = (acac or "").strip().lower() == "true"
    reflects = acao == sent_origin           # 보낸 Origin 을 그대로 되돌려줌 = 사실상 모든 사이트 허용
    wildcard_null = acao.strip().lower() == "null"

    if (reflects or wildcard_null) and creds:
        where = "요청 Origin 반사" if reflects else "null Origin 허용"
        return f"{where} + 자격증명 허용(ACAC=true) → 다른 사이트가 로그인 세션으로 데이터를 읽을 수 있음"
    if reflects:
        return "요청 Origin 을 그대로 반사함 (자격증명은 미허용이라 영향은 제한적)"
    return None


# ── 불필요한 Method (WM) ──────────────────────────────

RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}


def risky_allow_methods(allow_header: str) -> list[str]:
    """Allow/Public 헤더에서 위험한 메서드만 골라낸다."""
    offered = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
    return sorted(offered & RISKY_METHODS)


def trace_reflected(status: int, body: str) -> bool:
    """TRACE 응답이 요청 내용을 그대로 되돌려주는지 (Cross-Site Tracing 가능)."""
    return status == 200 and "TRACE " in body.upper()


# ── OW-OR 오픈 리다이렉트 ─────────────────────────────
# 브라우저가 실제로 이동하는 곳은 세 군데: Location 헤더(3xx), meta refresh, JS location 대입.
# 본문에 링크로 '반사'만 된 건 이동이 아니므로 세지 않는다.
META_REFRESH = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*?url\s*=\s*([^"'>\s]+)""", re.I)
JS_LOCATION = re.compile(
    r"""(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']"""
    r"""|location\.(?:replace|assign)\(\s*["']([^"']+)["']""", re.I)


def redirect_host(base_url: str, target: str) -> str:
    """브라우저가 target 으로 이동할 때 도착하는 호스트(소문자, 포트 제외).

    브라우저 해석 규칙 두 가지를 흉내 낸다:
      - 역슬래시는 슬래시로 본다       (/\\evil.example -> //evil.example)
      - 'https:evil.example' 처럼 // 없이 스킴만 붙어도 그 호스트로 간다
    """
    from urllib.parse import urljoin, urlsplit
    t = target.strip().replace("\\", "/")
    m = re.match(r"^(https?):/*([^/?#]+)", t, re.I)
    if m and not t.lower().startswith(("http://", "https://")):
        t = f"{m.group(1)}://{m.group(2)}" + t[m.end():]
    return (urlsplit(urljoin(base_url, t)).hostname or "").lower()


def open_redirect(base_url: str, status: int, location: str | None, body: str, evil_host: str) -> str | None:
    """evil_host(또는 그 하위 도메인)로 이동시키면 '어디서' 이동했는지 돌려준다. 아니면 None."""
    def is_evil(t: str) -> bool:
        h = redirect_host(base_url, t)
        return h == evil_host or h.endswith("." + evil_host)

    if 300 <= status < 400 and location and is_evil(location):
        return f"Location 헤더: {location}"
    for m in META_REFRESH.finditer(body):
        if is_evil(m.group(1)):
            return f"meta refresh: {m.group(1)}"
    for m in JS_LOCATION.finditer(body):
        t = m.group(1) or m.group(2)
        if is_evil(t):
            return f"JS location: {t}"
    return None


# ── OW-VC 취약 컴포넌트 ───────────────────────────────
# 버전 '추출'은 정규식, 취약 '판정'은 checks/components.yaml 데이터 비교. 둘 다 결정적.
HEADER_PRODUCT = re.compile(r"([A-Za-z][\w-]*)/(\d+(?:\.\d+)+)")
JS_BANNERS = [  # (제품, 정규식) — jquery-ui 를 jquery 보다 먼저
    ("jquery-ui", re.compile(r"jQuery UI(?: - v| v|\s+)(\d+\.\d+\.\d+)", re.I)),
    ("jquery", re.compile(r"jQuery(?: JavaScript Library)? v(\d+\.\d+\.\d+)", re.I)),
    ("bootstrap", re.compile(r"Bootstrap v(\d+\.\d+\.\d+)", re.I)),
    ("angularjs", re.compile(r"AngularJS v(\d+\.\d+\.\d+)", re.I)),
    ("lodash", re.compile(r"var VERSION\s*=\s*['\"](\d+\.\d+\.\d+)['\"]")),
    ("moment", re.compile(r"//! version\s*:\s*(\d+\.\d+\.\d+)")),
]
JS_FILENAME = re.compile(
    r"(jquery-ui|jquery|bootstrap|angular|lodash|moment)[.-]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.I)
PRODUCT_ALIAS = {"apache": "apache", "nginx": "nginx", "php": "php", "openssl": "openssl",
                 "angular": "angularjs"}


def parse_version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def header_components(value: str) -> list[tuple[str, str]]:
    """'Apache/2.4.25 (Debian) PHP/7.4.3' -> [('apache','2.4.25'), ('php','7.4.3')]. 모르는 제품은 버림."""
    out = []
    for name, ver in HEADER_PRODUCT.findall(value):
        key = PRODUCT_ALIAS.get(name.lower())
        if key:
            out.append((key, ver))
    return out


SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)


def script_srcs(html: str) -> list[str]:
    return SCRIPT_SRC.findall(html)


def js_components(src: str, head: str) -> list[tuple[str, str]]:
    """JS 파일 경로와 앞부분(head)에서 (제품, 버전) 추출. 배너가 파일명보다 정확하므로 우선."""
    for product, rx in JS_BANNERS:
        m = rx.search(head)
        if m:
            return [(product, m.group(1))]
    m = JS_FILENAME.search(src)
    if m:
        name = m.group(1).lower()
        return [(PRODUCT_ALIAS.get(name, name), m.group(2))]
    return []


def vulnerable_versions(product: str, version: str, db: dict) -> list[dict]:
    """db[product] 의 규칙 중 이 버전이 걸리는 것. 규칙: {min?, below, id, note}. min <= v < below."""
    v = parse_version(version)
    return [r for r in db.get(product, [])
            if parse_version(str(r.get("min", "0"))) <= v < parse_version(str(r["below"]))]


# ── IL 정보 누출 ──────────────────────────────────────
# 노출 파일은 '그 파일만의 내용'으로 확인한다 (soft-404: 아무 경로나 200 주는 서버에 속지 않게).
def leaked_file_kind(path: str, status: int, content: bytes) -> str | None:
    if status != 200 or not content:
        return None
    text = content[:200_000].decode("utf-8", "replace")  # phpinfo 는 <title> 이 긴 style 뒤에 있음
    low = path.lower()
    if low.endswith("/.git/head") and text.startswith("ref: refs/"):
        return ".git 저장소"
    if low.endswith("/.env") and "<html" not in text.lower() and len(re.findall(r"(?m)^[A-Z][A-Z0-9_]*=", text)) >= 2:
        return ".env 설정 파일"
    if low.endswith("/.ds_store") and content[:8] == b"\x00\x00\x00\x01Bud1":
        return ".DS_Store"
    if low.endswith(".zip") and content[:4] == b"PK\x03\x04":
        return "백업 압축 파일"
    if low.endswith((".tar.gz", ".tgz")) and content[:2] == b"\x1f\x8b":
        return "백업 압축 파일"
    if low.endswith(".sql") and re.search(r"(?i)\b(CREATE TABLE|INSERT INTO)\b", text):
        return "DB 덤프"
    if re.search(r"\.(bak|old|orig|save)$|~$", low) and re.search(r"<\?php|<%@|<%=", text):
        return "소스 백업 파일"
    if ("phpinfo" in low or "info.php" in low) and "PHP Version" in text and "phpinfo()" in text:
        return "phpinfo 페이지"
    if low.endswith("/server-status") and "Apache Server Status" in text:
        return "Apache server-status"
    return None


RRN = re.compile(r"(?<!\d)(\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])-?([1-4])(\d{6})(?!\d)")
CARD = re.compile(r"(?<![\d-])((?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)(?:[- ]?\d{4}){2}[- ]?\d{3,4})(?![\d-])")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
COMMENT_SECRET = re.compile(
    r"(?i)(password|passwd|pwd|api[_-]?key|secret|access[_-]?key|private key|jdbc:|mysql://|BEGIN RSA)")


def rrn_valid(m: re.Match) -> bool:
    """주민등록번호 검증번호(마지막 자리) 확인. 2020.10 이후 발급분은 검증번호가 없어서 놓칠 수 있음(오탐 방지 우선)."""
    d = "".join(m.groups())
    s = sum(int(c) * w for c, w in zip(d[:12], [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]))
    return (11 - s % 11) % 10 == int(d[12])


def luhn(num: str) -> bool:
    ds = [int(c) for c in num if c.isdigit()]
    total = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return len(ds) >= 15 and total % 10 == 0


def mask(s: str, keep: int = 6) -> str:
    """증거에 원본을 남기지 않는다: 앞 keep 자리 숫자만 보이고 나머지는 *."""
    seen, out = 0, []
    for c in s:
        if c.isdigit():
            seen += 1
            out.append(c if seen <= keep else "*")
        else:
            out.append(c)
    return "".join(out)


def sensitive_data(text: str) -> list[str]:
    """본문의 주민번호·카드번호(검증번호 통과분)와 민감 키워드가 든 HTML 주석. 결과는 이미 가려진 문자열."""
    out = []
    for m in RRN.finditer(text):
        if rrn_valid(m):
            out.append(f"주민등록번호 {mask(m.group(0), 7)}")
    for m in CARD.finditer(text):
        if luhn(m.group(1)):
            out.append(f"카드번호 {mask(m.group(1))}")
    for m in HTML_COMMENT.finditer(text):
        k = COMMENT_SECRET.search(m.group(1))
        if k:
            out.append(f"HTML 주석에 '{k.group(1)}' 포함: {mask(m.group(1).strip()[:60], 0)!r}")
    return out


# ── IS 세션 관리 ──────────────────────────────────────
def weak_session_ids(ids: list[str]) -> str | None:
    """같은 방식으로 여러 번 받은 세션 ID 들이 예측 가능하면 이유를 돌려준다.

    - 중복         : 새 세션인데 같은 값
    - 너무 짧음    : 16자 미만 (경우의 수가 적음)
    - 숫자 연속    : 모두 숫자이고 차이가 일정 (1, 2, 3 ...)
    """
    ids = [i for i in ids if i]
    if len(ids) < 2:
        return None
    if len(set(ids)) < len(ids):
        return "새로 받은 세션 ID 가 서로 같음"
    if min(len(i) for i in ids) < 16:
        return f"세션 ID 길이가 짧음 ({min(len(i) for i in ids)}자)"
    if all(i.isdigit() for i in ids):
        nums = [int(i) for i in ids]
        diffs = {b - a for a, b in zip(nums, nums[1:])}
        if len(diffs) == 1:
            return f"세션 ID 가 일정한 간격({diffs.pop()})으로 증가"
    return None


JWT_RX = re.compile(r"^eyJ[\w-]+\.eyJ[\w-]*\.[\w-]*$")
WEAK_JWT_SECRETS = ["secret", "password", "123456", "changeme", "key", "jwt", "admin", "test", ""]


def _b64url(s: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_issues(token: str) -> list[str]:
    """JWT 하나의 문제점. 서버에 요청하지 않고 토큰만 본다 (약한 비밀키 대입도 로컬 계산)."""
    import hashlib
    import hmac
    import json as _json
    if not JWT_RX.match(token):
        return []
    head_b64, body_b64, sig_b64 = token.split(".")
    try:
        head = _json.loads(_b64url(head_b64))
        body = _json.loads(_b64url(body_b64))
    except ValueError:
        return []
    issues = []
    alg = str(head.get("alg", "")).upper()
    if alg in ("NONE", ""):
        issues.append("서명 알고리즘 none (서명 없음)")
    if "exp" not in body:
        issues.append("만료 시간(exp) 없음")
    algs = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    if alg in algs and sig_b64:
        try:
            sig = _b64url(sig_b64)              # 서명이 올바른 base64url 이 아니면 비밀키 대입은 건너뜀
        except (ValueError, binascii.Error):
            sig = None
        if sig is not None:
            signing = f"{head_b64}.{body_b64}".encode()
            for key in WEAK_JWT_SECRETS:
                if hmac.compare_digest(hmac.new(key.encode(), signing, algs[alg]).digest(), sig):
                    issues.append(f"약한 서명 비밀키 ('{key}')")
                    break
    return issues


# ── CF CSRF ───────────────────────────────────────────
CSRF_TOKEN_NAME = re.compile(r"csrf|xsrf|_token|user_token|authenticity|nonce|__requestverification", re.I)


def csrf_token_params(names: list[str]) -> list[str]:
    return [n for n in names if CSRF_TOKEN_NAME.search(n)]


def is_state_changing(method: str, input_types: list[str]) -> bool:
    """상태를 바꾸는 요청으로 볼 폼인가? (LLM 없이 쓰는 보수적 규칙)

    POST 폼, 또는 비밀번호 칸이 있는 폼(GET 으로 비밀번호를 바꾸는 DVWA csrf 같은 경우).
    검색처럼 GET 에 칸 하나뿐인 폼은 제외.
    """
    if "password" in input_types:
        return True
    return method == "POST"


def token_ignored(normal: tuple[int, str], without: tuple[int, str], bogus: tuple[int, str]) -> bool:
    """토큰을 빼거나 엉터리로 바꿔도 정상 요청과 같은 응답이면 '토큰 검증 안 함'."""
    return (normal[0] == without[0] == bogus[0]
            and similarity(normal[1], without[1]) >= SAME
            and similarity(normal[1], bogus[1]) >= SAME)


def samesite_missing(set_cookie: str) -> bool:
    """세션 쿠키에 SameSite 가 없거나 None 이면 True (브라우저 기본값 Lax 에만 기대는 상태)."""
    _, attrs = parse_set_cookie(set_cookie)
    return attrs.get("samesite", "").lower() in ("", "none")


# ── CC 쿠키 변조 ──────────────────────────────────────
PRIV_COOKIE = re.compile(r"(?:^|_)(user(?:id|_id|name)?|uid|role|admin|is_?admin|level|group|priv|auth|account)(?:$|_)", re.I)
ROLE_SWAP = {"user": "admin", "guest": "admin", "member": "admin", "false": "true", "0": "1", "n": "y", "no": "yes"}


def tamper_values(name: str, value: str) -> list[str]:
    """식별·권한 의미가 있어 보이는 쿠키의 변조 값. 해당 없으면 빈 목록."""
    if not PRIV_COOKIE.search(name):
        return []
    out = []
    if value.lower() in ROLE_SWAP:
        out.append(ROLE_SWAP[value.lower()])
    if value.isdigit():
        n = int(value)
        out += [str(n + 1), str(max(n - 1, 0))] if n else ["1"]
    return [v for v in out if v != value]


def response_changed(base: tuple[int, str], probed: tuple[int, str]) -> bool:
    return base[0] != probed[0] or similarity(base[1], probed[1]) < DIFFERENT


# ── FU 파일 업로드 ────────────────────────────────────
def uploaded_path(html: str, filename: str) -> str | None:
    """업로드 응답에 우리가 올린 파일 이름이 경로와 함께 보이면 그 경로."""
    m = re.search(r"""([\w./~-]*%s)""" % re.escape(filename), html)
    return m.group(1) if m else None


# ── PV 프로세스 검증 ───────────────────────────────────
PV_VALUE_PARAM = re.compile(r"price|amount|qty|quantity|total|cost|point|discount|fee|count|balance", re.I)
PV_STEP = re.compile(r"step|stage|confirm|checkout|complete|finish|verify|phase", re.I)
# 금액·수량 칸에 넣어 볼 명백히 비정상적인 값. 원래 값의 형식은 안 따진다 — 서버가 재검증한다면
# 어떤 가짜 값이든(음수·0·비현실적으로 큰 수) 거부해야 맞으므로, 세 모양이면 충분하다.
PV_TAMPER_VALUES = ("-1", "0", "999999999")


def process_candidates(url: str, names: list[str]) -> list[str]:
    reasons = [f"금액·수량 의미 파라미터 '{n}' (음수·0·큰 값 변조 확인 필요)" for n in names if PV_VALUE_PARAM.search(n)]
    reasons += [f"단계 의미 파라미터 '{n}' (단계 건너뛰기 확인 필요)" for n in names if PV_STEP.search(n)]
    if PV_STEP.search(url.rsplit("/", 1)[-1]):
        reasons.append("단계형 URL (앞 단계 없이 직접 접근 확인 필요)")
    return reasons


def tamper_process_value() -> tuple[str, ...]:
    """금액·수량 파라미터에 실제로 넣어 볼 변조 값들."""
    return PV_TAMPER_VALUES


# ── OW-HP 숨은 파라미터 ───────────────────────────────
_PARAM_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,39}$")  # 흔한 파라미터 이름 모양만(영문·숫자·밑줄)


def safe_param_name(name: str) -> bool:
    """LLM 이 제안한 이름이 평범한 파라미터 이름 모양인가. 모양이 아니면(공격 문자 등) 보내지 않는다."""
    return bool(_PARAM_NAME.match(name))


# ── AC 접근 제어 (IDOR·인증 우회) ─────────────────────
# 판정은 '응답이 얼마나 같은가'(similarity)로만 한다. 데이터가 실제로 '남의 것'인지까지는
# 코드로 못 가리므로(카탈로그상 AC 는 llm_assist) IDOR 은 candidate 로 두고 사람이 확인한다.
def access_control_verdict(a: tuple[int, str], no_session: tuple[int, str],
                           b: tuple[int, str] | None, requires_auth: bool) -> tuple[str, str] | None:
    """계정 A 의 응답과 '세션 없이'·'계정 B' 응답을 비교해 (종류, 설명) 또는 None.

    a           : 계정 A(정상 로그인)의 응답 (status, body)
    no_session  : 쿠키 없이 보낸 응답
    b           : 계정 B 세션으로 보낸 응답 (없으면 None)
    requires_auth : 세션 없이 보냈을 때 로그인/거부로 막혔는가 (점검 쪽에서 판단)
    """
    statusA, bodyA = a
    if statusA != 200 or len(bodyA) < 50:
        return None  # A 본인이 정상적으로 내용을 받아야 비교가 의미 있음

    statusNo, bodyNo = no_session
    if statusNo == 200 and not requires_auth and similarity(bodyA, bodyNo) >= SAME:
        return ("IA", "로그인(세션) 없이도 같은 내용에 접근 가능 — 인증 우회/강제 브라우징")

    if b is not None and requires_auth:
        statusB, bodyB = b
        if statusB == 200 and similarity(bodyA, bodyB) >= SAME:
            return ("IN", "로그인은 필요하지만, 다른 계정(B) 세션으로도 계정 A 의 내용에 접근 가능 — IDOR 의심")
    return None


# 숫자 id 만 이웃 값을 안전하게 추측할 수 있다(이메일·UUID·문자열 식별자는 추측 불가 → 건너뜀).
# 많이 보낼수록 대상 부담·오탐 위험만 커지므로 원리 증명에 필요한 최소(±1)만 시도한다.
_NUMERIC_ID = re.compile(r"^\d+$")


def id_tamper_candidates(value: str) -> list[str]:
    """id 파라미터에 넣어 볼 이웃 값들(±1). 숫자 모양이 아니면 추측할 수 없어 빈 목록."""
    if not _NUMERIC_ID.match(value):
        return []
    n = int(value)
    return [str(n - 1), str(n + 1)] if n > 0 else [str(n + 1)]


def id_tamper_verdict(a: tuple[int, str], tampered: tuple[int, str]) -> str | None:
    """A 자신의 세션으로, id 값만 이웃 값으로 바꿔 보낸 응답이 A 본인 응답과 다른 '진짜' 내용인가.

    a        : 계정 A(원래 id)의 응답
    tampered : 같은 세션으로, id 만 이웃 값으로 바꿔 보낸 응답
    완전히 같으면(서버가 id 를 무시) 증거가 아니고, 비었거나 에러면 "없는 레코드"일 뿐이라 증거가
    아니다. 둘 다 아니고 A 본인 응답과 뚜렷이 다르면 — '남의 데이터인지'는 사람/LLM 이 판단할 신호.
    """
    statusA, bodyA = a
    if statusA != 200 or len(bodyA) < 50:
        return None
    statusT, bodyT = tampered
    if statusT != 200 or len(bodyT) < 50:
        return None
    if similarity(bodyA, bodyT) >= SAME:
        return None
    return "같은 세션으로 id 값만 이웃 값으로 바꿔 다시 보내도 접근 가능 — IDOR 의심 (id 값 변조)"


# ── SF 서버사이드 요청 위조 (SSRF) ─────────────────────
# 판정 근거는 "우리 리스너에 그 토큰으로 요청이 실제로 들어왔는가" 하나뿐이다.
# 토큰은 점검 값마다 새로 만들므로, 들어온 요청이 어느 점검 값 때문인지 헷갈리지 않는다.
def ssrf_verdict(hits: list, own_user_agent: str, response_text: str, body_marker: str) -> str | None:
    """리스너 기록(hits)을 보고 SSRF 근거 문장 또는 None.

    hits          : 이 토큰으로 리스너에 들어온 요청들 (oob.Hit)
    own_user_agent: 우리 스캐너의 User-Agent — 우리가 직접 접속한 기록은 근거에서 뺀다
    response_text : 점검 값을 보낸 요청의 응답 본문
    body_marker   : 리스너가 그 토큰에 돌려준 문자열 (응답에 보이면 '내용까지 보여 주는' SSRF)
    """
    from_target = [h for h in hits if h.user_agent != own_user_agent]
    if not from_target:
        return None
    h = from_target[0]
    kind = ("받아온 내용이 응답에 그대로 보임(내용 노출형)" if body_marker in response_text
            else "응답에는 안 보이지만 서버가 요청을 보냄(블라인드)")
    ua = h.user_agent or "(User-Agent 없음)"
    return f"리스너에 {h.method} {h.path} 수신 — 보낸 곳 {h.source}, User-Agent {ua}. {kind}"
