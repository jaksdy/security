"""검증 엔진의 기본 틀: 점검(Check) 하나가 무엇을 받고 무엇을 돌려주는지 정한다.

점검 단위(unit) 세 가지
  site     : 호스트마다 한 번   (보안 헤더, 쿠키 속성 — 페이지마다 하면 같은 결과가 수십 번 나옴)
  endpoint : 엔드포인트마다 한 번 (평문 로그인 폼, CSRF 토큰 — 폼 전체를 봐야 판단 가능)
  param    : 파라미터마다 한 번  (XSS, SQL 인젝션 — 분류기가 이 점검을 붙인 파라미터만)

새 점검을 만들 때는 Check 를 상속해서 code, unit 을 적고 run() 만 채우면 된다.
"""

from dataclasses import dataclass, field

from ..auth import Session
from ..catalog import BY_CODE
from ..http_client import ScopedClient
from ..models import Endpoint, Observed, Param

UNITS = ("site", "endpoint", "param")

# ── 판정 등급 (설계: 판정 구조 v2) ──
# '누가 판정했나' 가 아니라 '어떤 증거가 있나' 로 나눈다. "안전" 등급은 없다 — 발견이 없으면 '미검출' 이고
# 그건 Finding 이 아니라 엔진의 시도 기록(attempts)으로 남는다.
GRADES = ("proven", "ai_judged", "signal")
#   proven    : 재현 가능한 결정적 증거 (실행·직접 관찰·콜백·시간 지연·고유 내용)
#   ai_judged : 규칙으로는 판단 못 하는 의미 판단을, 검증 장치를 통과한 LLM 이 내림 (5단계에서 구현)
#   signal    : 단서만 있음 (주입 지점·구조적 약점). 사람이 확인
VULN_GRADES = ("proven", "ai_judged")  # 보고서에서 '취약' 으로 세는 등급

# proven 의 증거 종류. 보고서에 "무엇으로 증명했나" 를 같이 보여 준다.
PROOF_KINDS = ("exec", "observed", "oob", "timing", "content", "response")
#   exec     : 넣은 코드가 실제로 실행됨 (업로드 마커 실행 등)
#   observed : 응답에서 사실을 직접 봄 (헤더 없음, 쿠키 속성, 배너, 디렉터리 목록)
#   oob      : 대상 서버가 우리 리스너로 콜백함
#   timing   : 지연값에 비례해 응답이 늦어짐 (재확인 포함)
#   content  : 파일 고유 내용·계산 결과처럼 우연히 나올 수 없는 내용이 나옴
#   response : 조건을 바꾼 요청들의 응답 차이로 확인 (불리언 SQLi, 토큰 무시, 세션 없이 접근)

# signal 에 붙는 '모델 의견' 의 verdict 값. 판정이 아니라 사람에게 주는 참고다.
NOTE_VERDICTS = ("likely", "unlikely", "unsure")  # 취약 가능성 높음 / 낮음 / 판단 보류


@dataclass
class Finding:
    """취약점 신호 하나. 점검이 증거(또는 단서)를 찾았을 때만 만든다.

      - grade      : 증거 수준 (위 GRADES)
      - proof_kind : proven 일 때 증거 종류 (위 PROOF_KINDS). signal 이면 ""
      - note       : signal 에 붙는 LLM 참고 의견. 등급을 바꾸지 않는다.
                     모양: {"verdict": likely|unlikely|unsure, "reason": "짧은 근거", "model": "ollama:qwen3:14b"}
      - ai         : ai_judged 일 때 LLM 판정 기록 (모델·투표·인용 근거). 5단계에서 채운다
    """
    code: str            # 점검 항목 코드 (web_checks.yaml 의 code)
    url: str
    title: str           # 한 줄 요약
    evidence: str        # 판정 근거: 응답에서 실제로 본 것 (보고서에 그대로 들어감)
    param: str = ""      # param 단위 점검일 때 파라미터 이름
    grade: str = "proven"
    proof_kind: str = ""
    note: dict | None = None
    ai: dict | None = None

    def __post_init__(self):
        # 오타로 엉뚱한 등급이 보고서에 들어가지 않게 만들 때 바로 검사한다
        if self.grade not in GRADES:
            raise ValueError(f"grade 는 {GRADES} 중 하나여야 합니다 (현재: {self.grade})")
        if self.grade == "proven" and self.proof_kind not in PROOF_KINDS:
            raise ValueError(f"proven 은 proof_kind 가 필요합니다 {PROOF_KINDS} (현재: {self.proof_kind!r})")

    @property
    def is_vuln(self) -> bool:
        return self.grade in VULN_GRADES

    def to_dict(self) -> dict:
        """결과 파일용. 이름·중요도·주통/OWASP 태그는 카탈로그에서 붙인다 (점검 코드에 중복으로 적지 않게)."""
        item = BY_CODE[self.code]
        return {
            "code": self.code,
            "name": item["name"],
            "severity": item["severity"],
            "kisa": item["kisa"],
            "owasp": item["owasp"],
            "url": self.url,
            "param": self.param,
            "title": self.title,
            "evidence": self.evidence,
            "grade": self.grade,
            "proof_kind": self.proof_kind,
            "note": self.note,
            "ai": self.ai,
        }

    def with_note(self, verdict: str, reason: str, model: str) -> "Finding":
        """signal 에 LLM 참고 의견을 붙인다 (제자리 수정). 등급(grade)은 건드리지 않는다."""
        if verdict not in NOTE_VERDICTS:
            raise ValueError(f"verdict 는 {NOTE_VERDICTS} 중 하나여야 합니다 (현재: {verdict})")
        self.note = {"verdict": verdict, "reason": reason[:300], "model": model}
        return self


LEGACY_GRADE = {"confirmed": "proven", "candidate": "signal"}


def normalize_finding(d: dict) -> dict:
    """예전 result.json(confidence·assessment)의 발견 항목을 새 모양(grade·note)으로 바꾼다. 새 모양이면 그대로."""
    if "grade" not in d:
        d = dict(d)
        d["grade"] = LEGACY_GRADE.get(d.pop("confidence", "confirmed"), "signal")
        d.setdefault("proof_kind", "")
        d["note"] = d.pop("assessment", None)
        d.setdefault("ai", None)
    return d


@dataclass
class Target:
    """점검 대상 하나. unit 에 따라 채워지는 칸이 다르다.

    site     -> host 만
    endpoint -> host + endpoint
    param    -> host + endpoint + param
    """
    host: str
    endpoint: Endpoint | None = None
    param: Param | None = None


@dataclass
class Context:
    """모든 점검이 같이 쓰는 재료."""
    client: ScopedClient                                     # 추가 요청은 반드시 이걸로 (스코프 가드)
    observed: list[Observed] = field(default_factory=list)   # 크롤링 때 받은 응답 요약
    available: set[str] = field(default_factory=set)         # 갖춘 전제 조건 (auth, second_account, oob)
    session: Session | None = None                           # 로그인 세션 (세션이 끊기면 재로그인용)
    provider: object | None = None                           # LLM provider (ask(prompt)->str|None). 없으면 규칙만
    account_b_cookies: object | None = None                  # AC 점검용 둘째 계정(B) 로그인 쿠키 (httpx.Cookies)
    oob: object | None = None                                # SF 점검용 콜백 리스너 (scanner.oob.OobListener)
    # 시도 기록용. send() 가 보낼 때마다 {"family", "values"} 를 trail 에 붙인다 → 엔진이 '미검출' 근거로 정리
    trail: list[dict] = field(default_factory=list)
    family: str = "규칙"                                     # 지금 보내는 입력의 출처 (규칙 / LLM 제안 …)
    browser: object | None = None                            # XSS 실행 증명용 헤드리스 브라우저 (verify.browser.Browser). 없으면 신호까지만
    # AI 판정(ai_judge)이 "누구의 데이터인가" 를 가릴 때 쓰는 계정 이름. 비밀번호는 절대 넣지 않는다
    account_names: dict[str, str] = field(default_factory=dict)   # 예: {"A": "user1", "B": "user2"}
    # AC 문자열 id 변조용: 계정 B 본인의 식별자 값 (파라미터 이름 -> 값, config second_account.identifiers)
    account_b_identifiers: dict[str, str] = field(default_factory=dict)
    # (메서드, URL) -> 크롤링에서 그 주소로 이미 본 파라미터 이름들 (모든 엔드포인트 합친 것).
    # 같은 주소가 파라미터 조합만 다른 엔드포인트 여럿으로 잡힐 때(list.jsp?cat=.. / ?cat=..&sort=..),
    # OW-HP 가 형제 엔드포인트에 이미 있는 이름을 '숨은 파라미터' 로 다시 찾지 않게 한다. Engine.run 이 채움.
    known_param_names: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    ai_votes: int = 3                                        # AI 판정 다수결 횟수 (같은 질문을 몇 번 묻나)
    keeper: object | None = None                             # 긴 검증 중 세션 만료 시 재로그인 (auth.SessionKeeper)


class Check:
    """점검 하나의 부모 클래스.

    자식 클래스는 code, unit 을 정하고 run() 을 만든다.
    판정은 oracle.py 의 함수(결정적 코드)로 한다. LLM 은 여기서 판정하지 않는다.
    """
    code: str = ""
    unit: str = "param"
    proof_kind: str = "observed"  # 이 점검이 proven 을 낼 때 기본 증거 종류. 점검마다 바꾼다

    def __init__(self):
        # 카탈로그에 없는 코드면 바로 알려 준다 (오타 방지)
        if self.code not in BY_CODE:
            raise ValueError(f"{type(self).__name__}: web_checks.yaml 에 없는 점검 코드 '{self.code}'")
        if self.unit not in UNITS:
            raise ValueError(f"{type(self).__name__}: unit 은 {UNITS} 중 하나여야 합니다 (현재: {self.unit})")
        self.item = BY_CODE[self.code]

    @property
    def needs(self) -> list[str]:
        """전제 조건은 카탈로그의 needs 를 그대로 쓴다."""
        return self.item["needs"]

    def applies(self, target: Target) -> bool:
        """이 대상에 점검을 돌릴 가치가 있는가? (예: 비밀번호 칸이 없는 폼은 SN 대상 아님)

        기본값은 '항상 돌린다'. 필요한 점검만 바꿔 쓴다.
        """
        return True

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        """점검을 실행하고 발견한 취약점 목록을 돌려준다. 없으면 빈 목록."""
        raise NotImplementedError

    def finding(self, target: Target, title: str, evidence: str, url: str = "",
                grade: str = "proven", proof_kind: str | None = None) -> Finding:
        """Finding 을 짧게 만드는 도우미. url·param 을 target 에서 알아서 채운다.

        proof_kind 를 안 주면 proven 일 때 이 점검의 기본값(self.proof_kind), signal 이면 "".
        """
        if proof_kind is None:
            proof_kind = self.proof_kind if grade == "proven" else ""
        return Finding(
            code=self.code,
            url=url or (target.endpoint.url if target.endpoint else target.host),
            title=title,
            evidence=evidence,
            param=target.param.name if target.param else "",
            grade=grade,
            proof_kind=proof_kind,
        )
