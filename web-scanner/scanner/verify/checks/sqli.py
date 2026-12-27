"""SQL 인젝션 점검 (SI). 에러 기반 + 불리언 기반 + 시간 기반 블라인드, 탐지만.

파라미터 하나에 요청 최대 11회 — 원래 값이 있을 때 (기준 2 + 따옴표 1 + 숫자형·문자형 각각 참/거짓 2 + 재확인 2)
  1) 원래 값으로 2번         -> 기준 응답 (페이지가 원래 매번 바뀌는지도 확인)
  2) 원래 값 + '             -> 새 DB 에러 문구가 나오면 에러 기반 취약
  3) 참/거짓 조건 (숫자형, 문자형 순서로)
                             -> 참은 기준과 같고 거짓만 다르면, 참·거짓을 한 번씩 더 보내 재현되면 불리언 기반 취약

  3.5) 원래 값이 비어 있던 경우만: 절대 참/거짓 조건 (숫자형, 문자형 순서로, 최대 8회 더)
     위 3) 은 원래 값이 "뭔가와 매치된다" 고 가정한다(id=1 처럼). 원래 값이 비어서 "1" 을 지어낸
     경우, 검색어 같은 칸이면 "1" 이 보통 아무것도 매치 안 해 참·거짓이 둘 다 "0건"이 되어 3) 으로는
     구별이 안 될 수 있다. 그래서 원래 값에 기대지 않는 절대 조건(OR 로 강제 전체 매치, AND 로
     강제 매치 없음)을 따로 비교한다 — 전체가 없음보다 뚜렷이 커야(실제로 행이 늘어나야) 취약.

  4) 시간 기반 블라인드 (규칙): 원래 값 뒤에 고정 지연 접미사(SQL_DELAY_TEMPLATES)를 붙여
     지연값 2개로 보내고, 요청할수록 느려지면 재확인 후 취약 (CI 와 같은 지연 오라클)
  5) 그래도 못 잡으면 LLM 시간 기반 루프 (provider 있을 때만)

데이터를 읽거나(UNION) 바꾸는(; UPDATE ...) 페이로드는 쓰지 않는다.
"""

import time

import httpx

from .. import llm_assist, oracle
from ..base import Check, Context, Finding, Target
from ..request import UnsafeRequest, send
from ..llm_assist import fill_delay

# 규칙 시간 기반 블라인드용 고정 접미사. 원래 값 뒤에 '이어 붙여서' 쓴다
# (원래 값을 통째로 바꾸면 'WHERE id = ' 뒤가 비어 문법 오류가 나므로).
SQL_DELAY_TEMPLATES = [
    " and sleep({d})-- ",        # 숫자형, MySQL/MariaDB
    "' and sleep({d})-- ",       # 문자형, MySQL/MariaDB
]
# PostgreSQL 은 규칙 단계에서 빼 둔다: pg_sleep() 은 void 를 돌려줘서 "AND pg_sleep(N)" 은
# 실행 전에 타입 오류("argument of AND must be type boolean")로 끝나 지연이 생기지 않는다.
# PostgreSQL 대상의 시간 기반은 아래 LLM 루프가 담당한다 (TODO.md).


def fetch(ctx: Context, target: Target, value: str) -> tuple[int, str]:
    """파라미터에 value 를 넣어 보내고 (상태코드, 본문) 을 돌려준다."""
    resp = send(ctx, target.endpoint, {target.param.name: value})
    return resp.status_code, resp.text


class SQLInjection(Check):
    code = "SI"
    proof_kind = "response"
    unit = "param"

    def __init__(self, delays: tuple[float, float] = (3, 6)):
        super().__init__()
        self.delays = delays           # 시간 기반 블라인드용 지연값 (테스트는 작게)
        self.timeout = max(delays) + 12

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        # 원래 값이 비어 있으면 결과가 안 나오는 페이지가 많아서 1 을 쓴다 (예: DVWA sqli 의 id 칸은 빈 값)
        had_value = bool(target.param.sample_value)
        value = target.param.sample_value or "1"

        base = fetch(ctx, target, value)
        base2 = fetch(ctx, target, value)

        # ── 에러 기반 ──
        quoted = value + "'"
        status, text = fetch(ctx, target, quoted)
        errors = oracle.new_sql_errors(base[1], text)
        if errors:
            # 에러만으로는 '취약 확정'이 아니다 — 따옴표가 쿼리 파서에 닿았다는 신호일 뿐
            # (주입 가능성은 높지만, 실행/데이터 영향은 불리언·시간 차분으로 재현돼야 확정).
            return [self.finding(
                target,
                title=f"SQL 인젝션 신호 (에러 기반, {errors[0]})",
                evidence=(f"보낸 값: {quoted}\n원래 값({value}) 응답에는 없던 DB 에러 문구가 나타남 (상태 {status})\n"
                          f"(후보: 에러 노출만으로는 미확정 — 불리언/시간 차분 재현 또는 사람·모델 확인 필요)"),
                grade="signal",
            )]

        # ── 불리언 기반 ──
        for kind, (true_add, false_add) in oracle.BOOLEAN_PAIRS.items():
            t_value, f_value = value + true_add, value + false_add
            sent = [value, t_value, f_value]

            def clean(resp: tuple[int, str]) -> tuple[int, str]:
                return resp[0], oracle.strip_sent(resp[1], sent)

            b1, b2 = clean(base), clean(base2)
            t, f = clean(fetch(ctx, target, t_value)), clean(fetch(ctx, target, f_value))
            verdict = oracle.boolean_verdict(b1, b2, t, f)
            if not verdict:
                continue

            # 우연히 응답이 바뀐 것일 수 있으므로 참·거짓을 한 번씩 더 보내서 결과가 재현되는지 확인
            t_again, f_again = clean(fetch(ctx, target, t_value)), clean(fetch(ctx, target, f_value))
            if oracle.boolean_verdict(b1, b2, t_again, f_again):
                return [self.finding(
                    target,
                    title=f"SQL 인젝션 (불리언 기반, {'숫자형' if kind == 'number' else '문자형'})",
                    evidence=f"참 조건: {t_value}\n거짓 조건: {f_value}\n{verdict}",
                )]

        # ── 불리언 기반(절대) — 원래 값이 비어 있을 때만 ──
        # id=1 처럼 원래 값이 있으면 이미 실제로 뭔가와 매치되는 값이라 이 단계는 필요 없다.
        # 원래 값이 비어서 위에서 "1"을 지어낸 경우엔, 검색어 같은 칸이면 "1"이 보통 아무것도 매치
        # 안 해서 위 상대 조건(참·거짓을 "1" 뒤에 붙임)이 둘 다 "0건"이 되어 구별이 안 될 수 있다
        # — 그래서 원래 값에 기대지 않는 절대 조건(OR 로 강제 전체 매치, AND 로 강제 매치 없음)을
        # 따로 비교한다.
        if not had_value:
            for kind, (true_abs, false_abs) in oracle.ABSOLUTE_BOOLEAN_PAIRS.items():
                finding = self._try_absolute_boolean(ctx, target, kind, true_abs, false_abs)
                if finding:
                    return [finding]

        # ── 시간 기반 블라인드 (규칙 고정 접미사) ──
        for tpl in SQL_DELAY_TEMPLATES:
            finding = self._try_fixed_delay(ctx, target, value, tpl)
            if finding:
                return [finding]

        # ── 규칙(에러·불리언·고정 지연)이 다 막혔으면 LLM 시간 기반 블라인드 루프 ──
        # 판정은 결정적 시간 지연 오라클(CI 와 동일). LLM 은 따옴표·괄호·주석 문맥에 맞는
        # sleep 우회만 제안한다. 데이터 변경·읽기 구문은 허용 목록이 보내기 전에 버린다.
        return self._time_based_loop(ctx, target, value, base[1])

    def _try_absolute_boolean(self, ctx: Context, target: Target, kind: str,
                               true_abs: str, false_abs: str) -> Finding | None:
        """원래 값 없이, OR 로 강제 전체 매치 vs AND 로 강제 매치 없음을 2단계(1차+재확인)로 확인한다."""
        sent = [true_abs, false_abs]

        def clean(resp: tuple[int, str]) -> tuple[int, str]:
            return resp[0], oracle.strip_sent(resp[1], sent)

        t, f = clean(fetch(ctx, target, true_abs)), clean(fetch(ctx, target, false_abs))
        if not oracle.absolute_boolean_verdict(t, f):
            return None

        t_again, f_again = clean(fetch(ctx, target, true_abs)), clean(fetch(ctx, target, false_abs))
        verdict = oracle.absolute_boolean_verdict(t_again, f_again)
        if not verdict:
            return None
        return self.finding(
            target,
            title=f"SQL 인젝션 (불리언 기반, {'숫자형' if kind == 'number' else '문자형'}, 강제 매치)",
            evidence=f"참 조건(강제 전체 매치): {true_abs}\n거짓 조건(강제 매치 없음): {false_abs}\n{verdict}",
        )

    def _elapsed(self, ctx: Context, target: Target, value: str) -> float:
        start = time.monotonic()
        send(ctx, target.endpoint, {target.param.name: value}, timeout=self.timeout)
        return time.monotonic() - start

    def _probe_fixed(self, ctx: Context, target: Target, value: str, tpl: str) -> list[tuple[float, float]]:
        """원래 값 뒤에 고정 지연 접미사를 붙여 지연값마다 응답 시간을 잰다."""
        out = []
        for d in self.delays:
            suffix = fill_delay(tpl, d)
            # 원래 값은 앱이 준 값이라 그대로 두고, 우리가 붙이는 접미사만 허용 모양인지 확인
            if not llm_assist.sql_delay_value_safe(suffix):
                raise UnsafeRequest(f"SQL 지연 입력이 허용 모양이 아님: {suffix!r}")
            out.append((float(d), self._elapsed(ctx, target, value + suffix)))
        return out

    def _try_fixed_delay(self, ctx: Context, target: Target, value: str, tpl: str) -> Finding | None:
        """고정 템플릿 하나를 2단계(1차+재확인)로 확인한다. 못 잡으면 None.

        sleep() 은 매치된 행마다 돌아서, 검색 칸처럼 여러 행이 매치되면 지연이 행 수만큼 쌓여
        타임아웃이 날 수 있다. 그때는 '지연 비례'를 잴 수 없으니 이 템플릿만 판정 불가로 넘기고
        (점검 전체를 오류로 끝내지 않음) 다음 템플릿·LLM 단계가 이어서 돈다.
        """
        try:
            probes = self._probe_fixed(ctx, target, value, tpl)
            if not oracle.delay_confirmed(probes):
                return None
            confirm = self._probe_fixed(ctx, target, value, tpl)
            if not oracle.delay_confirmed(confirm):
                return None
        except httpx.TimeoutException:
            return None
        return self.finding(
            target,
            title="SQL 인젝션 (시간 기반 블라인드)",
            evidence=(f"지연 입력: 원래 값({value}) 뒤에 {tpl!r}  (제안: 규칙)\n"
                      f"지연 {self.delays[0]}초 요청 시 {probes[0][1]:.1f}초, "
                      f"{self.delays[1]}초 요청 시 {probes[1][1]:.1f}초 "
                      f"(재확인 {confirm[0][1]:.1f}→{confirm[1][1]:.1f}초, 요청할수록 느려짐)"),
            proof_kind="timing",
        )

    def _probe(self, ctx: Context, target: Target, tpl: str) -> list[tuple[float, float]]:
        out = []
        for d in self.delays:
            value = fill_delay(tpl, d)
            if not llm_assist.sql_delay_value_safe(value):   # 보내기 직전 마지막 관문
                raise UnsafeRequest(f"SQL 지연 입력이 허용 모양이 아님: {value!r}")
            out.append((float(d), self._elapsed(ctx, target, value)))
        return out

    def _attempt_time(self, ctx: Context, target: Target, tpl: str) -> "llm_assist.Attempt":
        """LLM 이 제안한 SQL 지연 템플릿 하나를 2단계(1차+재확인)로 확인한다."""
        try:
            probes = self._probe(ctx, target, tpl)
            if not oracle.delay_confirmed(probes):
                return llm_assist.Attempt(feedback="응답이 지연값에 비례해 늦어지지 않음 (주입 안 됨)")
            confirm = self._probe(ctx, target, tpl)
            if not oracle.delay_confirmed(confirm):
                return llm_assist.Attempt(feedback="재확인에서 지연이 재현되지 않음 (네트워크 노이즈)")
        except (UnsafeRequest, Exception) as e:
            return llm_assist.Attempt(feedback=f"보내지 못함: {e}")
        return llm_assist.Attempt(finding=self.finding(
            target,
            title="SQL 인젝션 (시간 기반 블라인드)",
            evidence=(f"지연 입력: {tpl}  (제안: LLM)\n"
                      f"지연 {self.delays[0]}초 요청 시 {probes[0][1]:.1f}초, "
                      f"{self.delays[1]}초 요청 시 {probes[1][1]:.1f}초 "
                      f"(재확인 {confirm[0][1]:.1f}→{confirm[1][1]:.1f}초, 요청할수록 느려짐)"),
            proof_kind="timing",
        ))

    def _time_based_loop(self, ctx: Context, target: Target, value: str, base_text: str) -> list[Finding]:
        campaign = llm_assist.Campaign(
            goal=("SQL 인젝션을 점검 중이다. 입력이 쿼리에 섞여 실행되면 지연 함수만큼 응답이 늦어진다."),
            rules=(
                "  - 오직 응답을 늦추는 용도로만. 지연은 sleep({d})·pg_sleep({d})·waitfor delay 만 쓴다.\n"
                "  - 데이터를 읽거나(select·union) 바꾸는(update·insert·drop) 구문, 세미콜론(;)은 절대 쓰지 마라.\n"
                "  - {d} 는 지연 초가 들어갈 자리다. 반드시 {d} 를 그대로 남겨라.\n"
                "  - 따옴표·괄호로 원래 값을 빠져나오고, 끝을 주석(-- 또는 #)으로 닫아라. "
                "예: \"' and sleep({d})-- \", \"1) or pg_sleep({d})-- \".\n"),
            is_safe=llm_assist.sql_delay_template_safe,
            attempt=lambda tpl: self._attempt_time(ctx, target, tpl),
        )
        ctx.family = "LLM 제안"
        try:
            finding = llm_assist.attack_loop(
                ctx, campaign, param=target.param.name, sample=value, blocked_resp=base_text)
        finally:
            ctx.family = "규칙"
        return [finding] if finding else []
