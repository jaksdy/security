"""코드/명령 인젝션 점검 (CI). 탐지만 — 시스템을 바꾸는 입력은 쓰지 않는다.

두 방식
  1) 템플릿 인젝션(SSTI): 산술식을 넣어 서버가 '계산'하면 그 값이 나오고, 안 하면 식이 그대로 나온다.
                         매번 다른 두 수를 써서 우연히 같은 숫자가 있는 경우를 피한다.
  2) 시간 지연          : 응답을 잠깐 늦추는 입력이 실제 응답 시간을 늘리는지 본다.
                         서로 다른 지연값으로 재확인해 네트워크 순간 지연을 걸러낸다.
                         리눅스 sleep, 윈도우(cmd.exe) ping -n 127.0.0.1 둘 다 시도(대상 OS 는
                         모르니 둘 다 시도 — ping 은 1초 단위라 지연값이 정수가 아니면 건너뜀).

데이터를 읽거나 바꾸는 명령은 쓰지 않는다. SSI/XPath/LDAP 에러 기반은 아직 없음(TODO.md).
"""

import secrets
import time

from .. import llm_assist, oracle
from ..base import Check, Context, Finding, Target
from ..request import UnsafeRequest, send
from ..llm_assist import (
    fill_delay, payload_safe_for_delay, template_safe_for_delay, windows_payload_safe_for_delay,
)

# 산술식을 감싸는 템플릿 문법 (엔진별). {a}·{b} 자리에 매번 다른 수가 들어간다.
SSTI_WRAPPERS = ["{{{{{a}*{b}}}}}", "${{{a}*{b}}}", "#{{{a}*{b}}}", "<%= {a}*{b} %>"]

# 응답을 늦추는 입력. {d} 자리에 지연 초가 들어간다.
# 반드시 '스스로 끝나는' 명령만 쓴다. (예: ping -n 은 리눅스에서 횟수 제한이 없어 무한 실행되므로 쓰지 않음)
# 구분자별로 원래 명령 뒤에 sleep 을 '순차 실행'시킨다. 파이프(|)는 동시 실행이라 지연이 안 더해져 제외.
DELAY_TEMPLATES = [
    "; sleep {d}",       # 앞 명령을 끝내고 실행
    "&& sleep {d}",      # 앞 명령이 성공하면 실행
    "$(sleep {d})",      # 명령 치환
    "'; sleep {d} #",    # 작은따옴표 안에 들어간 경우 빠져나오기 (# 로 뒤를 주석 처리)
    '"; sleep {d} #',    # 큰따옴표 안에 들어간 경우
]

# 윈도우(cmd.exe)엔 기본 sleep 이 없다. ping 은 기본 4번만 보내고 끝나(리눅스 ping 과 달리 -c 없이도
# 안전하게 끝남) 지연 용도로 쓸 수 있다 — 대상은 127.0.0.1 로 고정(다른 주소면 실제 네트워크로 나감).
WINDOWS_DELAY_TEMPLATES = [
    "& ping -n {d} 127.0.0.1",       # 앞 명령과 무관하게 실행
    "&& ping -n {d} 127.0.0.1",      # 앞 명령이 성공하면 실행
    "'& ping -n {d} 127.0.0.1",      # 작은따옴표 안에 들어간 경우 빠져나오기
    '"& ping -n {d} 127.0.0.1',      # 큰따옴표 안에 들어간 경우
]


class CommandInjection(Check):
    code = "CI"
    proof_kind = "timing"
    unit = "param"

    def __init__(self, delays: tuple[float, float] = (3, 6)):
        super().__init__()
        self.delays = delays  # 시험용으로 짧게 바꿀 수 있게 (테스트는 작은 값)
        # 지연 요청은 일부러 느리므로 기본 10초로는 타임아웃이 난다.
        # 큰 지연값 + 기준 응답이 느릴 때를 감안한 여유(12초)를 더해 이 점검만 넉넉히 기다린다.
        self.timeout = max(delays) + 12

    def _elapsed(self, ctx: Context, target: Target, value: str) -> tuple[str, float]:
        """보내고 (응답 본문, 걸린 시간 초) 을 돌려준다.

        속도 제한 대기도 포함되지만, 기준·지연 요청에 똑같이 들어가므로 비교에는 영향이 적다.
        """
        start = time.monotonic()
        resp = send(ctx, target.endpoint, {target.param.name: value}, timeout=self.timeout)
        return resp.text, time.monotonic() - start

    def _probe_delays(self, ctx: Context, target: Target, tpl: str,
                       safe_fn=payload_safe_for_delay) -> list[tuple[float, float]]:
        """한 지연 형식으로 지연값마다 (요청 지연, 실제 응답시간) 을 잰다.

        safe_fn: 보내기 직전 마지막 관문 — 기본은 sleep(리눅스), 윈도우 ping 템플릿은
        windows_payload_safe_for_delay 를 넘겨 받는다.
        """
        out = []
        for d in self.delays:  # 작은 지연 -> 큰 지연
            value = fill_delay(tpl, d)
            # 보내기 직전 마지막 관문: 규칙 템플릿이든 LLM 제안이든 허용 모양이 아니면 보내지 않는다
            if not safe_fn(value):
                raise UnsafeRequest(f"지연 입력이 허용 모양이 아님: {value!r}")
            out.append((float(d), self._elapsed(ctx, target, value)[1]))
        return out

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        # 원래 값 그대로 (빈 칸이면 빈 값). "1" 같은 값을 넣으면 ping 1 처럼 느린 명령이 돌 수 있어 피한다.
        value = target.param.sample_value
        base_text, _ = self._elapsed(ctx, target, value)

        # ── 1) 템플릿 인젝션 ──
        a, b = secrets.randbelow(90) + 10, secrets.randbelow(90) + 10  # 두 자리 수 두 개
        for wrapper in SSTI_WRAPPERS:
            expr = f"{a}*{b}"
            payload = wrapper.format(a=a, b=b)
            text, _ = self._elapsed(ctx, target, payload)
            if oracle.ssti_product(base_text, text, a * b, expr):
                return [self.finding(
                    target,
                    title="템플릿 인젝션 (SSTI)",
                    evidence=f"보낸 값: {payload}\n서버가 식을 계산해 {a}*{b}={a * b} 가 응답에 나타남 (식 그대로는 아님)",
                    proof_kind="content",  # 계산 결과가 나옴 (시간 지연이 아님)
                )]

        # ── 2) 시간 지연 ──
        # 지연값만 바꾼 두 요청의 '시간 차이'로 본다 (기준 명령 비용은 상쇄).
        # 한 번 걸리면 한 번 더 재서 우연한 네트워크 지연을 걸러낸다.
        for tpl in DELAY_TEMPLATES:
            finding = self._try_delay(ctx, target, tpl, by="규칙")
            if finding:
                return [finding]

        # 윈도우(cmd.exe) 대상일 수도 있으니 ping 기반 지연도 시도한다. ping 은 1초 단위라 지연값이
        # 정수가 아니면(예: 테스트용 0.4초) 허용 모양이 아니라 보내지 않는다 — 그런 경우는 조용히
        # 건너뛴다(리눅스 sleep 단계는 그대로 동작했으니 못 써 본 건 윈도우 쪽뿐).
        for tpl in WINDOWS_DELAY_TEMPLATES:
            try:
                finding = self._try_delay(ctx, target, tpl, by="규칙(윈도우)", safe_fn=windows_payload_safe_for_delay)
            except UnsafeRequest:
                continue
            if finding:
                return [finding]

        # ── 3) 규칙이 다 막혔으면 LLM 공격 루프 (여러 회차, 실패 되먹임) ──
        # 판정은 그대로 시간 지연 오라클(결정적). LLM 은 '무엇을 시도할지'만 제안한다.
        # 허용 모양(sleep 만)을 벗어난 제안은 보내기 전에 버려진다.
        campaign = llm_assist.Campaign(
            goal=("명령 인젝션(시간 지연 방식)을 점검 중이다. 입력이 OS 명령에 섞여 실행되면 "
                  "`sleep` 만큼 응답이 늦어진다."),
            rules=(
                "  - 오직 응답을 늦추는 용도로만. 지연 명령은 반드시 `sleep N` 형태만 쓴다.\n"
                "  - 파일을 읽거나·쓰거나·지우거나, 네트워크로 내보내는 명령은 절대 쓰지 마라.\n"
                "  - {d} 는 지연 초가 들어갈 자리다. 반드시 {d} 를 그대로 남겨라 (예: \"; sleep {d}\").\n"
                "  - 허용 모양: [숫자·점(원래 값)] + [따옴표 ; & ` $( ) %0a 공백] + sleep + "
                "[공백·${IFS}·%09] + {d} + [닫는 기호·#]. 이 모양을 벗어나면 버려진다.\n"
                "  - 힌트: 필터는 보통 '구분자+공백'처럼 여러 글자로 된 조합을 통째로 지우는 경우가 많다. "
                "구분자 하나만 쓰거나 공백을 다른 자리로 옮긴 최소 변형도 함께 제안하라 "
                "(예: 구분자 뒤에 공백을 넣은 것과 안 넣은 것을 각각).\n"),
            is_safe=lambda tpl: (template_safe_for_delay(tpl)
                                 and payload_safe_for_delay(fill_delay(tpl, 5))),
            attempt=lambda tpl: self._attempt_delay(ctx, target, tpl),
        )
        ctx.family = "LLM 제안"  # 시도 기록에 'LLM 이 제안한 입력' 으로 남긴다
        try:
            # 기본보다 넓게: 회차·후보·요청 예산을 키워 '필터가 지우는 조합' 을 더 많이 시도해 보게 한다
            # (실측: DVWA high 는 허용 모양 안의 최소 변형 하나만 통하는데, 기본 예산으론 그 하나를 못 골랐다)
            finding = llm_assist.attack_loop(
                ctx, campaign, param=target.param.name, sample=value,
                blocked_resp=base_text, tried=list(DELAY_TEMPLATES),
                max_rounds=5, max_candidates=6, request_budget=24)
        finally:
            ctx.family = "규칙"
        return [finding] if finding else []

    def _attempt_delay(self, ctx: Context, target: Target, tpl: str) -> "llm_assist.Attempt":
        """LLM 이 제안한 지연 템플릿 하나를 시간 지연 오라클로 확인한다 (공격 루프용)."""
        try:
            finding = self._try_delay(ctx, target, tpl, by="LLM 제안")
        except (UnsafeRequest, Exception) as e:  # 허용 모양이 아니거나 전송 실패
            return llm_assist.Attempt(feedback=f"보내지 못함: {e}")
        if finding:
            return llm_assist.Attempt(finding=finding)
        return llm_assist.Attempt(feedback="응답이 지연값에 비례해 늦어지지 않음 (명령이 실행되지 않은 듯)")

    def _try_delay(self, ctx: Context, target: Target, tpl: str, by: str,
                    safe_fn=payload_safe_for_delay) -> Finding | None:
        """한 지연 템플릿을 2단계(1차+재확인)로 확인하고, 걸리면 Finding 을 돌려준다."""
        probes = self._probe_delays(ctx, target, tpl, safe_fn)
        if not oracle.delay_confirmed(probes):
            return None
        confirm = self._probe_delays(ctx, target, tpl, safe_fn)
        if not oracle.delay_confirmed(confirm):
            return None
        return self.finding(
            target,
            title="명령 인젝션 (시간 지연)",
            evidence=(
                f"지연 입력 형식: {tpl}  (제안: {by})\n"
                f"지연 {self.delays[0]}초 요청 시 {probes[0][1]:.1f}초, "
                f"{self.delays[1]}초 요청 시 {probes[1][1]:.1f}초 "
                f"(재확인 {confirm[0][1]:.1f}→{confirm[1][1]:.1f}초, 요청할수록 느려짐)"
            ),
        )
