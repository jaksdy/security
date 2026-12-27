"""권한·흐름 로직 점검.

CC  쿠키 변조 (site 단위, needs=auth)
    로그인 상태의 쿠키 중 사용자 식별·권한 의미가 있어 보이는 것(userid=, role=, admin= …)을
    바꿔 인증된 페이지를 다시 요청하고, 응답이 달라지는지 본다. 세션 ID(불투명 난수)는 대상이 아니다.
    판정은 '응답이 달라졌다'까지만 → 권한 상승인지 사람이 확인(grade=signal).
    한계: 크롤러가 쿠키를 따로 수집하지 않아 '현재 가진 쿠키'만 본다(TODO.md).

PV  프로세스 검증 누락 (endpoint 단위, needs=auth)
    금액·수량 의미 파라미터(price·amount·qty …)는 음수·0·비현실적으로 큰 값을 실제로 넣어 보내고,
    '서버가 그 값을 그대로 받아들여 처리한 것처럼 보이는가' 를 AI 가 판정한다(응답만으로는 코드가
    승인/거부를 못 가리므로 — AC·CF 와 같은 네 관문 패턴). 단계(step) 의미 파라미터·단계형 URL은
    "앞 단계를 건너뛰어도 되는 흐름인가" 자체가 앱마다 달라 안전하게 일반화해 보낼 수 없어, 여전히
    후보만 제시한다(grade=signal, 수동 확인).

CC 는 쿠키를 바꾸므로 점검 끝에 원래 쿠키로 되돌린다.
PV 의 능동 확인은 POST 폼이면 scope 의 submit_forms: true 일 때만(send() 의 기본 안전 규칙).
"""

from .. import ai_judge, oracle
from ..base import Check, Context, Finding, Target
from ..engine import host_of
from ..request import UnsafeRequest, send


class CookieTampering(Check):
    code = "CC"
    proof_kind = "response"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        if ctx.session is None or not ctx.session.landing_url:
            return []
        if host_of(ctx.session.landing_url) != target.host:
            return []

        snapshot = ctx.client.cookie_snapshot()
        findings: list[Finding] = []
        try:
            base = ctx.client.get(ctx.session.landing_url)
            base_pair = (base.status_code, base.text)
            for name, value in list(ctx.client.cookie_dict().items()):
                for tampered in oracle.tamper_values(name, value):
                    ctx.client.set_cookie(name, tampered, ctx.session.landing_url)
                    probed = ctx.client.get(ctx.session.landing_url)
                    ctx.client.restore_cookies(snapshot)      # 다음 시도 전에 원래대로
                    if oracle.response_changed(base_pair, (probed.status_code, probed.text)):
                        finding = self.finding(
                            target, title=f"쿠키 변조로 응답이 달라짐 — {name}", grade="signal",
                            evidence=(f"쿠키 {name} 을(를) '{value}' → '{tampered}' 로 바꿔 요청하니 "
                                      "인증된 페이지 응답이 달라짐 (권한 상승 가능성 — 사람이 확인)"),
                            url=ctx.session.landing_url,
                        )
                        # 규칙은 '달라졌다' 까지만 안다. '권한이 올라간 것인지, 그냥 로그아웃·오류라 달라진
                        # 것인지'는 의미 판단 → AI 판정(가능하면)
                        if ai_judge.usable(ctx.provider):
                            self._ai_judge(ctx, finding, name, tampered, base.text, probed.text, snapshot)
                        findings.append(finding)
                        break   # 이 쿠키는 한 번만 보고
        finally:
            ctx.client.restore_cookies(snapshot)
        return findings

    def _ai_judge(self, ctx: Context, finding: Finding, name: str, tampered: str,
                  base_text: str, probed_text: str, snapshot) -> None:
        """두 응답(원래 쿠키·변조한 쿠키)을 자료로, '권한이 실제로 올라갔는가'를 LLM 이 판정한다."""
        exhibits = [
            ai_judge.Exhibit("R1", "원래 쿠키로 받은 응답", ai_judge.visible_text(base_text)),
            ai_judge.Exhibit("R2", f"쿠키 {name} 을 변조해 같은 주소를 다시 받은 응답", ai_judge.visible_text(probed_text)),
        ]
        question = (
            f"쿠키 {name} 을 변조해 받은 R2 가, R1(정상 상태)보다 권한이 더 높아져서 생긴 변화인가? "
            "다른 사용자·관리자 전용 데이터나 기능이 R2 에 새로 보이면 vulnerable. "
            "로그아웃됐거나 오류 페이지로 바뀌었을 뿐이면, 또는 둘 다 같은 권한으로 보이는 평범한 "
            "변화면 not_vulnerable 이다.")

        def reproduce() -> dict[str, str]:
            ctx.client.set_cookie(name, tampered, ctx.session.landing_url)
            again = ctx.client.get(ctx.session.landing_url)
            ctx.client.restore_cookies(snapshot)
            return {"R2": ai_judge.visible_text(again.text)}

        record = ai_judge.judge(ctx.provider, question, exhibits, ai_judge.model_label(ctx.provider),
                                k=ctx.ai_votes, reproduce=reproduce)
        ai_judge.apply(finding, record, f"쿠키 변조로 권한 상승 — {name}")


class ProcessValidation(Check):
    code = "PV"
    proof_kind = "response"
    unit = "endpoint"

    def applies(self, target: Target) -> bool:
        ep = target.endpoint
        return bool(oracle.process_candidates(ep.url, [p.name for p in ep.params]))

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        ep = target.endpoint
        names = [p.name for p in ep.params]
        reasons = oracle.process_candidates(ep.url, names)
        if not reasons:
            return []

        findings: list[Finding] = []
        probed: set[str] = set()
        for p in ep.params:
            if not oracle.PV_VALUE_PARAM.search(p.name):
                continue
            f = self._probe_value(ctx, target, ep, p)
            if f is not None:
                findings.append(f)
                probed.add(p.name)     # 실제로 능동 확인이 됐을 때만 '수동 확인' 중복 안내를 뺀다

        # 능동으로 못 건드린(단계류) 또는 보낼 수 없었던(POST 막힘 등) 후보는 수동 확인으로 남긴다
        remaining = [r for r in reasons if not any(f"'{n}'" in r for n in probed)]
        if remaining:
            findings.append(self.finding(
                target, title="프로세스 검증 누락 가능 (수동 확인 대상)", grade="signal",
                evidence="다음을 사람이 확인:\n- " + "\n- ".join(remaining),
            ))
        return findings

    def _probe_value(self, ctx: Context, target: Target, ep, param) -> Finding | None:
        """금액·수량 파라미터에 명백히 비정상적인 값을 실제로 넣어 보낸다.

        판정은 못 한다(승인/거부를 응답만으로 코드가 못 가림) — AI 가 판정하거나, provider 가
        없으면 '수동 확인' 신호로만 남는다. POST 폼이 막혀 있으면(submit_forms: false) None.
        """
        try:
            base = send(ctx, ep, {})
        except UnsafeRequest:
            return None
        probes = []
        for tampered in oracle.tamper_process_value():
            try:
                resp = send(ctx, ep, {param.name: tampered})
            except Exception:
                continue
            probes.append((tampered, resp.text))
        if not probes:
            return None
        finding = self.finding(
            target, title=f"프로세스 검증 누락 가능 — {param.name} 값 변조", grade="signal", url=ep.url,
            evidence=(f"{param.name} 에 {', '.join(repr(t) for t, _ in probes)} 를 각각 넣어 "
                      f"{ep.method} {ep.url} 요청. 서버가 재검증하는지는 응답만으로 단정 못 함 (확인 필요)"),
        )
        if ai_judge.usable(ctx.provider):
            self._ai_judge(ctx, finding, ep, param, base.text, probes)
        return finding

    def _ai_judge(self, ctx: Context, finding: Finding, ep, param, base_text: str,
                  probes: list[tuple[str, str]]) -> None:
        """원래 값·변조한 값들의 응답을 자료로, '변조가 그대로 처리됐는가' 를 LLM 이 판정한다."""
        exhibits = [ai_judge.Exhibit("R1", "원래 값으로 보낸 요청의 응답", ai_judge.visible_text(base_text))]
        for i, (tampered, text) in enumerate(probes, start=2):
            exhibits.append(ai_judge.Exhibit(f"R{i}", f"{param.name} 을 {tampered!r} 로 바꿔 보낸 요청의 응답",
                                             ai_judge.visible_text(text)))
        question = (
            f"R2 이후는 '{param.name}'(금액·수량으로 보이는 파라미터)에 음수·0·비현실적으로 큰 값을 넣어 "
            "보낸 요청의 응답이다. 그중 하나라도 서버가 그 값을 그대로 받아들여 처리(주문 확정·결제 진행·"
            "승인 등)한 것처럼 보이는가? 전부 거부·오류·검증 실패로 보이면 not_vulnerable 이다.")

        def reproduce() -> dict[str, str]:
            fresh = {}
            for i, (tampered, _) in enumerate(probes, start=2):
                try:
                    fresh[f"R{i}"] = ai_judge.visible_text(send(ctx, ep, {param.name: tampered}).text)
                except Exception:
                    pass
            return fresh

        record = ai_judge.judge(ctx.provider, question, exhibits, ai_judge.model_label(ctx.provider),
                                k=ctx.ai_votes, reproduce=reproduce)
        ai_judge.apply(finding, record, f"프로세스 검증 누락 — {param.name} 변조가 그대로 처리됨")
