"""접근 제어 우회 점검 (AC — IDOR·인증 우회). needs: auth + second_account.

식별자(id·email) 파라미터가 있는 GET 요청을, 계정 A(로그인)로 받은 뒤
같은 요청을 ① 세션 없이 ② 계정 B 세션으로 다시 보내 응답을 비교한다.

  ① 세션 없이도 같은 내용 → 인증 우회/강제 브라우징 (IA) — 결정적, proven
  ② 로그인은 필요하지만 B 로도 A 의 내용 접근 → IDOR 의심 (IN) — signal
     (그 내용이 '정말 남의 것'인지까지는 코드로 못 가린다. 카탈로그상 AC 는 llm_assist)
  ③ A 자신의 세션은 그대로 두고 id 값만 바꿔 재전송 → IDOR 의심 (IN) — signal
     숫자 id 는 이웃 값(±1)을 안전하게 추측할 수 있다. 이메일·UUID 등 문자열 식별자는 추측할
     수 없으므로, scope.yaml 의 second_account.identifiers 에 '계정 B 본인의 진짜 값' 을
     미리 적어 둔 경우에만 그 값으로 시도한다 (username/password 처럼 사용자가 이미 아는 값).

안전·범위
  - GET 만 재전송한다 (POST 상태 변경·파괴 방지). POST id 폼은 건드리지 않는다.
  - 쿠키를 A↔없음↔B 로 바꿔 끼우되, 끝나면 반드시 A 쿠키로 되돌린다.
  - 문자열 식별자 값은 추측하지 않는다 — 미리 설정된 값이 없으면 그 파라미터는 건너뛴다.
  - 모든 요청은 ScopedClient 를 거쳐 스코프·속도 제한을 받는다.
"""

from .. import ai_judge, oracle
from ..base import Check, Context, Finding, Target
from ..request import send


class AccessControl(Check):
    code = "AC"
    proof_kind = "response"
    unit = "param"

    def applies(self, target: Target) -> bool:
        # GET 요청의 식별자 파라미터만. (분류기가 id/email 로 보고 AC 를 붙인 파라미터)
        return target.endpoint is not None and target.endpoint.method == "GET"

    def _get_with_cookies(self, ctx: Context, url: str, params: dict, cookies):
        """지정한 쿠키로 GET 한 뒤 원래 쿠키로 되돌린다."""
        saved = ctx.client.cookie_snapshot()
        try:
            if cookies is None:
                ctx.client.clear_cookies()
            else:
                ctx.client.restore_cookies(cookies)
            return ctx.client.get(url, params=params)
        finally:
            ctx.client.restore_cookies(saved)

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        if ctx.session is None:
            return []
        ep = target.endpoint
        # 폼이 그대로 제출될 때의 값들 (버튼 + 파라미터 기본값)
        params = dict(ep.buttons)
        params.update({p.name: p.sample_value for p in ep.params})

        # 계정 A(정상 로그인)로 — send 가 세션 끊기면 재로그인까지 처리
        respA = send(ctx, ep, {})
        a = (respA.status_code, respA.text)

        resp_no = self._get_with_cookies(ctx, ep.url, params, cookies=None)
        requires_auth = ctx.session.looks_like_login(resp_no)
        no_session = (resp_no.status_code, resp_no.text)

        b = None
        resp_b = None
        if ctx.account_b_cookies is not None:
            resp_b = self._get_with_cookies(ctx, ep.url, params, cookies=ctx.account_b_cookies)
            b = (resp_b.status_code, resp_b.text)

        findings: list[Finding] = []
        verdict = oracle.access_control_verdict(a, no_session, b, requires_auth)
        if verdict is not None:
            kind, reason = verdict
            if kind == "IA":
                # 로그인 없이 접근 = 코드로 바로 증명되는 것 (의미 판단이 필요 없음)
                findings.append(self.finding(
                    target, title="인증 우회 — 로그인 없이 접근 가능",
                    evidence=f"{ep.url} (파라미터 {target.param.name}={target.param.sample_value}) — {reason}",
                    url=ep.url,
                ))
            else:
                # IDOR 의심: 규칙은 '응답이 같다'까지만. 'B 가 A 본인 데이터를 봤는가'는 의미 판단 → AI 판정(가능하면)
                finding = self.finding(
                    target, title="접근 제어 미흡 — IDOR 의심", grade="signal",
                    evidence=(f"{ep.url} (식별자 {target.param.name}={target.param.sample_value}) — {reason}. "
                              "응답 내용이 실제로 다른 사용자의 것인지 확인 필요"),
                    url=ep.url,
                )
                if resp_b is not None and ai_judge.usable(ctx.provider):
                    self._ai_judge(ctx, finding, ep, params, respA, resp_b, resp_no)
                findings.append(finding)

        id_finding = self._try_id_tamper(ctx, target, ep, respA)
        if id_finding is not None:
            findings.append(id_finding)
        return findings

    def _try_id_tamper(self, ctx: Context, target: Target, ep, respA) -> Finding | None:
        """A 자신의 세션은 그대로 두고, id 값만 바꿔 다시 보내 본다 (세션 교체 없음).

        후보 두 종류:
          - 숫자 id  : 이웃 값(±1) — 안전하게 추측할 수 있음
          - 그 외(이메일·UUID 등 문자열 식별자) : 추측은 불가능하므로, scope.yaml 에
            second_account.identifiers 로 미리 적어 둔 '계정 B 본인의 진짜 값' 이 있을 때만 시도
            (추측이 아니라 username/password 처럼 사용자가 이미 아는 값을 쓰는 것)
        A 본인 응답과 뚜렷이 다른, 그럴듯한(에러·빈 화면이 아닌) 응답이 오면 — 내 세션으로
        남의 데이터에 접근된 것일 수 있다는 신호. '진짜 남의 것'인지는 사람/AI 판정에 맡긴다.
        """
        a = (respA.status_code, respA.text)
        candidates = oracle.id_tamper_candidates(target.param.sample_value)
        known = ctx.account_b_identifiers.get(target.param.name)
        if known and known != target.param.sample_value and known not in candidates:
            candidates = [known] + candidates
        for candidate in candidates:
            resp_t = send(ctx, ep, {target.param.name: candidate})
            reason = oracle.id_tamper_verdict(a, (resp_t.status_code, resp_t.text))
            if reason is None:
                continue
            is_known_b = candidate == known
            title = ("접근 제어 미흡 — IDOR 의심 (문자열 식별자 변조)" if is_known_b else
                     "접근 제어 미흡 — IDOR 의심 (id 값 변조)")
            how = "계정 B 본인의 식별자 값으로 바꿈" if is_known_b else "이웃 값으로 바꿈"
            finding = self.finding(
                target, title=title, grade="signal",
                evidence=(f"{ep.url} (식별자 {target.param.name}={target.param.sample_value} → {candidate}, {how}) — "
                          f"{reason}. 응답 내용이 실제로 다른 사용자의 것인지 확인 필요"),
                url=ep.url,
            )
            if ai_judge.usable(ctx.provider):
                self._ai_judge_id_tamper(ctx, finding, ep, target.param.name, candidate, respA, resp_t,
                                          known_as_b=is_known_b)
            return finding
        return None

    def _ai_judge_id_tamper(self, ctx: Context, finding: Finding, ep, param_name: str, candidate: str,
                             respA, resp_t, known_as_b: bool = False) -> None:
        """두 응답(원래 id·바꾼 id, 둘 다 A 세션)으로, '바꾼 id 응답이 A 본인이 아닌 남의 데이터인가'를 판정.

        known_as_b=True 면 candidate 가 추측이 아니라 '계정 B 본인의 진짜 식별자 값'(scope.yaml
        second_account.identifiers)이라는 뜻 — 질문도 B 를 직접 지목해 더 구체적으로 묻는다.
        """
        name_a = ctx.account_names.get("A", "계정 A")
        name_b = ctx.account_names.get("B", "계정 B")
        exhibits = [
            ai_judge.Exhibit("R1", f"계정 {name_a} 본인 세션으로, 원래 id 로 받은 응답", ai_judge.visible_text(respA.text)),
            ai_judge.Exhibit("R2", f"같은 계정 {name_a} 세션으로, {param_name} 값만 {candidate} 로 바꿔 받은 응답",
                              ai_judge.visible_text(resp_t.text)),
        ]
        if known_as_b:
            question = (f"R2 는 계정 {name_a} 본인 세션을 그대로 쓰되, {param_name} 값만 계정 {name_b} 본인의 "
                        f"식별자 값으로 바꿔 받은 응답이다. R2 가 계정 {name_b} 본인의 개인 정보"
                        "(이름·주소·연락처·주문·결제·메시지 등)를 보여주는가? 오류·빈 결과·'없음' 안내·"
                        f"{name_a} 본인 데이터와 같은 내용이면 not_vulnerable 이다.")
        else:
            question = (f"R2 는 계정 {name_a} 본인 세션을 그대로 쓰되 식별자 값만 바꿔 받은 응답이다. "
                        "R2 가 R1 과 다른 사용자/다른 사람의 개인 정보(이름·주소·연락처·주문·결제·메시지 등)를 "
                        f"보여주는가? 오류·빈 결과·'없음' 안내·{name_a} 본인 데이터와 같은 내용이면 not_vulnerable 이다.")

        def reproduce() -> dict[str, str]:
            again = send(ctx, ep, {param_name: candidate})
            return {"R2": ai_judge.visible_text(again.text)}

        record = ai_judge.judge(ctx.provider, question, exhibits, ai_judge.model_label(ctx.provider),
                                k=ctx.ai_votes, reproduce=reproduce)
        ai_judge.apply(finding, record, "접근 제어 우회 — id 값 변조로 다른 계정의 개인 데이터 노출 (IDOR)")

    def _ai_judge(self, ctx: Context, finding: Finding, ep, params, respA, resp_b, resp_no) -> None:
        """세 응답(A·B·세션 없음)을 자료로, 'B 가 A 본인 데이터를 봤는가'를 LLM 이 판정하게 한다.

        네 관문(근거 인용·다수결·반박·재현)을 통과하면 ai_judged, 아니면 signal 그대로 + 참고 의견.
        """
        name_a = ctx.account_names.get("A", "계정 A")
        name_b = ctx.account_names.get("B", "계정 B")
        exhibits = [
            ai_judge.Exhibit("R1", f"계정 A({name_a}) 세션으로 받은 응답", ai_judge.visible_text(respA.text)),
            ai_judge.Exhibit("R2", f"계정 B({name_b}) 세션으로 같은 주소를 요청해 받은 응답", ai_judge.visible_text(resp_b.text)),
            ai_judge.Exhibit("R3", "로그인 없이 같은 주소를 요청한 응답", ai_judge.visible_text(resp_no.text)),
        ]
        question = (f"계정 B({name_b})가 R2 에서 계정 A({name_a}) 본인만 봐야 하는 데이터"
                    "(이름·주소·연락처·주문·결제·메시지 등 A 소유의 개인 정보)를 볼 수 있었는가? "
                    "모든 사용자에게 공개된 내용(상품 목록·공지 등)이거나 B 본인의 데이터라면 not_vulnerable 이다.")

        def reproduce() -> dict[str, str]:
            again = self._get_with_cookies(ctx, ep.url, params, cookies=ctx.account_b_cookies)
            return {"R2": ai_judge.visible_text(again.text)}

        record = ai_judge.judge(ctx.provider, question, exhibits, ai_judge.model_label(ctx.provider),
                                k=ctx.ai_votes, reproduce=reproduce)
        ai_judge.apply(finding, record, "접근 제어 우회 — 다른 계정의 개인 데이터 노출 (IDOR)")
