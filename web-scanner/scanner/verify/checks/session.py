"""세션·요청 위조 점검.

IS  불충분한 세션 관리 (site 단위, needs=auth)
    - 세션 ID 예측 가능성: 깨끗한 쿠키로 여러 번 로그인해 받은 세션 ID 를 모아 약한지 본다
    - 세션 고정(fixation): 로그인 전후로 세션 ID 가 바뀌지 않으면 취약
    - 로그아웃 후 재사용: 로그아웃한 뒤 이전 세션 쿠키로 다시 인증 상태가 되는지 (logout_url 설정 시)
    - JWT: 쿠키에 든 JWT 의 alg=none·만료 없음·약한 비밀키 (토큰만 보고 로컬 계산)

CF  CSRF (endpoint 단위, needs=auth)
    판정은 '파괴 금지' 원칙을 지킨다:
    - 상태 변경 요청에 CSRF 토큰이 아예 없으면 → 구조적 약점(signal) — 공격 가능 여부는 5단계에서 확인
    - 토큰이 있는데 폼에 비밀번호 칸이 있으면(비밀번호 변경 등) → 실제로 토큰을 빼서 보내면
      비밀번호가 바뀔 수 있으므로 능동 확인을 하지 않는다. SameSite 상태만 후보로 보고
    - 토큰이 있고 폼이 무해하면(비밀번호 칸 없음) → 토큰을 빼거나 바꿔도 같은 응답인지 능동 확인

IS 는 쿠키(세션)를 바꾸므로 점검 끝에 반드시 다시 로그인해 원래 상태로 되돌린다.
"""

from .. import ai_judge, oracle
from ..base import Check, Context, Finding, Target
from ..engine import host_of
from ..request import send

FRESH_LOGINS = 3          # 세션 ID 를 모을 깨끗한 로그인 횟수


class SessionManagement(Check):
    code = "IS"
    proof_kind = "observed"
    unit = "site"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        if ctx.session is None:
            return []
        snapshot = ctx.client.cookie_snapshot()
        findings: list[Finding] = []
        try:
            findings += self._session_id_checks(ctx, target)
            findings += self._jwt_checks(ctx, target)
            findings += self._logout_reuse(ctx, target)
        finally:
            # 점검 과정에서 로그아웃·재로그인으로 쿠키가 바뀌었으니, 뒤 점검들을 위해
            # 반드시 유효한 로그인 상태로 되돌린다. 복원만으로는 로그아웃된 세션일 수 있어 재로그인.
            try:
                ctx.client.clear_cookies()   # 로그인 상태면 login.php 가 리다이렉트되어 폼을 못 찾으므로 먼저 비운다
                ctx.session.login()
            except Exception:
                ctx.client.restore_cookies(snapshot)
        return findings

    def _session_id_checks(self, ctx: Context, target: Target) -> list[Finding]:
        ids, fixation = [], False
        for _ in range(FRESH_LOGINS):
            before, after = ctx.session.fresh_login_ids()
            if after:
                ids.append(after)
            if before and after and before == after:
                fixation = True

        findings = []
        reason = oracle.weak_session_ids(ids)
        if reason:
            findings.append(self.finding(
                target, title="세션 ID 예측 가능", url=target.host,
                evidence=f"{len(ids)}번 로그인해 받은 세션 ID 분석: {reason}",
            ))
        if fixation:
            findings.append(self.finding(
                target, title="세션 고정 (로그인해도 세션 ID 가 바뀌지 않음)", url=target.host,
                evidence="로그인 전후 세션 ID 가 동일 — 공격자가 미리 심은 세션 ID 가 인증 후에도 유효",
            ))
        return findings

    def _jwt_checks(self, ctx: Context, target: Target) -> list[Finding]:
        # 현재 쿠키 값 + 크롤링 때 본 Set-Cookie 값에서 JWT 모양을 찾는다
        values = set(ctx.client.cookie_dict().values())
        for o in ctx.observed:
            if host_of(o.url) == target.host:
                for raw in o.set_cookies:
                    name, _ = oracle.parse_set_cookie(raw)
                    values.add(raw.split(";", 1)[0].split("=", 1)[-1])
        findings = []
        for value in values:
            issues = oracle.jwt_issues(value)
            if issues:
                findings.append(self.finding(
                    target, title=f"취약한 JWT — {', '.join(issues)}", url=target.host,
                    evidence=f"쿠키의 JWT 에서 {', '.join(issues)} 확인 (서버 요청 없이 토큰만 분석)",
                ))
        return findings

    def _logout_reuse(self, ctx: Context, target: Target) -> list[Finding]:
        if not ctx.session.auth.logout_url:
            return []
        ctx.client.clear_cookies()
        ctx.session.login()                      # 깨끗한 로그인 상태 확보
        saved = ctx.client.cookie_snapshot()      # 로그아웃 전 세션 쿠키 보관
        if not ctx.session.is_authenticated():
            return []                             # 로그인 확인이 안 되면 이 점검은 생략
        ctx.session.logout()
        ctx.client.restore_cookies(saved)         # 로그아웃 전 쿠키로 되돌려 재사용 시도
        if ctx.session.is_authenticated():
            return [self.finding(
                target, title="로그아웃 후 세션 재사용 가능", url=target.host,
                evidence="로그아웃한 뒤에도 이전 세션 쿠키로 다시 인증 상태가 됨 (서버가 세션을 폐기하지 않음)",
            )]
        return []


class Csrf(Check):
    code = "CF"
    proof_kind = "response"
    unit = "endpoint"
    needs_submit = False   # 토큰 없음·SameSite 는 제출 없이도 보지만, 능동 확인은 submit_forms 필요

    def applies(self, target: Target) -> bool:
        ep = target.endpoint
        input_types = [p.input_type for p in ep.params]
        return oracle.is_state_changing(ep.method, input_types)

    def _session_samesite(self, ctx: Context, host: str) -> bool | None:
        """이 호스트 세션 쿠키에 SameSite 가 없으면 True, 있으면 False, 쿠키를 못 보면 None."""
        for o in ctx.observed:
            if host_of(o.url) != host:
                continue
            for raw in o.set_cookies:
                name, _ = oracle.parse_set_cookie(raw)
                if oracle.is_session_cookie(name):
                    return oracle.samesite_missing(raw)
        return None

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        ep = target.endpoint
        host = host_of(ep.url)
        names = [p.name for p in ep.params]
        tokens = oracle.csrf_token_params(names)
        samesite_gap = self._session_samesite(ctx, host)
        ss_note = {True: " · 세션 쿠키 SameSite 미설정", False: "", None: ""}[samesite_gap]

        # 1) 상태 변경 요청인데 CSRF 토큰이 아예 없음 → 구조적으로 확인
        #    v2: 토큰이 없다는 건 구조적 약점(신호)일 뿐, 공격이 되는지는 안 봤다.
        #        중요한 요청인지(LLM 판정)·다른 출처 제출이 되는지 확인은 5단계.
        if not tokens:
            finding = self.finding(
                target, title="CSRF 토큰 없는 상태 변경 요청", grade="signal",
                evidence=(f"{ep.method} {ep.url} 요청에 CSRF 토큰으로 보이는 값이 없음{ss_note}. "
                          "SameSite 쿠키 등 다른 방어가 있는지 확인 필요"),
            )
            # 모든 상태 변경에 토큰이 없다고 똑같이 중요한 건 아니다. '중요한 요청인가'는 의미 판단 → AI 판정
            if ai_judge.usable(ctx.provider):
                self._ai_judge_importance(ctx, finding, ep, names, ss_note)
            return [finding]

        has_password = any(p.input_type == "password" for p in ep.params)

        # 2) 토큰 있음 + 비밀번호 칸 → 능동 확인은 파괴 위험(비밀번호 변경). SameSite 만 후보로.
        if has_password:
            if samesite_gap:
                return [self.finding(
                    target, title="상태 변경 폼의 세션 쿠키 SameSite 미설정", grade="signal",
                    evidence=(f"{ep.url} 에 CSRF 토큰({', '.join(tokens)})은 있으나 세션 쿠키 SameSite 가 없음. "
                              "토큰 제거 재전송은 비밀번호 변경 위험이 있어 생략 — 사람이 확인"),
                )]
            return []

        # 3) 토큰 있음 + 무해한 폼 → 토큰을 빼거나 바꿔도 처리되는지 능동 확인
        if not ctx.client.config.submit_forms:
            return []
        token = tokens[0]
        try:
            normal = send(ctx, ep, {})
            without = send(ctx, ep, {token: ""})
            bogus = send(ctx, ep, {token: "wrongtoken000"})
        except Exception:
            return []
        if oracle.token_ignored((normal.status_code, normal.text),
                                (without.status_code, without.text),
                                (bogus.status_code, bogus.text)):
            return [self.finding(
                target, title="CSRF 토큰을 검증하지 않음",
                evidence=(f"토큰 파라미터 '{token}' 을 비우거나 틀린 값으로 보내도 정상과 같은 응답{ss_note} "
                          "(토큰이 있지만 서버가 검증하지 않음)"),
            )]
        return []

    def _ai_judge_importance(self, ctx: Context, finding: Finding, ep, names, ss_note) -> None:
        """이 상태 변경 요청이 '피해자 몰래 실행되면 피해가 큰 중요한 요청'인지 LLM 이 판정한다.

        자료는 요청 자체(메서드·경로·파라미터 이름)다. 모델은 경로·파라미터 이름을 인용해 근거로 삼는다.
        통과하면 ai_judged(중요 요청에 토큰 없음), 아니면 signal 그대로 + 참고 의견.
        """
        req = (f"메서드: {ep.method}\n주소: {ep.url}\n"
               f"폼이 있던 페이지: {ep.found_on or '(모름)'}\n"
               f"파라미터 이름: {', '.join(names) or '(없음)'}")
        exhibits = [ai_judge.Exhibit("R1", "CSRF 토큰 없이 보낼 수 있는 상태 변경 요청", req)]
        question = (
            "이 요청을 공격자가 피해자(로그인한 사용자) 몰래 다른 사이트에서 실행시키면 피해가 큰, "
            "CSRF 로 보호해야 할 '중요한 상태 변경 요청'인가? "
            "비밀번호·이메일 변경, 결제·송금, 주문·결제 확정, 글/리뷰 작성·삭제, 권한·설정 변경 등은 vulnerable. "
            "장바구니 담기·읽음 표시·단순 조회처럼 피해가 작으면 not_vulnerable 이다. "
            "주소나 파라미터 이름에서 근거를 그대로 인용하라.")
        record = ai_judge.judge(ctx.provider, question, exhibits, ai_judge.model_label(ctx.provider),
                                k=ctx.ai_votes)  # reproduce 없음 — 요청의 성격 판단이라 재현 자료가 따로 없다
        ai_judge.apply(finding, record, f"CSRF — 중요 상태 변경 요청에 토큰 없음{ss_note}")
