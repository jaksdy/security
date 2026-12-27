"""서버사이드 요청 위조 점검 (SF). 탐지만.

url 타입 파라미터에 '우리 리스너 주소 + 고유 토큰'을 넣어 보내고,
대상 서버가 그 주소로 실제 요청을 보내 왔는지(리스너에 기록됐는지)로 판정한다.

  - 내부망 주소(169.254.169.254, 127.0.0.1 등)는 넣지 않는다.
    "서버가 남이 준 주소로 요청을 보내는가"만 확인하면 취약 여부는 증명되고, 내부 자원을 건드릴 일이 없다.
  - 리다이렉트는 따라가지 않는다(follow=False). 따라가면 오픈 리다이렉트 때문에
    '우리 스캐너가' 리스너에 접속하게 되어 SSRF 로 잘못 판정할 수 있다.
"""

from urllib.parse import urlsplit

from .. import llm_assist, oracle
from ..base import Check, Context, Finding, Target
from ..request import send
from ...oob import body_for


def payloads(callback: str, sample: str) -> list[tuple[str, str]]:
    """(설명, 점검 값) 목록. callback = 리스너 주소 + 토큰.  변형마다 끝에 /1, /2 를 붙여 구분한다.

    /1 그대로  : http://리스너/토큰/1
    /2 @ 우회  : 원래 값이 URL 이면 http://원래호스트@리스너/토큰/2
                 "허용 호스트로 시작하는지"만 보는 필터는 통과하지만, 실제 접속은 @ 뒤 호스트로 간다
    """
    out = [("리스너 주소 그대로", f"{callback}/1")]
    orig = urlsplit(sample) if "://" in sample else None
    if orig and orig.hostname:
        cb = urlsplit(callback)
        out.append((f"@ 우회 — {orig.hostname} 로 시작",
                    f"{cb.scheme}://{orig.hostname}@{cb.netloc}{cb.path}/2"))
    return out


class Ssrf(Check):
    code = "SF"
    proof_kind = "oob"
    unit = "param"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        oob = ctx.oob
        token = oob.new_token()  # 이 파라미터 전용 표식. 리스너에 이 토큰이 오면 이 파라미터 때문
        tries = payloads(oob.url_for(token), target.param.sample_value or "")

        responses = {}  # 변형 번호("1","2") -> 응답 본문
        for n, (label, value) in enumerate(tries, start=1):
            resp = send(ctx, target.endpoint, {target.param.name: value}, follow=False)
            responses[str(n)] = resp.text

        # 다 보낸 뒤 한 번만 기다린다 (변형마다 기다리면 시간이 변형 수만큼 늘어남)
        hits = oob.wait(token, ctx.client.config.oob.wait_seconds)
        for n, (label, value) in enumerate(tries, start=1):
            mine = [h for h in hits if h.path.rstrip("/").endswith(f"/{n}")]
            why = oracle.ssrf_verdict(mine, ctx.client.user_agent, responses[str(n)], body_for(token))
            if why:
                return [self.finding(
                    target,
                    title=f"SSRF — 서버가 입력한 주소로 직접 요청 ({label})",
                    evidence=f"보낸 값: {value}\n{why}",
                )]

        # 규칙 변형(@ 우회 포함)이 다 막혔으면 LLM 공격 루프.
        # 판정은 그대로 OOB 콜백(결정적). 허용 목록이 '실제 접속 대상 = 우리 리스너' 만 통과시키므로
        # 내부망(169.254.169.254 등)으로는 요청을 보내지 않는다.
        return self._llm_loop(ctx, target) or []

    def _llm_loop(self, ctx: Context, target: Target) -> list[Finding]:
        oob = ctx.oob
        token = oob.new_token()
        callback = oob.url_for(token)        # http://리스너:포트/토큰
        cb = urlsplit(callback)
        sample = target.param.sample_value or ""

        campaign = llm_assist.Campaign(
            goal=("서버사이드 요청 위조(SSRF)를 점검 중이다. 입력한 주소로 서버가 직접 요청을 보내면 취약이다. "
                  f"반드시 아래 콜백 주소로 요청이 가게 만들어라(토큰이 그 증거다): {callback}"),
            rules=(
                f"  - 실제로 접속하는 대상은 반드시 이 리스너여야 한다: {cb.netloc} (포트 포함).\n"
                f"  - 주소 안에 토큰 {token} 과 포트 {cb.port} 를 반드시 그대로 남겨라.\n"
                "  - 필터 우회는 이런 모양만 된다: @ 우회(http://허용호스트@리스너:포트/토큰), "
                "10진수 IP(http://<10진수>:포트/토큰). 다른 호스트로 가는 주소는 버려진다.\n"
                "  - 내부망·외부 주소(169.254.169.254, 다른 도메인 등)는 쓰지 마라 — 리스너가 아니면 버려진다.\n"),
            is_safe=lambda value: llm_assist.ssrf_targets_listener(value, cb.hostname, cb.port, token),
            attempt=lambda value: self._attempt(ctx, target, token, value),
        )
        tried = [v for _, v in payloads(callback, sample)]
        ctx.family = "LLM 제안"
        try:
            finding = llm_assist.attack_loop(
                ctx, campaign, param=target.param.name, sample=sample,
                blocked_resp="", tried=tried, request_budget=6)
        finally:
            ctx.family = "규칙"
        return [finding] if finding else []

    def _attempt(self, ctx: Context, target: Target, token: str, value: str) -> "llm_assist.Attempt":
        """LLM 이 제안한 SSRF 주소 하나를 보내고 OOB 콜백으로 확인한다 (공격 루프용).

        후보마다 보낸 뒤 바로 기다린다 — 들어온 콜백은 방금 보낸 주소 때문임이 분명하다.
        """
        oob = ctx.oob
        try:
            resp = send(ctx, target.endpoint, {target.param.name: value}, follow=False)
        except Exception as e:
            return llm_assist.Attempt(feedback=f"보내지 못함: {e}")
        hits = oob.wait(token, ctx.client.config.oob.wait_seconds)
        why = oracle.ssrf_verdict(hits, ctx.client.user_agent, resp.text, body_for(token))
        if why:
            return llm_assist.Attempt(finding=self.finding(
                target,
                title="SSRF — 서버가 입력한 주소로 직접 요청 (LLM 우회)",
                evidence=f"보낸 값: {value}  (제안: LLM)\n{why}",
            ))
        return llm_assist.Attempt(feedback="리스너에 콜백이 오지 않음 (주소가 막혔거나 서버가 요청을 안 보냄)")
