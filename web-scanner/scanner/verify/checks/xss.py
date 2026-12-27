"""XSS 점검 (XS). 반사형(Reflected) + 같은 페이지에 저장되는 저장형(Stored).

파라미터 하나에 요청 한 번:
  1) 파라미터마다 새 마커를 만든다 (어느 파라미터가 반사됐는지 헷갈리지 않게)
  2) 마커 + 특수문자 + 마커 를 넣어 보낸다 (나머지 칸은 원래 값)
  3) HTML 응답에서 마커를 찾아 oracle.xss_reflections 로 판정
  4) POST 폼이면 폼이 있던 페이지를 다시 열어 마커가 남아 있는지 확인 (요청 1회 추가)
     다른 페이지에 출력되는 Stored XSS 는 아직 못 찾는다 (TODO.md)

세 단계로 판정한다 (판정 구조 v2).
  1단계: 특수문자("'<>)가 이스케이프 없이 살아남는가 → 살아남으면 '주입 지점'(signal)
  2단계: 문맥에 맞는 '무해한 마커 커스텀 태그'(<wsx…>)를 넣고 응답을 HTML 파서로 파싱해
         '진짜 요소'로 생기면 마크업 주입 (여전히 signal — 근거에만 적는다)
  3단계: 헤드리스 브라우저(browser.py)로 응답을 열어, 브라우저 안에만 정의한 무해한 마커 함수가
         실제로 호출되면 실행 증명(proven/exec). 브라우저가 없으면 이 단계는 건너뛰고 signal.

alert 같은 대화상자나 데이터를 읽는 스크립트는 쓰지 않는다. 3단계 입력이 부르는 건 마커 함수뿐이고,
그 함수는 대상 사이트에 없으므로 다른 사용자 브라우저에서는 아무 일도 일어나지 않는다.
주석 문맥은 실행 확인 입력이 없어 signal 로만 둔다.
"""

import secrets

from .. import llm_assist, oracle
from ..base import Check, Context, Finding, Target
from ..browser import new_marker_fn
from ..request import send


def new_marker() -> str:
    """예) wsx3fa9c1e0  (영문·숫자만: 어떤 필터·인코딩에도 바뀌지 않음)"""
    return "wsx" + secrets.token_hex(4)


class ReflectedXSS(Check):
    code = "XS"
    proof_kind = "exec"
    unit = "param"

    def run(self, ctx: Context, target: Target) -> list[Finding]:
        ep = target.endpoint
        marker = new_marker()
        payload = oracle.xss_payload(marker)
        resp = send(ctx, ep, {target.param.name: payload})

        # 1) 바로 돌아온 응답에서 찾기 (Reflected)
        hits = vulnerable_hits(resp, marker)
        kind, page_url = "Reflected", str(resp.url)

        # 2) POST 폼(게시판 등)이면 값이 저장됐을 수 있다.
        #    등록 직후 응답에는 "등록됨"만 나오는 경우가 많으므로, 1)의 결과와 상관없이
        #    폼이 있던 페이지를 점검 값 없이 다시 열어 본다. 마커가 남아 있으면 Stored.
        if ep.method == "POST" and ep.found_on:
            stored = vulnerable_hits(ctx.client.get(ep.found_on), marker)
            if stored:
                hits, kind, page_url = stored, "Stored", ep.found_on

        if not hits:
            return []

        r = hits[0]  # 같은 파라미터가 여러 곳에 반사돼도 보고는 하나로 (나머지 위치는 근거에 적음)
        others = sorted({oracle.CONTEXT_NAMES[h["context"]] for h in hits[1:]})
        evidence = (
            f"보낸 값: {payload}\n"
            f"반사 위치: {oracle.CONTEXT_NAMES[r['context']]}, 이스케이프 안 된 문자: {r['survived']}\n"
            f"응답 일부: {r['snippet']}"
        )
        if others:
            evidence += f"\n다른 반사 위치: {', '.join(others)}"
        if kind == "Stored":
            evidence += f"\n저장 확인: 점검 값 없이 {ep.found_on} 를 다시 열어도 마커가 이스케이프 없이 출력됨"

        # ── 2단계: 실행 문맥 확인 ──
        # 1단계(특수문자 생존)는 '주입 지점' 일 뿐이다.
        # 무해한 마커 태그를 문맥에 맞게 넣어, 응답을 파싱했을 때 '진짜 요소'로 생기는지 본다.
        # 요소로 생겨도 '마크업 주입' 이지 실행 증명은 아니다 (on* 속성만 지우는 필터, CSP 가능).
        injected = self._confirm_execution(ctx, ep, target.param.name, r["context"], kind == "Stored")
        if injected:
            # 실행 증명 여부는 아래 3단계 줄이 말해 준다 (여기서 '신호' 라고 적으면 증명된 경우와 앞뒤가 안 맞음)
            evidence += f"\n마크업 주입: 무해한 마커 태그 {injected} 가 응답에서 이스케이프 없이 '요소'로 파싱됨"
        else:
            evidence += "\n(특수문자는 살아남았으나 마커 태그가 요소로 파싱되지 않음 — 태그·키워드 필터 가능성)"

        # ── 3단계: 브라우저 실행 증명 ──
        # 브라우저가 있으면 문맥별 입력을 보내고, 받은 응답을 브라우저로 열어 마커 함수가 실제로 불리는지 본다.
        # 불리면 proven/exec. 안 불리거나 브라우저가 없으면 signal 로 남는다.
        grade = "signal"
        browser = getattr(ctx, "browser", None)
        if browser is None:
            evidence += ("\n(브라우저 실행 확인 안 함 — Playwright 없음 또는 browser_verify: false."
                         " 실행이 증명되지 않았으므로 신호)")
        else:
            ran, note = self._prove_execution(ctx, ep, target.param.name, r["context"], kind == "Stored")
            evidence += "\n" + note
            if ran:
                grade = "proven"

        return [self.finding(
            target,
            title=f"{kind} XSS — {oracle.CONTEXT_NAMES[r['context']]}",
            evidence=evidence,
            url=page_url,
            grade=grade,  # proven 이면 proof_kind 는 이 점검의 기본값 exec
        )]

    def _prove_execution(self, ctx: Context, ep, param_name: str, context: str, stored: bool) -> tuple[bool, str]:
        """문맥별 실행 확인 입력을 보내고 응답을 브라우저로 열어 본다. (실행됐나, 근거 문장)

        규칙 벡터가 다 실패하면, 지워진 조각을 LLM 에게 보여 주고 문맥별 우회 벡터를 받아 같은
        브라우저 오라클로 재확인한다 (판정은 그대로 '마커 함수 실제 호출' 뿐).
        """
        marker_fn = new_marker_fn()
        vectors = oracle.xss_run_vectors(context, marker_fn)
        csp_seen = False
        last_page = None
        for vector in vectors:
            resp = send(ctx, ep, {param_name: vector})
            # 저장형이면 폼이 있던 페이지를 다시 받아서 그 페이지를 브라우저로 연다
            page = ctx.client.get(ep.found_on) if stored and ep.found_on else resp
            last_page, csp_seen = page, csp_seen or "content-security-policy" in page.headers
            if ctx.browser.executes(str(page.url), page.text, dict(page.headers), marker_fn):
                return True, (f"브라우저 실행 확인: 입력 {vector!r} 을 넣은 응답을 Chromium 으로 열자 "
                              f"마커 함수 {marker_fn}() 가 실제로 호출됨 (네트워크 차단 상태, 원래 응답 헤더·CSP 적용)")

        # 규칙 벡터가 다 막혔으면 LLM 공격 루프. 지워진 흔적을 보여 주고 문맥별 우회 벡터를 받는다.
        won = self._browser_loop(ctx, ep, param_name, context, stored, marker_fn, vectors, last_page)
        if won:
            return True, (f"브라우저 실행 확인(LLM 우회): 입력 {won!r} 을 넣은 응답을 Chromium 으로 열자 "
                          f"마커 함수 {marker_fn}() 가 실제로 호출됨 (네트워크 차단 상태, 원래 응답 헤더·CSP 적용)")

        if not vectors:
            return False, f"(브라우저 확인: {oracle.CONTEXT_NAMES[context]} 문맥은 규칙 실행 벡터가 없음)"
        why = "CSP 가 실행을 막았을 수 있음" if csp_seen else "이벤트·태그 필터 가능성"
        return False, f"(브라우저 확인: 규칙·LLM 제안 모두 마커 함수가 호출되지 않음 — {why})"

    def _browser_loop(self, ctx: Context, ep, param_name: str, context: str, stored: bool,
                      marker_fn: str, rule_vectors: list, last_page) -> str | None:
        """LLM 이 제안한 문맥별 우회 벡터를 브라우저 실행 오라클로 확인한다. 성공하면 그 벡터를 돌려준다.

        허용 목록(xss_vector_safe)이 '마커 함수 호출만' 통과시키므로, 보내는 입력은 다른 사용자
        브라우저에서 실행돼도 무해하다 (마커 함수는 대상 사이트에 없음).
        """
        if not llm_assist.usable(ctx.provider):
            return None

        def attempt(template: str) -> "llm_assist.Attempt":
            vector = llm_assist.fill_fn(template, marker_fn)
            try:
                resp = send(ctx, ep, {param_name: vector})
            except Exception as e:
                return llm_assist.Attempt(feedback=f"보내지 못함: {e}")
            page = ctx.client.get(ep.found_on) if stored and ep.found_on else resp
            if ctx.browser.executes(str(page.url), page.text, dict(page.headers), marker_fn):
                return llm_assist.Attempt(finding=vector)
            return llm_assist.Attempt(feedback=f"마커 함수가 실행되지 않음. 응답 속 흔적: {_around(page.text, marker_fn)}")

        campaign = llm_assist.Campaign(
            goal=(f"반사형/저장형 XSS 를 점검 중이다. 넣은 입력이 '{oracle.CONTEXT_NAMES[context]}' 문맥에 들어가는데, "
                  "브라우저에서 실행되면 취약이다. 실행은 오직 무해한 마커 함수 호출로만 확인한다."),
            rules=(
                "  - 벡터 안에서 호출하는 함수는 오직 {FN} 하나뿐이어야 한다 (우리 마커 함수 자리). "
                "alert·다른 함수·document·cookie·fetch·location·외부 주소(http·//·data:)·백틱은 쓰지 마라.\n"
                "  - {FN} 을 그대로 남겨라. 예: \"<img src=x onerror={FN}>\", \"<svg onload={FN}>\", "
                "\"'><script>{FN}</script>\", \"\\\"><body onload={FN}>\".\n"
                "  - 응답에서 지워진 조각을 보고, 그 문맥(태그·속성·스크립트)에 맞게 다르게 시도하라.\n"),
            is_safe=llm_assist.xss_vector_safe,
            attempt=attempt,
        )
        trace = _around(last_page.text, marker_fn) if last_page is not None else ""
        ctx.family = "LLM 제안"
        try:
            return llm_assist.attack_loop(
                ctx, campaign, param=param_name, sample="",
                blocked_resp=f"규칙 벡터가 실행 안 됨. 마지막 응답 속 마커 흔적: {trace}",
                tried=[str(v) for v in rule_vectors])
        finally:
            ctx.family = "규칙"

    def _confirm_execution(self, ctx: Context, ep, param_name: str, context: str, stored: bool) -> str | None:
        """문맥에 맞는 무해한 마커 태그를 넣어, 응답에서 그 태그가 '요소'로 파싱되면 그 입력을 돌려준다.

        2단계 미지원 문맥(script/comment)이거나 파싱 안 되면 None → 1단계 후보(signal)로 남는다.
        """
        marker = new_marker()
        vector = oracle.xss_exec_vector(context, marker)
        if vector is None:
            return None
        resp = send(ctx, ep, {param_name: vector})
        # 저장형이면 등록 직후 응답 대신, 폼이 있던 페이지를 점검 값 없이 다시 열어 확인
        text = ctx.client.get(ep.found_on).text if stored and ep.found_on else resp.text
        return vector if oracle.xss_tag_injected(text, marker) else None


def _around(text: str, needle: str, width: int = 80) -> str:
    """응답에서 needle(마커·마커 함수) 주변 글자를 뽑아 '무엇이 어떻게 남았나'를 LLM 에게 보여 준다."""
    i = text.find(needle)
    if i < 0:
        # 함수 호출 전체가 지워졌을 수 있으니 앞부분(wsx…)만으로 다시 찾는다
        i = text.find(needle.split("(")[0][:10])
    if i < 0:
        return "(마커가 응답에 없음 — 통째로 제거된 듯)"
    return text[max(0, i - width):i + width].replace("\n", " ")


def vulnerable_hits(resp, marker: str) -> list[dict]:
    """응답에서 '탈출 가능한' 반사만 골라 돌려준다. HTML 이 아니면 빈 목록.

    JSON·텍스트 응답에 반사된 건 브라우저가 HTML 로 실행하지 않으므로 제외한다.
    """
    if "text/html" not in resp.headers.get("content-type", ""):
        return []
    return [r for r in oracle.xss_reflections(resp.text, marker) if r["vulnerable"]]
