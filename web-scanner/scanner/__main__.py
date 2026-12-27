"""실행 진입점.  사용법:  python -m scanner --scope scope.yaml [--no-llm] [--verify]"""

import argparse
import signal
import sys
import json
from datetime import datetime
from collections import Counter
from dataclasses import asdict
from urllib.parse import urlsplit

from .auth import LoginError, Session, SessionKeeper
from .catalog import ITEMS
from .browser_crawler import BrowserCrawler, start_playwright
from .config import load_config
from .crawler import Crawler, merge_login_forms
from .http_client import ScopedClient
from .localenv import load_local_env
from .oob import OobListener
from .verify.browser import Browser
from .llm.planner import classify_endpoint, classify_params
from .llm.provider import get_provider
from .verify import Context, Engine, VerifyResult
from .verify.assess import assess_findings
from .verify.checks import all_checks


def format_tag(c: dict) -> str:
    """점검 항목 하나를 출력용 문자열로.  예) SI(A05), AC[IA+IN](A01/A07), OW-OR(A01)

    [ ] 안은 항목 코드와 다를 때만 표시하는 주통 코드, OW- 는 주통에 없는 OWASP 전용 항목.
    """
    kisa = f"[{'+'.join(c['kisa'])}]" if c["kisa"] not in ([], [c["code"]]) else ""
    return f"{c['code']}{kisa}({'/'.join(c['owasp'])})"


def print_skipped(skipped: list[dict]) -> None:
    """건너뛴 URL 출력. 스코프 밖 호스트는 개수만 요약하고, 나머지(제외 경로·위험 링크·실패)는 하나씩."""
    if not skipped:
        return
    hosts = Counter(urlsplit(s["url"]).netloc for s in skipped if s["kind"] == "host")
    others = [s for s in skipped if s["kind"] != "host"]

    print("\n[*] 건너뛴 URL:")
    for s in others:
        print(f"    {s['url']}  ({s['reason']})")
    if hosts:
        top = ", ".join(f"{h} {n}" for h, n in hosts.most_common(5))
        more = f" 외 {len(hosts) - 5}곳" if len(hosts) > 5 else ""
        print(f"    스코프 밖 호스트 링크 {sum(hosts.values())}개: {top}{more}  (전체 목록은 결과 파일)")


def print_verify(result: VerifyResult) -> None:
    vuln = sum(f.is_vuln for f in result.findings)
    print(f"\n[*] 검증: 점검 실행 {result.runs}회, 발견 {len(result.findings)}건 "
          f"(취약 {vuln} · 신호 {len(result.findings) - vuln})")
    for f in result.findings:
        d = f.to_dict()
        where = f"{d['url']}" + (f" [{d['param']}]" if d["param"] else "")
        grade = d["grade"] + (f"/{d['proof_kind']}" if d["proof_kind"] else "")  # 예: proven/timing
        print(f"  [{d['severity']}] ({grade}) {format_tag(d)} {d['title']}")
        print(f"        {where}")
        print(f"        근거: {d['evidence']}")
    for s in result.skipped:
        where = f" {s['target']}" if "target" in s else ""
        print(f"  (건너뜀) {s['code']}{where}: {s['reason']}")
    for e in result.errors:
        print(f"  (에러) {e['code']} {e['target']}: {e['error']}")


def browser_crawl_merge(config, client, endpoints: list, skipped: list[dict], ev: bool, shared=None) -> list:
    """브라우저 크롤링(SPA 지원)으로 찾은 엔드포인트를 정적 크롤링 결과에 중복 없이 더해 돌려준다.

    shared: 이미 띄운 검증용 브라우저(verify.browser.Browser)가 있으면 그 Chromium 을 같이 쓴다 —
    Playwright 동기 API 는 한 프로세스에 하나만 시작할 수 있어서, 따로 띄우면 --verify 때 실패한다.
    Playwright 가 없거나 브라우저를 못 띄우면 안내만 하고 정적 결과를 그대로 돌려준다.
    로그인했다면 같은 쿠키를 브라우저에도 넣는다. 브라우저가 건너뛴 요청은 skipped 에 합친다.
    """
    own = None
    if shared is not None:
        chromium = shared.chromium
    else:
        own = start_playwright()
        if own is None:
            print("[!] 브라우저 크롤링 불가 (pip install playwright → python -m playwright install chromium) "
                  "→ 정적 크롤링 결과만 사용")
            return endpoints
        chromium = own[1]
    try:
        bc = BrowserCrawler(client, progress=(
            lambda url, status: emit(ev, ev="page", url=url, status=status, requests=client.request_count)) if ev else None)
        found = bc.crawl(chromium, cookies=client.cookie_dict())
    finally:
        if own is not None:  # 우리가 띄운 것만 닫는다 (공유한 건 검증 때 계속 쓴다)
            own[1].close()
            own[0].stop()
    known = {ep.key() for ep in endpoints}
    merged = list(endpoints) + [ep for ep in found if ep.key() not in known]
    skipped.extend(bc.skipped)
    print(f"[*] 브라우저 크롤링: 엔드포인트 {len(found)}개 발견, 새로 더한 것 {len(merged) - len(endpoints)}개")
    return merged


def emit(enabled: bool, **event) -> None:
    """--progress 일 때만: 웹 UI 가 읽을 진행 신호를 '@@ {json}' 한 줄로 출력한다."""
    if enabled:
        print("@@ " + json.dumps(event, ensure_ascii=False), flush=True)


# 보고서가 결과 파일만으로 만들어지도록 점검 항목 요약을 같이 저장한다 (나중에 카탈로그가 바뀌어도 그때 기준이 남음)
CATALOG_FIELDS = ("code", "name", "severity", "kisa", "owasp", "automation", "needs", "fix")


def save_report(report: list, path: str, complete: bool, skipped: list[dict],
                verify: VerifyResult | None = None, meta: dict | None = None) -> None:
    data = {"meta": meta or {}, "complete": complete, "results": report, "skipped": skipped}
    if verify is not None:  # --verify 로 실행했을 때만 결과 파일에 들어감
        data["verify"] = {
            "findings": [f.to_dict() for f in verify.findings],
            "skipped": verify.skipped,
            "errors": verify.errors,
            "runs_by_code": verify.runs_by_code,
            "attempts": verify.attempts,                    # (점검, 대상)별 시도 기록 — 미검출의 근거
            "attempts_by_code": verify.attempts_by_code(),  # 보고서용 요약
            "relogins": verify.relogins,                    # 검증 중 세션 만료로 다시 로그인한 기록
        }
        data["catalog"] = [{k: it.get(k) for k in CATALOG_FIELDS} for it in ITEMS]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    state = "결과 저장" if complete else "중단됨 — 지금까지 결과 저장"
    print(f"\n[*] {state}: {path}")


def main() -> None:
    # 콘솔 인코딩(cp949 등)에 없는 문자(—)가 나와도 멈추지 않게 그 글자만 ? 로 바꾼다
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:
            pass
    # argparse: 명령줄 옵션(--scope 같은 것)을 읽어 주는 표준 라이브러리
    parser = argparse.ArgumentParser(description="AI 보조 웹 취약점 스캐너")
    parser.add_argument("--scope", required=True, help="스코프 설정 파일 (scope.yaml)")
    parser.add_argument("--no-llm", action="store_true", help="LLM 없이 규칙 기반으로만 실행")
    parser.add_argument("--verify", action="store_true", help="분류 후 검증 엔진으로 실제 점검까지 실행")
    parser.add_argument("--out", default="result.json", help="결과 저장 파일")
    parser.add_argument("--progress", action="store_true", help="진행 신호(@@ json)를 같이 출력 (웹 UI 가 사용)")
    args = parser.parse_args()

    try:
        config = load_config(args.scope)
    except FileNotFoundError:
        raise SystemExit(f"[!] scope 파일을 찾을 수 없습니다: {args.scope}")
    except ValueError as e:
        raise SystemExit(f"[!] 설정 오류: {e}")

    # API 키 등은 이 PC 의 .env 에서만 읽는다 (값은 출력하지 않음)
    if not args.no_llm and config.llm.provider != "none":
        names = load_local_env()
        if names:
            print(f"[*] .env 에서 읽은 설정: {', '.join(names)}")
    provider = get_provider(config.llm, no_llm=args.no_llm)
    started = datetime.now().astimezone()
    client = ScopedClient(config)

    print(f"[*] 대상: {config.targets}  허용 호스트: {config.allowed_hosts}  LLM: {provider.name}")

    ev = args.progress
    if ev and hasattr(signal, "SIGBREAK"):
        # 웹 UI 의 '중지'는 윈도우에서 Ctrl+Break 로 온다 → Ctrl+C 와 똑같이 처리 (지금까지 결과 저장)
        def _interrupt(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGBREAK, _interrupt)
    session = None
    if config.auth:
        emit(ev, ev="phase", phase="login")
        session = Session(client, config.auth)
        try:
            session.login()
        except LoginError as e:
            client.close()
            raise SystemExit(f"[!] {e}")
        print(f"[*] 로그인 성공: {config.auth.username}")

    # AC(IDOR) 점검용 둘째 계정(B): 별도 클라이언트로 로그인해 쿠키만 받아 둔다.
    # (본 점검은 메인 client 에서 A↔B 쿠키를 바꿔 끼우며 비교하므로 B 의 쿠키만 있으면 된다)
    # B 의 client 는 검증이 끝날 때까지 닫지 않는다 — 긴 검증 중 B 세션이 만료되면 SessionKeeper 가 다시 로그인한다
    account_b_cookies = None
    b_client = b_session = None
    if config.second_account:
        b_client = ScopedClient(config)
        try:
            b_session = Session(b_client, config.second_account)
            b_session.login()
            account_b_cookies = b_client.cookie_snapshot()
            print(f"[*] 둘째 계정 로그인 성공(AC 점검용): {config.second_account.username}")
        except LoginError as e:
            print(f"[!] 둘째 계정 로그인 실패 → AC 점검은 건너뜀: {e}")
            b_session = None
            b_client.close()
            b_client = None

    # SF(SSRF) 점검용 콜백 리스너. scope 에 oob 가 있고 --verify 일 때만 띄운다
    oob = None
    if config.oob and args.verify:
        try:
            oob = OobListener(config.oob.listen, config.oob.callback_url).start()
            print(f"[*] OOB 리스너 시작(SF 점검용): {config.oob.listen} → 콜백 주소 {oob.callback_base}")
        except OSError as e:
            print(f"[!] OOB 리스너를 띄우지 못함 → SF 점검은 건너뜀: {e}")

    # XSS 실행 증명용 헤드리스 브라우저. --verify 이고 browser_verify 가 켜져 있을 때만 띄운다
    browser = None
    if args.verify and config.browser_verify:
        browser = Browser.start()
        print("[*] 헤드리스 브라우저 준비(XSS 실행 증명용, 네트워크 차단)" if browser else
              "[!] 헤드리스 브라우저를 띄우지 못함 (pip install playwright → python -m playwright install chromium)"
              " → XSS 는 신호까지만 판정")

    crawler = Crawler(client, session, progress=(
        lambda url, status: emit(ev, ev="page", url=url, status=status, requests=client.request_count)) if ev else None)

    # 엔드포인트마다 {"endpoint": ..., "plan": None} 을 먼저 만들어 두고, 분류가 끝나면 plan 을 채운다.
    # 중간에 멈추면 plan 이 None 인 항목 = 아직 분류 못 한 것.
    report: list[dict] = []
    complete = False
    verify: VerifyResult | None = None

    # try/finally: 중간에 에러가 나거나 Ctrl+C 로 멈춰도 finally 안의 코드는 반드시 실행됨
    try:
        emit(ev, ev="phase", phase="crawl")
        endpoints = crawler.crawl()
        # SPA 는 정적 HTML 에 링크·API 가 없다 → 켜져 있으면 브라우저로 렌더링해 찾은 것을 더한다
        if config.browser_crawl:
            endpoints = browser_crawl_merge(config, client, endpoints, crawler.skipped, ev, shared=browser)
        # 크롤러는 이미 로그인된 세션으로 돌아서 로그인 폼 자체를 못 찾는 경우가 많다(SN 등).
        # session.login() 이 로그인 전에 받아 둔 페이지에서 로그인 폼을 되살려 끼워 넣는다.
        endpoints = merge_login_forms(endpoints, session, b_session)
        emit(ev, ev="endpoints", n=len(endpoints), requests=client.request_count)
        emit(ev, ev="phase", phase="classify")
        report = [{"endpoint": asdict(ep), "plan": None} for ep in endpoints]
        print(f"\n[*] 요청 {client.request_count}회, 엔드포인트 {len(endpoints)}개 발견\n")

        for ep, row in zip(endpoints, report):
            plan = classify_endpoint(ep, provider, only_unknown=config.llm.only_unknown)
            row["plan"] = plan
            print(f"  {ep.method:4} {ep.url}")
            for p in plan:
                tags = ", ".join(format_tag(c) for c in p["checks"]) or "-"
                print(f"        - {p['name']:<12} {p['type']:<10} -> {tags}  ({p['by']})")

        if args.verify:
            # 크롤링 때 받은 응답을 복사해 둔다 (검증 중 새 요청의 응답이 섞이지 않게)
            available = set()
            if session:
                available.add("auth")
            if account_b_cookies is not None:
                available.add("second_account")
            if oob is not None:
                available.add("oob")
            ctx = Context(
                client=client,
                observed=list(client.observed),
                available=available,
                session=session,
                provider=provider,
                account_b_cookies=account_b_cookies,
                oob=oob,
                browser=browser,
                # AI 판정이 "누구의 데이터인가" 를 가릴 때 쓰는 계정 이름 (비밀번호는 넘기지 않는다)
                account_names={k: v for k, v in (
                    ("A", config.auth.username if config.auth else None),
                    ("B", config.second_account.username if config.second_account else None)) if v},
                # AC 문자열 id 변조용: 계정 B 본인의 식별자 값 (scope.yaml 의 second_account.identifiers)
                account_b_identifiers=(config.second_account.identifiers if config.second_account else {}),
                # 로그인 점검 직전에 세션 확인 → 끊겼으면 재로그인 (느린 LLM 으로 검증이 길어질 때 AC·IS 미탐 방지)
                keeper=SessionKeeper(session, b_session) if session else None,
            )
            verify = VerifyResult()  # 중간에 멈춰도 빈 결과라도 남도록 먼저 만들어 둔다
            before = client.request_count
            emit(ev, ev="phase", phase="verify")

            def on_check(done, total, code, target, new):
                emit(ev, ev="check", done=done, total=total, code=code, target=target, requests=client.request_count)
                for f in new:
                    d = f.to_dict()
                    emit(ev, ev="finding", code=d["code"], severity=d["severity"], grade=d["grade"],
                         title=d["title"], url=d["url"], param=d["param"])

            # OW-HP(숨은 파라미터 발견)를 먼저 돌려, 찾은 파라미터를 XS·SI·CI 등 기존 점검에도
            # 되먹인다(2단계) — 그 점검들의 대상(targets_for)은 plan 행이 있어야 보이므로,
            # reclassify 로 새로 생긴 파라미터만 분류해 plan 을 채운 다음 나머지 점검을 돈다.
            plans = [row["plan"] for row in report]
            verify = Engine(all_checks(), ctx).run(
                endpoints, plans,
                progress=on_check if ev else None,
                discovery_codes=frozenset({"OW-HP"}),
                reclassify=lambda ep, new_params: classify_params(ep, new_params, provider),
            )
            # 숨은 파라미터 되먹임으로 endpoints·plans 가 바뀌었을 수 있으니 보고서 행도 새로 채운다
            # (안 그러면 숨은 파라미터에서 나온 발견이 보고서의 엔드포인트·분류 표에 안 보임)
            for ep, plan, row in zip(endpoints, plans, report):
                row["endpoint"], row["plan"] = asdict(ep), plan

            # 신호(signal) 발견 항목에 LLM 참고 의견(note)을 붙인다 (등급은 안 바뀜. AI 판정 등급은 5단계)
            if provider.name != "none":
                emit(ev, ev="phase", phase="assess")
                model_label = provider.name + (":" + provider.model if getattr(provider, "model", None) else "")
                n = assess_findings(verify.findings, provider, model_label)
                if n:
                    print(f"[*] 후보 {n}건에 모델 판단({model_label}) 추가")

            print_verify(verify)
            print(f"    (검증 중 추가 요청 {client.request_count - before}회)")
        complete = True

    except KeyboardInterrupt:
        print("\n[!] 사용자가 중단했습니다.")

    finally:
        client.close()
        if b_client is not None:
            b_client.close()
        if oob is not None:
            oob.stop()
        if browser is not None:
            browser.close()
        if not report:  # 크롤링 도중 멈췄으면 지금까지 모은 엔드포인트라도 남긴다
            report = [{"endpoint": asdict(ep), "plan": None} for ep in crawler.endpoints.values()]
        print_skipped(crawler.skipped)
        meta = {
            "tool": "webscanner-study/0.1",
            "targets": config.targets,
            "allowed_hosts": config.allowed_hosts,
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "llm": provider.name,
            # provider 마다 있을 때만: 호출 몇 번, 정가 환산 비용(구독이면 실제 청구 아님) — 벤치마크 비용 가늠용
            "llm_calls": getattr(provider, "calls", None),
            "llm_cost_usd": getattr(provider, "cost_usd", None),
            "requests": client.request_count,
            "authenticated": session is not None,       # 계정 이름·비밀번호는 결과 파일에 남기지 않음
            "second_account": account_b_cookies is not None,
            "oob": oob is not None,
            "submit_forms": config.submit_forms,
            "upload_files": config.upload_files,
            "browser_verify": browser is not None,  # XSS 실행 증명을 실제로 했는지
        }
        save_report(report, args.out, complete, crawler.skipped, verify, meta)
        emit(ev, ev="phase", phase="done" if complete else "stopped")


if __name__ == "__main__":
    main()
