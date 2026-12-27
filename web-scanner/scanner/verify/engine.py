"""검증 엔진: 등록된 점검(Check)을 단위에 맞게 돌리고 결과를 모은다.

흐름
  1) 점검마다 전제 조건(needs)을 확인. 없으면 그 점검은 통째로 건너뜀 (이유 기록)
  2) unit 에 따라 대상(Target)을 만든다
       site     -> 크롤링한 호스트마다
       endpoint -> 엔드포인트마다
       param    -> 분류기(plan)가 이 점검 코드를 붙인 파라미터만
  3) applies() 가 True 인 대상에만 run()
  4) 한 점검이 에러가 나도 나머지는 계속 (에러는 기록)
"""

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..http_client import OutOfScopeError
from ..models import Endpoint
from .base import Check, Context, Finding, Target
from .request import UnsafeRequest


@dataclass
class VerifyResult:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)  # {"code", "reason", ["target"]}  전제 조건 부족, 안전 규칙
    errors: list[dict] = field(default_factory=list)   # {"code", "target", "error"}
    runs: int = 0                                      # run() 을 실행한 횟수
    runs_by_code: dict[str, int] = field(default_factory=dict)  # 점검 코드별 실행 횟수 (보고서의 미검출/대상없음 구분용)
    # (점검, 대상)마다 무엇을 시도했는지. 발견이 없을 때 '안전' 대신 '미검출 + 시도 범위' 로 보고하기 위한 기록
    # {"code", "target", "outcome": found|not_detected|skipped|error, "requests", "families": {출처: 횟수}, "samples": [...]}
    attempts: list[dict] = field(default_factory=list)
    # 검증 중 세션이 끊겨 다시 로그인한 기록 {"account": A|B, "before": 점검코드, "ok"}. 비어 있으면 끊긴 적 없음
    relogins: list[dict] = field(default_factory=list)

    def attempts_by_code(self) -> dict[str, dict]:
        """보고서용 요약: 점검 코드별 대상 수·요청 수·입력 출처별 횟수."""
        out: dict[str, dict] = {}
        for a in self.attempts:
            s = out.setdefault(a["code"], {"targets": 0, "requests": 0, "families": {}})
            s["targets"] += 1
            s["requests"] += a["requests"]
            for fam, n in a["families"].items():
                s["families"][fam] = s["families"].get(fam, 0) + n
        return out


def host_of(url: str) -> str:
    """http://127.0.0.1:4280/a/b -> http://127.0.0.1:4280  (스킴이 다르면 다른 사이트로 본다)"""
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc.lower()}"


class Engine:
    def __init__(self, checks: list[Check], ctx: Context):
        self.checks = checks
        self.ctx = ctx

    def targets_for(self, check: Check, endpoints: list[Endpoint], plans: list[list[dict]]) -> list[Target]:
        """점검 하나에 대한 대상 목록을 만든다."""
        if check.unit == "site":
            hosts = {host_of(o.url) for o in self.ctx.observed} | {host_of(ep.url) for ep in endpoints}
            return [Target(host=h) for h in sorted(hosts)]

        if check.unit == "endpoint":
            return [Target(host=host_of(ep.url), endpoint=ep) for ep in endpoints]

        # param: 분류기가 이 점검을 붙인 파라미터만 고른다
        targets = []
        for ep, plan in zip(endpoints, plans):
            if ep.login_form:
                continue  # 되살린 로그인 폼엔 파라미터 공격을 하지 않는다 (models.Endpoint.login_form)
            by_name = {p.name: p for p in ep.params}
            for row in plan or []:  # plan 이 None(분류 전)이면 건너뜀
                if any(c["code"] == check.code for c in row["checks"]) and row["name"] in by_name:
                    targets.append(Target(host=host_of(ep.url), endpoint=ep, param=by_name[row["name"]]))
        return targets

    def _build_jobs(self, checks: list[Check], endpoints: list[Endpoint], plans: list[list[dict]],
                    result: VerifyResult) -> list[tuple[Check, Target]]:
        """전제 조건 없는 점검은 건너뜀으로 기록하고, 나머지의 (점검, 대상) 목록을 만든다."""
        jobs: list[tuple[Check, Target]] = []
        for check in checks:
            missing = [n for n in check.needs if n not in self.ctx.available]
            if missing:
                result.skipped.append({"code": check.code, "reason": f"전제 조건 없음: {', '.join(missing)}"})
                continue
            jobs += [(check, t) for t in self.targets_for(check, endpoints, plans) if check.applies(t)]
        return jobs

    def _feed_new_params(self, endpoints: list[Endpoint], plans: list[list[dict]], reclassify) -> None:
        """발견 단계(discovery_codes)가 엔드포인트에 파라미터를 더했다면, 그만큼 plan 행도 채운다.

        plan 행이 없으면 param 단위 점검(targets_for)이 그 파라미터를 보지 못해 되먹임이 안 통한다.
        """
        for i, ep in enumerate(endpoints):
            if ep.login_form:
                continue  # 파라미터 공격 대상이 아니므로 새로 분류할 필요도 없다
            plan = plans[i] or []
            known = {row["name"] for row in plan}
            new_params = [p for p in ep.params if p.name not in known]
            if new_params:
                plans[i] = plan + reclassify(ep, new_params)

    def run(self, endpoints: list[Endpoint], plans: list[list[dict]], progress=None,
            discovery_codes: frozenset[str] = frozenset(), reclassify=None) -> VerifyResult:
        """progress 를 주면 대상 하나를 끝낼 때마다 progress(끝낸 수, 전체 수, 점검 코드, 대상, 새 발견 목록) 을 부른다.

        discovery_codes 를 주면 그 코드의 점검(예: OW-HP)을 먼저 실행한 다음, 엔드포인트에 새로
        생긴 파라미터를 reclassify(ep, new_params) 로 분류해 plan 에 채우고 나서 나머지 점검을
        돌린다 — 숨은 파라미터도 XS·SI·CI 등 기존 점검의 대상이 되게 하는 되먹임(2단계).
        discovery_codes 가 비어 있으면 예전처럼 한 번에 전부 돈다.
        """
        result = VerifyResult()
        known: dict[tuple[str, str], set[str]] = {}
        for ep in endpoints:
            known.setdefault((ep.method, ep.url), set()).update(p.name.lower() for p in ep.params)
        self.ctx.known_param_names = known
        discovery = [c for c in self.checks if c.code in discovery_codes]
        rest = [c for c in self.checks if c.code not in discovery_codes]

        if discovery:
            self._run_jobs(self._build_jobs(discovery, endpoints, plans, result), result, progress)
            if reclassify:
                self._feed_new_params(endpoints, plans, reclassify)
            self._run_jobs(self._build_jobs(rest, endpoints, plans, result), result, progress)
        else:
            self._run_jobs(self._build_jobs(self.checks, endpoints, plans, result), result, progress)

        if self.ctx.keeper is not None:
            result.relogins = list(self.ctx.keeper.events)
        return result

    def _run_jobs(self, jobs: list[tuple[Check, Target]], result: VerifyResult, progress) -> None:
        keeper = self.ctx.keeper
        for i, (check, target) in enumerate(jobs, 1):
            # 로그인이 필요한 점검 직전에 세션이 살아 있는지 확인 (끊겼으면 재로그인, B 쿠키도 새로)
            if keeper is not None and ({"auth", "second_account"} & set(check.needs)):
                try:
                    keeper.ensure(before=check.code)
                except Exception as e:  # 확인 요청 실패로 검증 전체가 멈추지 않게
                    result.errors.append({"code": check.code, "target": describe(target), "error": f"세션 확인 실패: {e!r}"})
                if keeper.b is not None:
                    self.ctx.account_b_cookies = keeper.b_cookies()
            result.runs += 1
            result.runs_by_code[check.code] = result.runs_by_code.get(check.code, 0) + 1
            new: list[Finding] = []
            # 이 (점검, 대상)이 보낸 요청만 따로 세려고 시작 지점을 적어 둔다
            self.ctx.family = "규칙"
            trail_start = len(self.ctx.trail)
            req_start = getattr(self.ctx.client, "request_count", 0)
            outcome = "not_detected"
            try:
                new = check.run(self.ctx, target)
                result.findings.extend(new)
                if new:
                    outcome = "found"
            except UnsafeRequest as e:
                # 안전 규칙 때문에 안 보낸 것. 에러가 아니라 '건너뜀'
                outcome = "skipped"
                result.skipped.append({"code": check.code, "target": describe(target), "reason": str(e)})
            except OutOfScopeError as e:
                # 점검이 범위 밖으로 요청하려 한 것. 가드가 막았으니 기록만 하고 계속
                outcome = "error"
                result.errors.append({"code": check.code, "target": describe(target), "error": f"스코프 차단: {e}"})
            except Exception as e:  # 점검 하나의 버그·연결 실패로 전체가 멈추지 않게
                outcome = "error"
                result.errors.append({"code": check.code, "target": describe(target), "error": repr(e)})
            result.attempts.append(attempt_record(
                check.code, describe(target), outcome, self.ctx.trail[trail_start:],
                getattr(self.ctx.client, "request_count", 0) - req_start))
            del self.ctx.trail[trail_start:]  # 기록했으니 비운다 (긴 스캔에서 메모리가 쌓이지 않게)
            if progress:
                progress(i, len(jobs), check.code, describe(target), new)


MAX_SAMPLES = 5  # 결과 파일에 남기는 입력 예시 수, 출처(family)마다 따로 (전부 남기면 파일이 너무 커짐)


def attempt_record(code: str, target: str, outcome: str, trail: list[dict], client_requests: int) -> dict:
    """send() 기록(trail)과 클라이언트 요청 수로 시도 기록 하나를 만든다.

    requests: send() 를 안 쓰고 ctx.client 로 직접 보내는 점검(헤더·서버 점검)도 있어서
              클라이언트가 센 실제 요청 수와 trail 길이 중 큰 값을 쓴다.
    """
    families: dict[str, int] = {}
    samples: list[dict] = []
    per_family: dict[str, int] = {}   # 출처(규칙/LLM 제안/LLM 추론)별로 따로 채운다.
    # 예전엔 전체 5개 상한을 앞에서부터 채워서, 규칙 단계 값이 먼저 다 채우면 LLM 제안이 하나도
    # 안 남았다(실측: CI exec, LLM 이 보낸 입력이 뭔지 전혀 안 보임) → 출처별 상한으로 바꿔 항상 섞여 남게 한다.
    for t in trail:
        families[t["family"]] = families.get(t["family"], 0) + 1
        n = per_family.get(t["family"], 0)
        if t["values"] and t["values"] not in samples and n < MAX_SAMPLES:
            samples.append(t["values"])
            per_family[t["family"]] = n + 1
    if client_requests > len(trail):
        families["직접 요청"] = families.get("직접 요청", 0) + client_requests - len(trail)
    return {"code": code, "target": target, "outcome": outcome,
            "requests": max(client_requests, len(trail)), "families": families, "samples": samples}


def describe(t: Target) -> str:
    """에러 기록용으로 대상을 짧게 표시."""
    if t.param:
        return f"{t.endpoint.method} {t.endpoint.url} [{t.param.name}]"
    if t.endpoint:
        return f"{t.endpoint.method} {t.endpoint.url}"
    return t.host
