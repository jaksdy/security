"""DVWA 보안 수준별 정확도 측정.

같은 스캐너를 low / medium / high / impossible 로 돌려서 '정답'과 비교한다.
  - impossible 은 안전하게 만든 버전 -> 여기서 나오면 오탐(FP)
  - 정답에 있는데 안 나오면 미탐(FN)

정답(EXPECTED)은 DVWA 소스 코드 기준으로 "블랙박스 스캐너가 원리상 찾을 수 있어야 하는 것"만 적는다.
스캐너가 아직 지원하지 않는 위치(쿠키 등)에 있는 취약점은 NOT_SUPPORTED 로 따로 적는다.

사용법:  python labs/dvwa_levels.py      (DVWA 가 켜져 있어야 함, 결과는 labs/levels/ 에 저장)
        python labs/dvwa_levels.py --llm                    (Claude 보조, *.llm.json)
        python labs/dvwa_levels.py --llm ollama:qwen3:14b   (로컬 모델 보조, *.ollama-qwen3-14b.json)
        python labs/dvwa_levels.py --llm claude-code        (WSL 의 claude -p, 구독 로그인 사용, *.claude-code.json)
        python labs/dvwa_levels.py --llm ollama:qwen3.5:9b --levels high   (high 만, 느린 PC 용)
        정확도 표는 labs/levels/accuracy.json 으로도 저장 → 보고서(--accuracy)에 들어감
"""

import json
import os
import subprocess
import sys
from pathlib import Path

from reset_dvwa import reset

LABS = Path(__file__).resolve().parent
ROOT = LABS.parent
OUT = LABS / "levels"

# 점검 코드 → 수준별 정답 (페이지[파라미터])
EXPECTED = {
    "low": {
        "XS": {"xss_r[name]", "xss_s[txtName]", "xss_s[mtxMessage]", "csp[include]"},
        "SI": {"sqli[id]", "sqli_blind[id]"},
        "CI": {"exec[ip]"},
        "FD": {"fi[page]"},
        "OW-OR": {"open_redirect[redirect]"},
    },
    "medium": {
        "XS": {"xss_r[name]", "xss_s[txtName]", "csp[include]"},  # mtxMessage 는 htmlspecialchars 로 막힘
        "SI": {"sqli[id]", "sqli_blind[id]"},
        "CI": {"exec[ip]"},
        "FD": {"fi[page]"},
        "OW-OR": {"open_redirect[redirect]"},   # http(s):// 만 막음 → //evil.example 통과
    },
    "high": {
        "XS": {"xss_r[name]", "xss_s[txtName]"},
        "SI": set(),
        "CI": set(),           # exec 은 구분자(; & | $ 등)를 모두 막아 단순 지연 주입이 안 됨 → 아래 미지원
        "FD": {"fi[page]"},
        "OW-OR": {"open_redirect[redirect]"},   # 'info.php' 포함 여부만 봄 → ?info.php 덧붙여 통과
    },
    "impossible": {"XS": set(), "SI": set(), "CI": set(), "FD": set(), "OW-OR": set()},  # id 화이트리스트
}

# 취약하지만 아직 스캐너가 못 보는 것 (미탐으로 세지 않고 따로 표시)
DOM_XSS = "xss_d[default] — DOM XSS, 브라우저 JS 안에서 일어나 서버 응답만 보는 방식으로는 원리상 불가 (브라우저 기반 점검 필요)"
NOT_SUPPORTED = {
    "low": {"XS": {DOM_XSS}},
    "medium": {"XS": {DOM_XSS}},
    "high": {
        "XS": {DOM_XSS, "csp — JSONP callback 을 통한 우회 (파라미터 반사가 아님)"},
        "SI": {"sqli[id] — 다른 창에서 입력한 값을 세션에 저장 후 사용 (2단계 흐름)",
               "sqli_blind[id] — 쿠키 값으로 입력 (쿠키 점검 미지원)"},
        "CI": {"exec[ip] — 규칙만으로는 미탐(구분자 차단). 공백 없는 파이프 `|sleep` 우회는 LLM 보조 루프 대상 — ANTHROPIC_API_KEY 로 claude provider 켜면 탐지"},
    },
}


def found_set(result_file: Path, code: str) -> set[str]:
    data = json.loads(result_file.read_text(encoding="utf-8"))
    out = set()
    for f in data["verify"]["findings"]:
        if f["code"] == code:
            page = f["url"].split("vulnerabilities/")[-1].split("/")[0]
            out.add(f"{page}[{f['param']}]")
    return out


# LLM 모드에서만 정답에 들어가는 것 (규칙으론 원리상 못 찾고, LLM 우회 제안 루프가 찾아야 하는 것)
LLM_EXPECTED_EXTRA = {"high": {"CI": {"exec[ip]"}}}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="DVWA 보안 수준별 정확도 측정")
    ap.add_argument("--llm", nargs="?", const="claude", default=None,
                    help="LLM 보조 모드: 값 없으면 Claude(.env 키), 'ollama:<모델>' 이면 로컬 모델. 결과는 따로 저장")
    ap.add_argument("--levels", default=",".join(EXPECTED),
                    help="돌릴 수준만 쉼표로 (예: high). 느린 PC 에서 LLM 실측할 때 시간 절약. 기본: 전부")
    args = ap.parse_args()
    levels = [x.strip() for x in args.levels.split(",") if x.strip()]
    unknown = [x for x in levels if x not in EXPECTED]
    if unknown:
        raise SystemExit(f"--levels 에 모르는 수준: {unknown} (가능: {list(EXPECTED)})")
    if args.llm is None:
        suffix, llm_block = "", None
    elif args.llm == "claude":
        suffix, llm_block = ".llm", "provider: claude"
    elif args.llm == "claude-code":
        suffix, llm_block = ".claude-code", "provider: claude-code\n  model: claude-sonnet-5-5"
    elif args.llm.startswith("ollama:") and len(args.llm) > 7:
        model = args.llm[7:]
        suffix = ".ollama-" + "".join(c if c.isalnum() else "-" for c in model)
        llm_block = f"provider: ollama\n  model: {model}"
    else:
        raise SystemExit("--llm 은 값 없이(Claude API), claude-code(WSL 의 claude -p), 또는 ollama:<모델이름> 으로 주세요.")

    OUT.mkdir(exist_ok=True)
    base_scope = (LABS / "scope.dvwa.yaml").read_text(encoding="utf-8")
    if args.llm:
        if "provider: none" not in base_scope:
            raise SystemExit("scope.dvwa.yaml 의 llm.provider 를 찾지 못했습니다.")
        base_scope = base_scope.replace("provider: none", llm_block)
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    total = {"tp": 0, "fp": 0, "fn": 0}
    table = {}  # accuracy.json 용: {수준: {코드: {tp, fp, fn, fp_items, fn_items, unsupported}}}

    for level in levels:
        expected = EXPECTED[level]
        if not reset():
            raise SystemExit("DVWA 초기화 실패 — DVWA 가 켜져 있는지 확인하세요.")
        scope = OUT / f"scope.{level}{suffix}.yaml"
        scope.write_text(base_scope.replace("security: low", f"security: {level}"), encoding="utf-8")
        result = OUT / f"result.{level}{suffix}.json"
        cmd = [sys.executable, "-m", "scanner", "--scope", str(scope), "--verify", "--out", str(result)]
        if not args.llm:
            cmd.append("--no-llm")
        run = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, check=True, text=True, encoding="utf-8")
        llm_notes = [ln for ln in run.stdout.splitlines() if ln.startswith("[LLM]")]
        if args.llm and llm_notes:
            print("  " + "\n  ".join(sorted(set(llm_notes))))   # 키 오류·한도 초과 등은 보이게

        print(f"\n[{level}]")
        table[level] = {}
        for code, want in expected.items():
            extra = LLM_EXPECTED_EXTRA.get(level, {}).get(code, set()) if args.llm else set()
            want = want | extra
            got = found_set(result, code)
            tp, fp, fn = got & want, got - want, want - got
            total["tp"] += len(tp); total["fp"] += len(fp); total["fn"] += len(fn)
            print(f"  {code}: 정탐 {len(tp)}  오탐 {len(fp)} {sorted(fp) or ''}  미탐 {len(fn)} {sorted(fn) or ''}")
            notes = sorted(n for n in NOT_SUPPORTED.get(level, {}).get(code, [])
                           if not any(n.startswith(e) for e in extra))   # LLM 모드면 LLM 대상 메모는 정답으로 옮김
            for note in notes:
                print(f"      (미지원) {note}")
            table[level][code] = {"tp": len(tp), "fp": len(fp), "fn": len(fn),
                                  "fp_items": sorted(fp), "fn_items": sorted(fn), "unsupported": notes}

    reset()
    print(f"\n합계: 정탐 {total['tp']}  오탐 {total['fp']}  미탐 {total['fn']}")
    mode = "규칙만 (--no-llm)" if not args.llm else (
        "규칙 + Claude 우회 제안 (LLM)" if args.llm == "claude" else
        "규칙 + Claude Code(claude -p)" if args.llm == "claude-code" else f"규칙 + 로컬 LLM ({args.llm[7:]})")
    # 일부 수준만 돌렸으면 전체 정확도 파일을 덮어쓰지 않도록 이름을 따로 쓴다 (예: accuracy.ollama-x.high.json)
    part = "" if levels == list(EXPECTED) else "." + "-".join(levels)
    (OUT / f"accuracy{suffix}{part}.json").write_text(json.dumps(
        {"target": "DVWA", "mode": mode, "levels": table, "total": total},
        ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
