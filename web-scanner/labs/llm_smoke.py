"""Claude API 연결 확인 (요청 1회, 아주 짧은 질문).

스캔 전체를 돌리기 전에 키·모델·SDK 가 제대로 붙는지만 본다.
키는 webscanner/.env 에서 읽고, 화면에는 절대 출력하지 않는다.

사용법:  python labs/llm_smoke.py            (scope 의 llm 설정 대신 기본 모델 사용)
         python labs/llm_smoke.py --model claude-opus-5-5
         python labs/llm_smoke.py --provider ollama --model qwen3:14b   (로컬, 키 필요 없음)
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # webscanner 폴더를 import 경로에

from scanner.config import LLMConfig  # noqa: E402
from scanner.llm.provider import get_provider  # noqa: E402
from scanner.localenv import load_local_env  # noqa: E402


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:
            pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", choices=["claude", "ollama"], default="claude")
    ap.add_argument("--model", default=None)
    ap.add_argument("--effort", default="low")
    args = ap.parse_args()

    if args.provider == "ollama":
        import time
        model = args.model or "qwen3:14b"
        print(f"[*] Ollama 모델 {model} (127.0.0.1:11434)")
        provider = get_provider(LLMConfig(provider="ollama", model=model))
        t = time.time()
        answer = provider.ask('다음 JSON 을 그대로 출력하라. 설명 없이: {"items": ["ok"]}')
        if answer is None:
            raise SystemExit("[!] 응답 없음 — Ollama 가 켜져 있는지, 모델을 받았는지(ollama list) 확인하세요.")
        print(f"[*] 응답 ({time.time() - t:.1f}초): {answer.strip()[:80]}")
        print("[*] 연결 정상")
        return
    args.model = args.model or LLMConfig.model
    names = load_local_env()
    import os
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("[!] ANTHROPIC_API_KEY 가 없습니다. webscanner/.env 에 키를 적어 주세요 (채팅·노트에는 쓰지 말 것).")
    print(f"[*] 키 읽음: {'.env' if 'ANTHROPIC_API_KEY' in names else '환경변수'}  (값은 표시하지 않음)")
    print(f"[*] 모델 {args.model} · effort {args.effort}")

    provider = get_provider(LLMConfig(provider="claude", model=args.model, effort=args.effort))
    answer = provider.ask('다음 JSON 배열을 그대로 출력하라. 설명 없이 배열만: ["ok"]')
    if answer is None:
        raise SystemExit("[!] 응답 없음 — 위의 [LLM] 메시지를 확인하세요 (키 오류·권한·네트워크·거절).")
    print(f"[*] 응답: {answer.strip()[:80]}")
    print("[*] 연결 정상")


if __name__ == "__main__":
    main()
