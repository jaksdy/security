# webscanner 설계 메모

규칙 기반 점검 엔진에 LLM을 플러그인으로 붙인 블랙박스 웹 취약점 스캐너. 개인 학습·연구용으로 시작해 실무 보안 점검까지 염두에 둔 도구.

## 개발 방침

- 작은 단위로 진행하고, 결과 데이터 구조를 바꾸면 `scanner/report.py`와 `tests/test_report.py`도 함께 맞춘다.
- API 키는 `.env`에만 둔다. 코드·로그에 값을 남기지 않는다.
- 테스트: `python -m pytest -q`.

## 설계 원칙

- 판정 구조 v2: 증거 없는 판정은 하지 않는다. 등급은 `proven` / `ai_judged` / `signal`, "안전" 결론은 내지 않고 미검출과 시도 기록을 남긴다.
- LLM 없이도 동작해야 한다. LLM이 제안한 입력은 점검별 허용 목록을 통과해야 보낸다.
- 스코프 가드는 코드로 강제한다. 파괴·유출 입력은 보내지 않는다.
- 점검 기준: OWASP Top 10:2025 + 주요정보통신기반시설 상세가이드 2026(Web Application). 목록은 `checks/web_checks.yaml`. 관리·정책 항목(BF·PR·AU)은 범위 밖.
- 외부 전송이 민감한 점검 대상에는 응답 조각이 밖으로 나가지 않도록 로컬 LLM(Ollama)을 쓴다.

## 연습 대상 (Docker, 로컬 전용)

DVWA 4280 · SSRF 랩 4290 · JW SHOP 4300 · Juice Shop 3000. 실측 뒤 `labs/reset_dvwa.py`, `labs/reset_shop.py`로 정리한다.

## 할 일

진행 중인 개선 항목은 `TODO.md` 참고.
