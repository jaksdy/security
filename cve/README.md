# CVE / 오픈소스 취약점 분석

AI(LLM)를 리서치 보조로 적극 활용해 오픈소스 취약점을 분석하고 책임 있게 공개한 기록. 공통 방법론은 **과거 패치(1-day diff)를 few-shot으로 활용한 variant analysis** + **추측 대신 직접 실행·측정 검증**이다.

| 건 | 상태 | 내용 |
|---|---|---|
| [eml_parser — punycode DoS](eml-parser-punycode-dos.md) | **공개 완료** (GHSA-hq2v-5mvc-g686, v4.7.0 수정) | 알고리즘 복잡도 DoS(CWE-407), reporter 크레딧 |
| [GPTCache — 인증 설계 약점](gptcache-research-process.md) | 진행 중 (공개 전) | 과정만 기록, 취약 지점·PoC 비공개 |

> 미공개 취약점의 취약 위치·재현 코드는 공식 공개가 확정된 뒤에만 싣는다.

## 방법론 & 리서치 자료

AI 보조 CVE 헌팅의 5단계 워크플로우(대상 선정 → 코드 분석 → 오탐 제거 → 공개/CVE 신청 → 리포트)와, 그 과정에서 수집·분석한 실제 자료.

- [report-template.md](report-template.md) — 최종 CVE 리포트 작성 양식
- **방법론** — [대상 선정 가이드](research/대상%20선정%20가이드.md) · [코드 분석 워크플로우](research/코드%20분석%20워크플로우.md) · [오탐 제거 체크리스트](research/오탐%20제거%20체크리스트.md) · [공개 및 CVE 신청 경로](research/공개%20및%20CVE%20신청%20경로.md) · [전체 프로세스 플로우차트](research/전체%20프로세스%20플로우차트.md)
- **1-day diff 모음** (과거 CVE 패치를 verbatim XML로 정리한 few-shot 자료) — [Django](research/Django%201-day%20diff%20모음.md) · [FastAPI·Starlette](research/FastAPI-Starlette%201-day%20diff%20모음.md) · [justhtml](research/justhtml%201-day%20diff%20모음.md) · [xmldom](research/xmldom%201-day%20diff%20모음.md) · [eml_parser](research/eml_parser%201-day%20diff%20모음.md)
- **Variant analysis** (few-shot diff를 넣어 같은 패턴을 다른 지점에서 찾는 단계) — [eml_parser — punycode DoS 발견](research/eml_parser%20Variant%20analysis%20—%20punycode%20DoS%20발견.md) · [Django·FastAPI (결과 없음)](research/Variant%20analysis%20—%20Django·FastAPI%20(결과%20없음).md) · [justhtml (결과 없음)](research/Variant%20analysis%20—%20justhtml%20(결과%20없음).md)

> "결과 없음" 라운드도 그대로 남겼다 — 오탐을 걸러내고 **확실한 것 하나만 검증해 제출**한다는 원칙의 기록이다.
