# CVE / 오픈소스 취약점 분석

AI(LLM)를 리서치 보조로 적극 활용해 오픈소스 취약점을 분석하고 책임 있게 공개한 기록. 공통 방법론은 **과거 패치(1-day diff)를 few-shot으로 활용한 variant analysis** + **추측 대신 직접 실행·측정 검증**이다.

| 건 | 상태 | 내용 |
|---|---|---|
| [eml_parser — punycode DoS](eml-parser-punycode-dos.md) | **공개 완료** (GHSA-hq2v-5mvc-g686, v4.7.0 수정) | 알고리즘 복잡도 DoS(CWE-407), reporter 크레딧 |
| [GPTCache — 인증 설계 약점](gptcache-research-process.md) | 진행 중 (공개 전) | 과정만 기록, 취약 지점·PoC 비공개 |

> 미공개 취약점의 취약 위치·재현 코드는 공식 공개가 확정된 뒤에만 싣는다.
