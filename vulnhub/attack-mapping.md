# VulnHub 실습 — MITRE ATT&CK 매핑 인덱스

완료한 머신의 침투 단계를 MITRE ATT&CK(Enterprise) 전술(Tactic)·기법(Technique)에 매핑한 인덱스. 머신별 상세 매핑은 각 풀이 글의 ATT&CK 섹션에 있다.

## 매핑 원칙
- **직접 매핑이 원칙.** 각 단계의 "수행 내용"을 [attack.mitre.org](https://attack.mitre.org/matrices/enterprise/)에서 찾아 전술·기법 ID로 매핑한다.
- 기법 하나에 여러 ID가 후보면 가장 구체적인 서브기법(`T1110.002`처럼 `.00x` 붙은 것)으로 적는다.
- 한 단계가 여러 전술에 걸치면 전술별로 나눠 적는다.
- 매핑을 [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)에 레이어로 올리면 학습 범위를 한눈에 볼 수 있다. (AD 실습에서는 같은 방식으로 레이어 JSON을 만들어 `../active-directory/`에 남겼다.)

## 참고 — ATT&CK Enterprise 전술 목록 (빠른 참조용)
| Tactic ID | 이름 | 한줄 설명 |
|---|---|---|
| TA0043 | Reconnaissance | 타깃 정보 수집 (스캔, OSINT) |
| TA0042 | Resource Development | 공격에 쓸 인프라·도구 준비 |
| TA0001 | Initial Access | 최초 접근 획득 |
| TA0002 | Execution | 코드/명령 실행 |
| TA0003 | Persistence | 접근 유지 |
| TA0004 | Privilege Escalation | 권한 상승 |
| TA0005 | Defense Evasion | 탐지/방어 우회 |
| TA0006 | Credential Access | 계정정보 탈취 |
| TA0007 | Discovery | 시스템/네트워크 정보 열거 |
| TA0008 | Lateral Movement | 횡적 이동 |
| TA0009 | Collection | 데이터 수집 |
| TA0011 | Command and Control | C2 채널 |
| TA0010 | Exfiltration | 데이터 유출 |
| TA0040 | Impact | 가용성·무결성 훼손 |

> boot2root 류 실습은 보통 **Reconnaissance → Initial Access/Execution → Discovery → (Credential Access) → Privilege Escalation** 범위에 집중되고, Lateral Movement·C2·Exfiltration·Impact는 단일 호스트라 잘 안 나온다.

## 머신별 매핑 (각 풀이 글의 ATT&CK 섹션 참고)
| 머신 | 풀이 글 | Navigator 레이어 |
|---|---|---|
| Basic Pentesting 1 | [basic-pentesting-1.md](basic-pentesting-1.md) | — |
| DC-1 | [dc-1.md](dc-1.md) | — |
| Kioptrix Level 1 | [kioptrix-level-1.md](kioptrix-level-1.md) | — |
| Kioptrix Level 2 | [kioptrix-level-2.md](kioptrix-level-2.md) | [레이어 JSON](kioptrix-level-2-attack-layer.json) + 매핑 지도 |
| Kioptrix Level 3 | [kioptrix-level-3.md](kioptrix-level-3.md) | [레이어 JSON](kioptrix-level-3-attack-layer.json) + 매핑 지도 |

> 레이어 JSON은 [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)에서 *Open Existing Layer*로 바로 열어볼 수 있다. 각 풀이 글에 같은 매핑을 캡처한 지도 이미지도 함께 실었다.
