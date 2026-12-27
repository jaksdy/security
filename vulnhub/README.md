# VulnHub 풀이

VulnHub 취약 머신 풀이 모음. 각 글은 **정찰 → 취약점 식별 → 익스플로잇 → 권한 상승 → 정리** 흐름으로, 명령어와 판단 근거, MITRE ATT&CK 매핑을 함께 남겼다.

| 머신 | 핵심 기법 |
|---|---|
| [Kioptrix Level 1](kioptrix-level-1.md) | mod_ssl RCE(OpenFuck) → ptrace/kmod 로컬 루트, 공개 PoC 적응 |
| [Kioptrix Level 2](kioptrix-level-2.md) | SQLi 인증우회 → 커맨드 인젝션 → 커널 익스(sock_sendpage) |
| [Kioptrix Level 3](kioptrix-level-3.md) | LotusCMS RCE / Gallery SQLi 2벡터 → credential reuse → sudo ht |
| Kioptrix Level 4 | *(실습 진행 중)* |
| [DC-1](dc-1.md) | Drupalgeddon2 RCE → SUID find 권한 상승 |
| [Basic Pentesting 1](basic-pentesting-1.md) | ProFTPD 1.3.3c 백도어 → 즉시 root (공급망 변조) |

전체 침투 단계를 전술·기법으로 정리한 [MITRE ATT&CK 매핑 인덱스](attack-mapping.md)도 함께 둔다.

## 실습 방향

쉬운 머신부터 순서대로 root를 획득하며 정찰·침투·권한 상승 전체 흐름을 익히는 것이 목표다. 머신 선정은 대략 다음 순서로 넓혀 간다.

1. 입문: Basic Pentesting 1, DC-1, Kioptrix Level 1·2
2. 웹 침투: DC-2, Mr-Robot 1, PwnLab init, FristiLeaks
3. 권한 상승 중심: Kioptrix 1.1~1.3, Stapler, HackLAB Vulnix
4. 종합: DC-9, SkyTower, IMF

> 모든 머신은 로컬 호스트 전용 네트워크의 격리된 랩에서 실습했다. 글 안의 IP는 일반화해 표기했다.
