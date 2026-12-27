# Active Directory 공격 (GOAD-Light)

GOAD-Light 랩에서 정찰부터 포레스트 장악까지 이어지는 공격 킬체인을 단계별로 정리한다.
널 세션 열거 → AS-REP Roasting → Kerberoasting → 자격증명 탈취 → child-to-parent 트러스트 공격 → DCSync/Golden Ticket.

- [GOAD-Light 전체 킬체인](goad-light-killchain.md) — 정찰부터 Forest 장악·Golden Ticket까지 11단계
- [AD 모의해킹·GOAD 노트](ad-pentest-notes.md) — ATT&CK 흐름 중심 학습법, Child-to-Parent·Golden Ticket·Kerberoasting 실습과 방어 매핑

> 전 과정은 로컬에 직접 구축한 GOAD-Light 랩에서 수행했다.
