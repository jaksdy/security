# 🛡️ 탐지 홈랩 프로젝트 (SIEM·EDR·AV)

공격(모의해킹)으로 쏜 행위가 방어 쪽 로그·탐지에 어떻게 남는지를 **한 환경에서 직접 보는** purple team 사격장. 구축 과정은 캡쳐 포함 시간순으로 [구축 과정](구축%20과정.md)에, 완성된 구성·탐지 매핑은 이 노트와 정리 노트에 남긴다.

## 최종 목적
한 줄: **"내가 쏜 공격 → 어떤 텔레메트리/알럿이 뜨는지를 눈으로 본다."**

산출물:
1. **디텍션 리터러시** — Kerberoast는 4769가 어떻게 뜨고, LSASS 덤프는 Defender가 잡는데 어떤 우회는 안 잡히는지를 추측이 아니라 경험으로 안다.
2. **보고서 품질** — 진단 보고서에 "이 행위는 ○○ 탐지에 걸림/안 걸림"을 근거 있게 쓴다.
3. **포트폴리오** — purple team 역량(요즘 값나가는 영역).
4. **재사용 사격장** — 스냅샷 떠두고 계속 공격 연습하는 개인 랩.

## 확정 스택

| 역할 | 도구 | 비고 |
|---|---|---|
| 텔레메트리 | **Sysmon** (SwiftOnSecurity config) | 윈도우 기본 로그가 못 잡는 상세 이벤트 |
| SIEM + EDR | **Elastic Security** (Elastic Defend) | SIEM·EDR·ATT&CK 매핑 탐지룰 무료 포함 |
| AV | **Windows Defender**(기본) + ClamAV(선택) | Defender 켜두면 탐지 로그가 SIEM으로 유입 |
| 공격자 | **Kali** | 공격 발사 |
| (선택) NIDS | Suricata/Zeek, Security Onion | Phase 4 |

> Splunk+Sysmon 블로그 방향도 봤지만, EDR까지 한 번에 되는 Elastic로 확정. Splunk는 안 올림.

## 아키텍처 (VMware Workstation Pro, 로컬 PC 기준 RAM 32GB)

```mermaid
flowchart LR
    K["Kali<br/>공격자 4GB"]:::atk
    DC["Win Server 2022<br/>DC 4GB<br/>Sysmon+Agent+Defender"]:::win
    WS["Win 10/11<br/>워크스테이션 4GB<br/>Sysmon+Agent+Defender"]:::win
    ES["Ubuntu 22.04<br/>Elastic 서버 8GB<br/>SIEM+EDR 대시보드"]:::siem
    K -. 공격 .-> DC
    K -. 공격 .-> WS
    DC -- 로그/EDR --> ES
    WS -- 로그/EDR --> ES
    classDef atk fill:#301515,stroke:#bf4b4b,color:#e6edf3;
    classDef win fill:#15233a,stroke:#4b7bbf,color:#e6edf3;
    classDef siem fill:#15301f,stroke:#4bbf8a,color:#e6edf3;
```

- 전부 **Host-only 격리망(예: VMnet10)** 에 배치. 공격 트래픽이 집 공유기로 새지 않게. (기존 VulnHub 랩 대역과 겹치지 않게 별도 대역 권장)
- 설치 등 인터넷 필요 단계에서만 잠깐 NAT, 공격 실습 시 Host-only.
- 자원 합계 ≈ 20GB → 32GB에서 4대 동시 가동 쾌적.

## 자원 배분

| VM | OS | RAM | vCPU | 디스크 |
|---|---|---|---|---|
| Elastic 서버 | Ubuntu Server 22.04 | 8GB | 4 | 60GB |
| DC | Windows Server 2022 (평가판) | 4GB | 2 | 50GB |
| 워크스테이션 | Windows 10/11 Enterprise (평가판) | 4GB | 2 | 50GB |
| Kali | Kali (VMware 이미지) | 4GB | 2 | 40GB |

## 이미지 다운로드 (전부 무료)
- Ubuntu Server 22.04 LTS
- Windows Server 2022 평가판 — MS Evaluation Center (180일)
- Windows 10/11 Enterprise 평가판 — MS Evaluation Center
- Kali — 공식 사전 빌드 VMware 이미지

## Phase 로드맵

| Phase                 | 하는 일                                                              | "다 됐다"의 기준                             | 상태   |
| --------------------- | ----------------------------------------------------------------- | -------------------------------------- | ---- |
| **1. 탐지 파이프라인**       | Elastic 서버 + Sysmon + Defender 연동                                 | Kibana에서 엔드포인트 로그 실시간 확인, EICAR 테스트 탐지 | ⬜ 예정 |
| **2. AD 환경**          | DC + 워크스테이션 도메인 조인, 전 호스트 에이전트                                    | 작은 도메인이 실제로 돌아감                        | ⬜ 예정 |
| **3. 공격→탐지 루프** ⭐     | Kali로 Kerberoast·AS-REP·PtH·LSASS·DCSync·수평이동 → Elastic 탐지룰 발동 관찰 | **"공격 → 텔레메트리 → 알럿 떴나?" 매핑표** 완성       | ⬜ 예정 |
| **4. 디텍션 엔지니어링** (선택) | 안 걸린 공격용 커스텀 룰, OPSEC 우회 실험, NIDS 추가                              | 조용히 공격도 하고 잡는 룰도 만든다                   | ⬜ 선택 |

> **목표 도달점은 Phase 3.** 여기까지 오면 공격-탐지 한 바퀴가 돌아 그 자체로 완결. Phase 4는 블루팀 심화 선택.

## 캡쳐·기록 방침
- **구축 과정**(시간순 실행 로그 + 캡쳐)과 **정리**(완성 구성·탐지 매핑)를 분리해서 남긴다.
- 캡쳐는 내용에 맞게 필요한 장면만 — 고정 체크리스트 재사용 X. 각 단계에서 캡쳐 포인트를 그때그때 표시.
- 이미지는 **표준 마크다운 문법**(`![설명](screenshots/파일명.png)`)으로 — GitHub에서도 보이게.

## Phase 3 매핑 대상 (전 단계 완료 후 채움)
Kerberoasting(4769) · AS-REP Roasting · Pass-the-Hash · LSASS 덤프(Sysmon Event 10) · DCSync(4662) · PsExec 수평이동(Event 1 / 7045) — 각각 "어떤 룰/이벤트가 떴나, 안 떴나" 기록.

관련: [구축 과정](구축%20과정.md) · [../active-directory/](../active-directory/) · [../learning/](../learning/)
