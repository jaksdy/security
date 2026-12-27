# 🏰 GOAD-Light 완전 정복 — 첫 침투부터 포레스트 장악까지

> 맨 처음 `nmap` 스캔부터 Forest 완전 장악 + Golden Ticket(영구 지속성)까지 11단계. 각 단계는 **관찰 → 판단 → 행동 → 다음 단서**로 정리했다.
> GOAD-Light는 직접 구축한 Active Directory 실습 랩이다.

## 0. 먼저 알아야 할 5가지 (회사 건물 비유)
- **① Active Directory(AD)** = 회사의 중앙 출입·인사 시스템. Windows 회사망의 심장.
- **② 도메인 / 도메인 컨트롤러(DC)** = 하나의 조직 단위 / 그 본부 서버. 로그인·비번·권한이 다 모여 공격의 최종 목표.
- **③ 포레스트(Forest)** = 여러 도메인을 묶은 가장 바깥 울타리. 꼭대기 그룹 = **Enterprise Admins**(모든 지사 마스터키).
- **④ 트러스트(Trust)** = 두 도메인이 서로 신분증을 믿어주는 약속. 부모-자식은 자동·양방향 → 공격 통로.
- **⑤ Kerberos 티켓** = 출입증. 로그인 시 **TGT**(마스터 출입증) → 그걸로 **TGS**(개별 방 열쇠). 이 체계를 속이는 게 고급 AD 공격.

> **왜 해시를 훔치나?** Windows는 비번 원문 대신 **해시**로 저장하는데, NTLM/Kerberos는 해시만 있어도 로그인됨(=Pass-the-Hash). 그래서 해시를 노린다.

## 1. 전장 지도

![실습 지형도](images/goad-01-lab-map.png)

| 호스트 | 도메인 | IP | 역할 |
|---|---|---|---|
| KINGSLANDING (부모 DC) | sevenkingdoms.local (루트) | .10 | Enterprise Admins 보유 = **최종 목표** |
| WINTERFELL (자식 DC) | north.sevenkingdoms.local | .11 | **여기부터 발을 들임** |
| CASTELBLACK | north 멤버 | .22 | 멤버 서버(MSSQL) |
| 공격자 | — | .100 | Kali |

부모·자식은 끊을 수 없는 **양방향 트러스트**. 목표 = 자식 장악 → 트러스트 타고 부모(=Forest) 장악.

## 2. 전체 타임라인

```mermaid
flowchart TD
    A["1. 정찰 nmap<br/>호스트·포트 → AD 확정"]:::info
    B["2. 열거 SMB 익명<br/>사용자 10명 + 평문 Heartsbane"]:::info
    C["3. 자격증명 AS-REP+SYSVOL<br/>brandon.stark 크랙"]:::cred
    D["4. 측면이동 psexec<br/>CASTELBLACK SYSTEM 셸"]:::move
    E["5. 덤핑 secretsdump<br/>MSCache2 → sql_svc"]:::cred
    F["6. BloodHound<br/>north→부모 트러스트 경로 확인"]:::info
    G["7. DCSync<br/>트러스트키 SEVENKINGDOMS$ 탈취"]:::cred
    H["8. raiseChild<br/>SID 519 삽입 티켓 위조 → 부모 관리자"]:::own
    I["9. 루트 NTDS 덤프<br/>krbtgt 획득 = Forest 장악"]:::own
    J["10. Golden Ticket<br/>krbtgt 위조 TGT = 영구 지속성"]:::own
    K["11. Kerberoasting<br/>jon.snow 크랙"]:::cred
    A-->B-->C-->D-->E-->F-->G-->H-->I-->J-->K
    classDef info fill:#13273a,stroke:#5aa9f0,color:#e6edf3;
    classDef cred fill:#301616,stroke:#f0695a,color:#e6edf3;
    classDef move fill:#1f1630,stroke:#b98cf0,color:#e6edf3;
    classDef own fill:#1f1a10,stroke:#e0b341,color:#e6edf3;
```

## 3. 단계별 상세

### 1) 정찰 — nmap (T1595 · T1046)
- **관찰→판단→행동→단서**: 포트 스캔 → 88·389·445 열림 = DC다 → `nmap -sV` → 호스트/도메인명 확보.
- 포트 치트: **88** Kerberos · **389/636** LDAP · **445** SMB · **3268** 글로벌카탈로그 · **5985** WinRM.

### 2) 열거 — SMB 익명 세션 (T1087.002 · T1069.002)
- **null session**(아이디·비번 없이 손님 접속)으로 사용자/그룹 조회.
- `nxc smb <DC> -u '' -p '' --users`
- 🔑 사용자 10명 + **samwell.tarly 설명란 평문 "Heartsbane"**(설명/주석 필드는 꼭 본다).

### 3) 자격증명 공격 — AS-REP Roasting + SYSVOL (T1558.004 · T1552.006)
- **사전 인증(pre-auth)**이 꺼진 계정은 KDC가 비번으로 암호화된 AS-REP를 줌 → 오프라인 크랙.
- `impacket-GetNPUsers … -no-pass` → `hashcat -m 18200`. **brandon.stark 크랙**.
- **SYSVOL**(모두 읽는 그룹정책 공유)의 GPP cpassword는 MS 공개키로 복호화 가능.

### 4) 측면 이동 — psexec (T1021.002 · T1550.002)
- 자격증명 → 셸. `impacket-psexec`가 원격에 임시 서비스를 만들어 SYSTEM으로 실행. **Pass-the-Hash**(해시로 인증).
- 🔑 CASTELBLACK SYSTEM 셸.

### 5) 덤핑 — secretsdump (T1003.005)
- **MSCache2**(도메인 캐시 자격증명): 오프라인 로그인용으로 캐싱된 도메인 비번 해시 → 크랙.
- 🔑 **sql_svc** 계정 추가.

### 6) 경로 분석 — BloodHound (T1482 · T1018)
- 사용자·권한·트러스트를 그래프로. "Domain Admin까지 최단 경로"를 데이터로 확인.
- ⚠️ 트러블슈팅: `domains.json`의 Trusts 필드가 정수로 나와 업로드가 깨짐 → 문자열로 수정해야 트러스트 그래프가 표시됨.

### 7) DCSync — 트러스트 키 탈취 (T1003.006)

![DCSync](images/goad-03-dcsync.png)

- DC끼리 비번 변경을 **복제**로 주고받음(DRSUAPI/GetNCChanges). DCSync = "나도 DC야" 하고 복제를 요청해 임의 계정 해시를 획득. **파일을 심지 않아 조용하다**.
- 트러스트 키 = 부모·자식 공유 비밀. 자식 DB엔 부모를 가리키는 **SEVENKINGDOMS$** 계정으로 저장.

### 8) raiseChild — 티켓 위조 (T1134.005)

![raiseChild](images/goad-04-raisechild.png)

- 내부 4단계: ① 트러스트키 + 부모 EA SID 수집 → ② 부모용 inter-realm 티켓 위조 → ③ PAC의 **SID History**에 **Enterprise Admins(519)** 삽입 → ④ 부모 KDC가 서명을 믿고 관리자 TGS 발급.
- **SID History**는 원래 마이그레이션용 기능인데 상위 SID를 위조 삽입한다. 같은 Forest는 **SID 필터링이 기본 OFF**라 통한다.
- 🔑 부모 sevenkingdoms Administrator NT 해시 = 사실상 Forest 관리자.

### 9) 루트 NTDS.dit 전체 덤프 (T1003.003 · T1003.006)
- NTDS.dit = 도메인 모든 계정 해시가 든 비밀번호 금고. 부모 관리자 권한으로 DCSync.
- ⚠️ psexec는 **Defender가 업로드 바이너리를 즉시 삭제**해 실패 → secretsdump(DRSUAPI, 업로드 없음)로 우회.
- 🔑 **krbtgt 포함 루트 전체 해시** = 🏆 Forest 완전 장악.

### 10) Golden Ticket — 지속성 (T1558.001 · T1550.003)
- **krbtgt 해시로 TGT 위조**. KDC 없이 직접 서명 → 비번을 바꿔도 유효 = 영구 백도어.
- 성공 지문: `klist`의 TGT 수명 **10년**(정상 ~10h).

### 11) Kerberoasting (T1558.003)
- 아무 도메인 계정이나 SPN의 TGS를 요청할 수 있음 → 티켓이 서비스계정 비번 해시로 암호화 → 오프라인 크랙.
- `impacket-GetUserSPNs … -request` → `hashcat -m 13100 … -r best64.rule`.
- 🔑 SPN 중 **jon.snow** 크랙(sql_svc는 강한 비번으로 미크랙). jon.snow는 **constrained delegation** 보유 → 다음 위임 공격 타깃.

## 4. MITRE ATT&CK 맵 (전술별, ✅=이번 사용 / 단계#)

![ATT&CK 맵](images/goad-05-attack-map.png)

| 전술 | 사용한 기법 | 참고(다음 공부) |
|---|---|---|
| Reconnaissance | ✅ T1595 Active Scanning(1), T1046 Network Service Disc.(1) | |
| Discovery | ✅ T1087.002 Domain Account(2), T1069.002 Domain Groups(2), T1018 Remote System(6), T1482 Domain Trust(6) | |
| Credential Access | ✅ T1558.004 AS-REP(3), T1552.006 GPP/SYSVOL(3), T1003.005 Cached Creds(5), T1003.006 DCSync(7·9), T1003.003 NTDS(9), T1558.003 Kerberoasting(11) | T1110.003 Password Spraying |
| Lateral Movement | ✅ T1021.002 SMB/PsExec(4), T1550.002 Pass-the-Hash(4·9), T1550.003 Pass-the-Ticket(10) | T1021.006 WinRM |
| Priv. Escalation | ✅ T1134.005 SID-History Injection(8) | T1649 ADCS, T1484.002 Trust Modify |
| Persistence | ✅ T1558.001 Golden Ticket(10) | T1558.002 Silver Ticket, T1098 Account Manipulation |

## 5. 방어자 관점 (탐지)

| 공격 | 탐지 | 완화 |
|---|---|---|
| Kerberoasting/AS-REP | 4769/4768 RC4(0x17), 단시간 다수 SPN 요청 | gMSA(25자 랜덤), AES 강제, honeypot SPN |
| PtH/측면이동 | 4624(type 3/9), 비정상 PsExec 서비스 | LAPS, Tiered Admin |
| DCSync | 4662 — 비 DC의 복제 요청 | 복제 권한 최소화·감사 |
| SID History 위조 | 4769 비정상, 없는 계정의 티켓 | 트러스트 SID 필터링 |
| Golden Ticket | 비정상 TGT 수명(10년!), 4768 없이 쓰이는 TGT | **krbtgt 2회 리셋** |

## 6. 한 문장 요약

> 계정 0개 → 익명 열거로 사용자·평문비번 → 크랙으로 발판 → 멤버서버 셸 → 캐시 자격증명으로 확장 → BloodHound로 길 확인 → DCSync로 트러스트키 탈취 → "나는 부모 관리자" 가짜 티켓 위조 → 루트 NTDS(krbtgt) 덤프로 **Forest 완전 장악** → Golden Ticket으로 영구 지속성.

핵심 = **작은 정보가 다음 정보의 입장권이 되는 연쇄**.
