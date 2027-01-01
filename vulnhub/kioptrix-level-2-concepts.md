# Kioptrix Level 2 — 개념 Q&A


> 실습 중 떠오른 개념·방법론 질문과 답을 풀이 기록과 별도로 모아둔다. 다른 머신에서도 재사용할 수 있는 내용.

## Q1. 단계마다 쓰는 익스가 다른데, 어떻게 잘 찾나?

**핵심 원칙: 익스를 찾기 전에 열거(enumeration)부터.** 뭘 공격할지 정확히 특정한 다음 그에 맞는 걸 좁혀서 찾는다.

**흐름:** 열거(nmap / linpeas / LES) → 취약점 특정(버전·설정) → 좁혀서 검색(searchsploit / GTFOBins / msf) → 실행 전 검증(`-x`로 내용 확인)

### 단계별

- **초기 침투 (서비스 익스플로잇)** — "어떤 서비스가 어떤 버전인가"가 전부
  - `nmap -sV -sC <ip>` 로 서비스+버전 정확히 추출 (`-sV`가 핵심)
  - 그 버전 그대로 검색: `searchsploit <서비스명> <버전>`
  - `nmap --script vuln <ip>` 로 알려진 취약점 자동 스캔
  - Metasploit: `search type:exploit name:<서비스>` / `search cve:<연도>`

- **권한 상승 (LPE, Local Privilege Escalation)** — 자동 열거 스크립트가 판을 바꾼다
  - **linpeas.sh** — 커널/SUID/sudo/cron/설정 전부 스캔, 가능성 높은 항목을 색으로 표시
  - **linux-exploit-suggester (LES)** — `uname -a` 정보로 이 커널에 맞는 공개 익스 목록을 바로 뽑아줌 (커널 익스 상황의 정답지)
  - **pspy** — root가 돌리는 크론/프로세스 실시간 감시
  - 권한상승 5대 체크: **커널 익스 / SUID 바이너리 / sudo 권한 / 크론잡 / 취약한 서비스 설정**

- **SUID·sudo가 나오면 → GTFOBins** (gtfobins.github.io)
  - `find / -perm -4000` 이나 `sudo -l` 결과를 GTFOBins에서 검색 → 권한상승/쉘 탈출 레시피
  - 윈도우는 LOLBAS

### searchsploit 제대로 쓰기 (이번에 겪은 삽질 방지)

- 버전 문자열로 안 걸리면 **취약점 이름**으로 검색 (예: `sendpage`)
- `searchsploit -x <id>` — 실행 전 익스 내용 미리보기
- `searchsploit -m <id>` — ID로 바로 복사 (검색 건너뜀)
- 결과 많으면 `| grep -i local` 로 LPE만 필터

### Metasploit의 숨은 보석

- meterpreter 세션이 있으면 `run post/multi/recon/local_exploit_suggester` → 이 세션에서 바로 쓸 수 있는 LPE 익스 자동 추천

> 다음 머신부턴 쉘 잡자마자 **linpeas + linux-exploit-suggester** 둘 다 돌리기. 커널 익스 후보를 손으로 찾아 헤매는 시간이 확 준다.

---

## Q2. searchsploit과 msf, 뭐가 다른가? (거의 같아 보임)

본질적으로 다른 종류의 도구. "둘 다 익스를 다룬다"는 점만 겹칠 뿐 역할이 다르다.

- **searchsploit = 익스플로잇 "아카이브 검색기"**
  - Exploit-DB(전 세계 PoC 저장소)의 로컬 복사본을 검색
  - 하는 일: 날것의 소스코드(.c/.py/.rb)를 찾아주는 것까지. **실행은 안 해줌** → 직접 컴파일·업로드·실행
  - 이번 9545.c가 딱 이 경로

- **Metasploit = 익스플로잇 "실행 프레임워크"**
  - 엄선된 모듈 라이브러리를 설정해서 바로 실행까지 (`use` → 옵션 → `exploit`)
  - 페이로드(meterpreter), 리스너 자동 관리, 포스트 익스플로잇, 피벗팅 내장
  - 지난 DC-1의 Drupalgeddon2가 이 경로

### 한눈에

| | searchsploit | Metasploit |
|---|---|---|
| 정체 | 코드 아카이브 **검색** | 공격 **실행** 프레임워크 |
| 소스 | Exploit-DB (방대, 잡다한 PoC 포함) | msf 자체 모듈 (적지만 정제됨) |
| 실행 | ❌ 직접 | ✅ 자동 |
| 페이로드/쉘 관리 | 없음 | meterpreter, 핸들러 등 내장 |
| 커버리지 | 넓음 (최신·희귀 포함) | 좁지만 안정적 |

**비유:** searchsploit = 레시피 도서관(요리는 직접), Metasploit = 밀키트+주방(조리까지 됨).

**겹치는 지점:** 일부 Exploit-DB 항목은 그 자체가 msf 모듈(.rb). `searchsploit` 경로에 `metasploit`이 보이면 msf로도 쓸 수 있다는 뜻.

---

## Q3. 왜 이번엔 msf 안 쓰고 searchsploit으로 갔나?

이번엔 msf가 맞는 도구가 아니었다. 세 가지 이유:

1. **커널 로컬 익스는 "타깃에서 컴파일"이 본질** — sock_sendpage 같은 2007년 커널 익스는 타깃의 옛 gcc(3.4.6)로 직접 컴파일해야 함. msf에 이 빌드(2.6.9-55.EL)를 때리는 안정적 로컬 모듈이 사실상 없음.
2. **가진 게 meterpreter가 아니라 '맨 nc 쉘'이었음** — msf의 로컬 익스 모듈은 기존 세션(특히 meterpreter) 위에서 돌아감. 우리는 CI → `/dev/tcp` bash로 nc 리버스 쉘을 잡아서, msf로 하려면 쉘을 meterpreter로 변환하는 단계가 하나 더 필요했음. 어차피 수동 커널 익스로 끝낼 거면 불필요한 우회.
3. **초기 침투도 msf 대상이 아니었음** — SQLi 인증 우회 + CI는 웹앱 고유 로직 결함이라 "익스 모듈"이 존재하지 않음. 손으로 페이로드 짜서 진입.

### 대조 — DC-1에서는 왜 msf를 썼나?

DC-1은 Drupalgeddon2(CVE-2018-7600), msf에 깔끔한 원격 익스 모듈이 있는 유명 CVE. `use exploit/unix/webapp/drupal_drupalgeddon2` → 옵션 → `exploit` 로 meterpreter까지 한 방. msf가 빛나는 전형적 케이스.

### 판단 기준

| 상황 | 도구 |
|---|---|
| 유명 CVE에 msf 원격 모듈 존재 (DC-1 Drupal) | **msf** (원격 익스 + 쉘 자동) |
| 앱 고유 로직 결함 (Kioptrix SQLi/CI) | **수동** (msf 무관) |
| 구형 커널 로컬 익스, 타깃 컴파일 필요 (Kioptrix 커널) | **searchsploit** (날코드 수동) |

### 가장 간단한 멘탈 모델

> **"msf가 직접 뚫어서 준 쉘이면 → msf로 계속. 내가 수동으로 잡은 nc 쉘이면 → msf가 못 끼어드니 수동으로."**

기준은 "웹을 거쳤냐 아니냐"가 아니라 **"지금 내 쉘이 msf 세션(meterpreter)이냐, 맨손으로 잡은 nc 쉘이냐"**. 들어간 경로(웹이든 아니든)는 무관. (DC-1 Drupal도 웹앱 취약점이지만 msf가 전 과정을 쥐었기 때문에 msf 세션이었던 것.)

> 참고: nc 쉘도 원하면 나중에 meterpreter로 업그레이드해 msf에 물릴 수 있음. 다만 수동 커널 익스로 끝낼 거면 굳이 할 필요 없었음.

---

# ATT&CK 매핑 관련 Q&A

![Kioptrix 2 ATT&CK 매핑 지도](screenshots/attck-chain-map.png)

## Q4. 웹 취약점(SQLi·커맨드 인젝션)이 ATT&CK에 왜 안 보이나?

**핵심: ATT&CK은 "취약점 종류"가 아니라 "공격자 행위"를 분류한다.**

SQLi, Command Injection, XSS 같은 건 **취약점 분류(CWE)**다. ATT&CK에는 "SQL Injection" 테크닉이 없고, 대신 "그걸로 공격자가 **뭘 했나**(행위)"로 매핑한다. 그래서 취약점 이름으로 찾으면 안 나온다.

**변환 규칙:**
- 웹앱 취약점(SQLi·커맨드인젝션 등)으로 침투 → **T1190 Exploit Public-Facing Application** (Initial Access). SQLi든 명령 인젝션이든 다 여기 하나로 들어감 (취약점 종류로 안 쪼갬)
- 명령 실행 / 쉘 획득 → **T1059 Command and Scripting Interpreter**, bash니까 **T1059.004 Unix Shell** (Execution). "쉘"은 테크닉 이름이 아니라 명령 실행의 결과
- 커널 익스 권한상승 → **T1068 Exploitation for Privilege Escalation**

구분하고 싶으면 노트에 `T1190 (SQLi 인증우회 + OS 커맨드 인젝션)`처럼 **CWE를 괄호 병기**하면 됨.

### 전체 매핑 표

| 수행 내용 | Tactic | Technique | ID |
|---|---|---|---|
| nmap 호스트·서비스 스캔 | Reconnaissance | Active Scanning (.001 Scanning IP Blocks, .002 Vulnerability Scanning) | T1595 |
| SQLi 인증 우회 + ping 콘솔 커맨드 인젝션 | Initial Access | Exploit Public-Facing Application | T1190 |
| bash `/dev/tcp` 리버스 쉘 | Execution | Unix Shell | T1059.004 |
| `wget`으로 익스(9545.c) 다운로드 | Command and Control | Ingress Tool Transfer | T1105 |
| sock_sendpage 커널 익스 → root | Privilege Escalation | Exploitation for Privilege Escalation | T1068 |
| (선택) 타깃에서 `gcc` 컴파일 | Defense Evasion | Compile After Delivery | T1027.004 |

## Q5. Reconnaissance vs Discovery — 같은 host-only면 내부망 아닌가?

**가르는 기준은 네트워크 토폴로지(사설 IP/LAN 여부)가 아니라 "스캔 시점에 발판(foothold)이 있냐"다.**

| 기준 | Reconnaissance (T1595) | Discovery (T1046) |
|---|---|---|
| 시점 | **침투 전** (발판 없음) | **침투 후** (이미 쉘 있음) |
| 위치 | **내 공격 머신**에서 | **장악한 피해자 호스트**에서 |
| 예 | Kali에서 nmap으로 타깃 스캔 | apache 쉘 잡고 **거기서** 내부망 스캔 |

- Kali는 내 공격 머신이지 장악한 피해자 호스트가 아니고, 스캔 시점에 발판이 없었음 → 같은 host-only 세그먼트여도 **Reconnaissance / T1595**
- 같은 nmap이 **Discovery(T1046)**가 되는 건 → apache 쉘을 잡은 뒤 **Kioptrix 박스 안에서** 다른 머신을 스캔할 때. 이번 랩은 타깃이 하나라 그 단계가 없었음
- T1046 설명에도 "**시스템에 들여온 도구로** 스캔"이라 발판 전제가 깔려 있음

### 하위기법 — 둘 다 매핑

| 명령 | 하위기법 |
|---|---|
| `nmap -sn 192.168.x.0/24` (IP 대역 훑기) | T1595.001 Scanning IP Blocks |
| `nmap -sV -sC` (버전 식별로 취약 후보 탐색) | T1595.002 Vulnerability Scanning |

## Q6. searchsploit·익스 선택은 매핑 안 하나?

**안 한다. 원리: ATT&CK은 "피해자 환경에서 관측 가능한 공격자 행위"만 기술한다.** 방어자가 로그/텔레메트리로 볼 수 있는 것만 테크닉이 된다.

| 행위 | 실행 위치 | 타깃에 흔적? | 매핑 |
|---|---|---|---|
| nmap 스캔 | Kali | O (들어오는 트래픽) | T1595 ✓ |
| searchsploit 익스 검색 | Kali | **X** | **안 함** |
| 익스 선택·판단 / msf 콘솔 | Kali·머릿속 | X | 안 함 |
| SQLi·인젝션 진입 | → 타깃 | O | T1190 ✓ |
| 리버스 쉘 명령 | 타깃 | O | T1059 ✓ |
| `wget 9545.c` | 타깃 | O (새 파일/연결) | T1105 ✓ |
| 커널 익스 실행 | 타깃 | O | T1068 ✓ |

- **nmap은 왜 매핑?** 스캔은 타깃으로 패킷이 날아가 방화벽/IDS에 잡힘 → 관측 가능 → T1595. 즉 기준은 "공격자가 했냐"가 아니라 **"타깃에 흔적이 남냐"**
- **보너스:** `gcc`를 타깃에서 돌린 건 피해자 호스트에서 일어난 일이라 관측 가능 → "소스 전달 후 현지 컴파일"은 **T1027.004 Compile After Delivery** (Defense Evasion)에 형식상 해당. 랩에선 회피 의도가 아니니 "해당 가능" 메모 수준

### 한 줄 원칙

> ATT&CK은 **피해자가 볼 수 있는 것**만 기록한다. 공격자 머신에서 혼자 하는 준비(searchsploit, 익스 선택, 정찰 계획)는 흔적이 없어 매핑하지 않고, **타깃에 패킷/파일/프로세스 흔적을 남기는 행위**만 테크닉이 된다. 고민될 땐 **"타깃 로그에 남나?"** 한 번만 자문.
