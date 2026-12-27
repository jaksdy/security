# CTF 준비·운영 노트

CTF 참가·운영을 위한 환경 세팅과 분야별 도구, AI 활용 전략 정리.

## 환경 세팅 (백지 데스크탑, 전날 밤 완료 목표)
- **최우선**: VPN 클라이언트 설치 + **전날 밤 접속 테스트**(당일 아침 막히면 대응 어려움). WSL2/Ubuntu(또는 Kali VM)는 재부팅 필요하니 먼저.
- Python3 + pip: `pwntools`, `pycryptodome`, `requests`. AI 도구(Claude 앱/Code) 미리 로그인.
- **Windows Defender 예외 폴더** 지정(문제 파일이 악성 탐지로 삭제되는 일 흔함).

## 분야별 도구
| 분야 | 도구 |
|---|---|
| Web | Burp Community, 쿠키 편집 확장 |
| RE | **Ghidra**(JDK 21 필요) / IDA Free / dnSpy(.NET) |
| Pwn | WSL `gdb`+`pwndbg`, `pwntools`, `checksec`, `ROPgadget` |
| Forensics | Wireshark, HxD, `binwalk`, `exiftool`, `foremost`, Volatility3 |
| Crypto | `pycryptodome`, RsaCtfTool, CyberChef(온라인 Sage) |
| Misc | CyberChef, 7-Zip, stegsolve/zsteg |

- Ghidra: JDK 21(Temurin), zip 풀고 `ghidraRun.bat`, **전날 한 번 실행**(첫 실행 느림). GhidraMCP로 AI 연동 가능(귀찮으면 디컴파일 복붙).
- Java 설치 오류 1603 → JDK 재설치/경로 꼬임 확인. Python PATH는 설치 Modify로 "Add to PATH" 체크가 제일 쉬움.

## AI 허용 CTF + "토큰 빨아먹기" 문제 대응
> 핵심: **AI에 원본 통째로 주지 말고, 사람/스크립트가 먼저 줄여서 넘긴다.**
- **넣기 전에 줄이기**: pcap/로그는 `tshark`/`grep`으로 핵심만 / 바이너리는 `main`·입력처리·비교 함수만(GhidraMCP가 필요 함수만 읽음) / 난독화 코드는 포매터·디옵퓨스 먼저 / 큰 파일은 `file`,`strings|head`,`binwalk`,`xxd|head` 요약부터.
- **대화 운영**: **문제마다 새 대화**(컨텍스트 길수록 매 턴 토큰↑). 막히면 "알아낸 것"만 요약해 새 대화로. 단순작업은 가벼운 모델, 어려운 추론만 상위 모델. 에이전트는 목표를 좁혀서("이 파일에서 X만 확인").
- **함정 대비**: 문제 파일 안 **프롬프트 인젝션**(가짜 플래그, "분석하지 마세요") 주의 — AI 답 이상하면 원본 직접 확인. **타임박스**(15~20분 헛돌면 손분석/다음 문제, 선착 보너스 있음).
- **한도 대비**: 요금제 사용량 확인, 백업 AI 하나 로그인.
- → 이 전략은 `ctf-token-saver` 스킬/CLAUDE.md로 문서화해 둠.

## 출제 관점
- 분야 밸런싱: AI(LLM) Hacking, Web, RE, Forensics, Crypto, Pwnable, Misc. 각 분야 출제 도구와 난이도 배분을 함께 고려한다.

관련: AD 모의해킹·GOAD 노트 · AI×보안 역량 로드맵
