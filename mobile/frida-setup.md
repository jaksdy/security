# Frida 환경 구축 (Windows·adb)

Windows 호스트에서 Android/iOS 대상으로 Frida(및 objection, fridump3) 실행 환경을 구성하며 반복적으로 마주친 이슈와 해결법 모음. 여러 세션에 걸쳐 누적됨.

## 1. Windows에서 Frida CLI 기본 구성

- **iproxy 함정**: npm/pip 양쪽에 동명의 무관/빈 패키지가 있어 혼동하기 쉬움. 진짜 iproxy는 libimobiledevice 계열 C 툴이라 Windows에서 별도 빌드가 번거로움. frida-tools 자체가 usbmux 프로토콜을 내장하고 있어서, Apple Mobile Device Support(iTunes 또는 Microsoft Store "Apple 기기" 앱)만 설치돼 있으면 iproxy 없이 USB로 바로 `frida-ps -U`가 동작함.
- SSH가 꼭 필요하면 Wi-Fi SSH가 iproxy 세팅보다 간단(`ssh root@<기기IP>`, 기본 비번 보통 `alpine`). USB SSH가 필요하면 `pymobiledevice3`가 iproxy보다 안정적: `pymobiledevice3 usbmux forward 2222 22`
- `frida`(코어)와 `frida-tools`(CLI)는 버전 번호 체계가 다른 별개 PyPI 패키지. frida-tools 버전이 낮아 보여도(예: 14.x대) 정상이며, **기기의 frida-server 버전과 정확히 맞춰야 하는 건 frida 코어 패키지 쪽**. 불일치 시: `unable to communicate with remote frida-server; please ensure that major versions match`
- CLI 옵션은 버전마다 바뀌므로 예제 코드를 맹신하지 말고 `frida --help` / `objection --help`로 직접 확인하는 습관 필요. 확인된 변경 이력:
  - `frida --devices`는 존재하지 않는 옵션 → `frida-ls-devices` 사용
  - 최신 frida-tools는 `--no-pause`가 사라지고 **기본값 자체가 즉시 resume**. 멈춰두고 싶으면 `--pause` 사용. 구버전 문서의 `--no-pause`를 그대로 쓰면 `unrecognized arguments` 에러

## 2. frida-server 실행 — Android

- `su -c "frida-server"` 형태로 실행하면 상대경로를 PATH에서 못 찾아 조용히 실패(`inaccessible or not found`)하거나 에러 없이 그냥 안 뜨는 경우가 있음.
- **올바른 절차**: `su`로 먼저 root 셸(`#` 프롬프트)에 진입한 뒤, 그 안에서 절대경로 또는 `./frida-server`로 직접 실행. `su frida-server-...`처럼 `su`의 인자로 실행파일명을 바로 넘기면 사용자 전환 시도로 잘못 파싱될 수 있으므로 **반드시 `su` 진입과 실행을 분리**.
- PC의 frida(코어) 버전과 기기에 올리는 frida-server 바이너리 버전이 정확히 일치해야 함. 불일치 시 `Failed to spawn: need Gadget to attach on jailed Android` 같이 **원인을 오해하기 쉬운 에러**가 뜰 수 있음(메시지는 "루팅 안 된 것처럼" 보이지만 실제 원인은 버전/서버 상태 문제인 경우가 있음).
- `adb forward tcp:<port> tcp:<port>`로 PC-기기 포트 매핑 필요. 기본 포트는 27042(control), 27043(추가 채널).
- frida-server를 커스텀 포트(`-l 0.0.0.0:<port>`)로 띄우는 게 항상 안전하지는 않음 — 포트 변경 자체가 문제를 일으킨 사례가 있었음. 문제 발생 시 기본 포트(27042)로 원점 복귀해서 재확인하는 게 유효한 디버깅 전략.
- `frida -U -p <PID>` attach 시 "process not found"는 대개 PID가 이미 stale된 값인 경우 → `frida-ps -U`로 항상 최신 PID 재확인.

## 3. frida-server 실행 권한 — iOS (os/kern failure)

- 탈옥 기기에 frida-server를 올려도 엔타이틀먼트가 없으면 attach 시 커널 레벨에서 거부됨: `frida.NotSupportedError: unexpected error while resuming process: (os/kern) failure`
- ldid로 엔타이틀먼트 재서명 필요:
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>platform-application</key><true/>
    <key>com.apple.private.skip-library-validation</key><true/>
    <key>get-task-allow</key><true/>
    <key>task_for_pid-allow</key><true/>
    <key>run-unsigned-code</key><true/>
</dict>
</plist>
```
  `ldid -Sent.xml /usr/sbin/frida-server`로 서명 후 **반드시 frida-server를 재시작**해야 새 엔타이틀먼트가 반영됨(실행 중 서명만 갈아끼워도 적용 안 됨).
- `ldid -e <바이너리>`로 서명 확인 시, 유니버설(fat) 바이너리(arm64+arm64e)면 엔타이틀먼트가 슬라이스별로 중복 출력되는 게 정상.
- os/kern failure는 **이미 실행 중인 프로세스에 attach**할 때 특히 잘 남음. spawn(꺼진 상태에서 새로 실행하며 붙기) 방식으로 바꾸면 우회되는 경우가 많음. objection은 번들ID가 이미 떠있으면 attach, 꺼져있으면 spawn을 자동 시도하므로, 재현 시 대상 앱을 확실히 종료한 상태에서 시도할 것.

## 4. objection 버전/의존성

- 구버전 objection(예: 1.12.x)은 최신 click 라이브러리와 충돌해 explore/start 실행 시 click 내부 스택의 TypeError 트레이스백만 뜨고 원인이 불명확하게 잘리는 경우가 있음 → `pip show click` / `pip show objection`으로 버전 확인, 필요 시 `click==7.1.2` 다운그레이드.
- explore는 deprecated, start로 대체 예정이지만 당장은 동작함.
- 확인된 CLI 플래그: `-n/--name`(번들ID), `-s/--spawn`, `-p/--no-pause`(즉시 resume), `-f/--foremost`. `--startup-command`는 하위 커맨드(start/explore) 옵션이라 `objection start --help`로 별도 확인 필요.

## 5. fridump3 환경 이슈

- **Windows PATH 문제**: `where python` 결과에 `...\AppData\Local\Microsoft\WindowsApps\python.exe`(Windows 앱 실행 별칭 스텁)가 실제 설치 경로보다 앞쪽에 있으면 `python`/`python3` 실행 시 아무 동작 없이 "Python"만 찍힘. 해결: 설정 → 앱 실행 별칭에서 python.exe/python3.exe 토글 끄기, 또는 PATH에서 실제 설치 경로를 WindowsApps보다 위로 이동.
- **최신 Frida API와 비호환**: fridump3 내장 인젝션 스크립트가 최신 Frida에서 제거된 구버전 동기(Sync) API를 호출해 `TypeError: not a function` 발생. 최신 Frida(16.x)에서는:
```javascript
// enumerateRanges
- Process.enumerateRangesSync(prot)
+ Process.enumerateRanges(prot)

// readMemory
- Memory.readByteArray(ptr(address), size)
+ ptr(address).readByteArray(size)
```
  `TypeError: not a function` 에러 시 "...Sync" 접미사 API부터 의심.
- **Android**: `-u`(USB) 플래그를 빼먹으면 USB 기기 대신 **로컬 PC 프로세스**를 찾으려 시도함(`frida.attach()` vs `frida.get_usb_device().attach()`).
- **iOS**: `frida-ps -U`가 `Failed to enumerate processes: unexpected response: InvalidHostID`를 내면 Windows-iOS 간 **usbmuxd 페어링 레코드가 깨진 것**. Apple Mobile Device Service 재시작(`services.msc`)으로 해결 안 되면 `C:\ProgramData\Apple\Lockdown\`의 페어링 레코드(.plist) 삭제 후 기기 재연결 → 신뢰(Trust) 팝업 재승인.

## 6. spawn/attach 타이밍 이슈

- Frida CLI는 주입 스크립트의 **최상위 동기 코드 실행이 끝나는 시점**을 "로드 완료"로 보고 자동으로 프로세스를 resume시킴. `Java.perform(...)`을 `setImmediate(() => { Java.perform(...) })`처럼 비동기로 감싸면 실제 후킹 등록이 밀리는 사이 자동 resume이 먼저 일어나 버릴 수 있음 → 특별한 이유가 없으면 최상위에 동기적으로 작성.
- spawn 시 최초 1~2회 프로세스가 곧바로 죽고(`exited cleanly (N)` = 자발적 exit, `signal 9 (Killed)` = 강제 SIGKILL) 시스템이 자동 재시작한 뒤 3번째 시도쯤에 안정화되는 패턴이 반복 관찰됨. Frida 콘솔의 "Process terminated"는 **최초 spawn된 PID 기준**이므로, 실제로는 시스템이 재시작한 새 PID가 정상 생존 중일 수 있음 — 콘솔 메시지만으로 실패 단정하지 말고 `frida-ps -U`로 재확인. logcat의 `exited cleanly (N)` vs `signal 9 (Killed)` 조합으로 종료 원인을 구분.
- 프로세스가 spawn 직후 반복적으로 죽되 원인이 anti-tamper 자폭인지 watchdog kill인지 구분이 필요한 경우 → Anti-Repackaging·네이티브 무결성 검증 대응의 크래시 리포트 판독법 참고.

## 7. Magisk 모듈 스코프 (HMA 등)

- Hide My Applist(HMA) 같은 Magisk 모듈이 설치되어 있어도, **대상 앱이 해당 모듈의 스코프에 등록되어 있지 않으면 효과 없음**. logcat에 `Failed to find provider info for com.tsng.hidemyapplist.firebaseinitprovider` 같은 로그가 뜨면 해당 앱에 대해 모듈이 비활성 상태라는 신호.
- 탈옥 은닉 트윅의 인젝션 자체 성공 여부/타이밍 레이스 문제는 Root·탈옥·Debug 탐지 우회 시도와 한계 참고.

## 다음에 할 것
- WebContent(WKWebView) 등 별도 프로세스 대상 fridump3 실행 검증
- frida-server 커스텀 포트 이슈의 정확한 재현 조건 특정
- spawn 반복 재시작 패턴이 watchdog 타임아웃과 실제로 연관되는지 로그 타임스탬프로 교차 검증
