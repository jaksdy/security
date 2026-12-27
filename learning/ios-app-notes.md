# iOS 앱 진단 노트

대상 식별 정보는 제거하고, 재현 가능한 범위의 방법론만 남겼다. 본인 소유·테스트 단말에서 수행하는 것을 전제로 한다.

> Android와 개념이 거의 1:1 대응된다는 전제로 접근하면 빠르다.

## IPA / plist 정적 분석
- IPA 압축 해제 → `Payload/앱.app/`. plist는 XML 또는 **바이너리** 형식(텍스트 에디터로 열면 깨짐).
- 변환: macOS `plutil -convert xml1 Info.plist -o -`, 리눅스/윈도우는 `plistutil`, 자동화는 Python `plistlib`.
- **Info.plist에서 볼 것**
  - `NSAppTransportSecurity > NSAllowsArbitraryLoads = true` → Android `usesCleartextTraffic=true`와 동급. ATS 전역 off, 평문 HTTP 허용 → 인터셉트 난이도↓
  - `NSExceptionDomains` → 특정 도메인만 예외(그 안의 `NSExceptionAllowsInsecureHTTPLoads`/`RequiresForwardSecrecy`/`IncludesSubdomains`). 보통 **실제 API 서버** → Burp 1차 성공 기준.
  - `CFBundleExecutable` → 실제 Mach-O 바이너리 파일명(otool/class-dump 대상)
  - `CFBundleIdentifier` → **objection `-g`에 넣는 번들 ID**(실행 파일명 아님!)
  - `*UsageDescription` → 권한 목록=공격 표면
- entitlements: `codesign -d --entitlements :- 앱.app` (keychain-access-groups, App Group, associated domains)

## 동적 분석 흐름 (탈옥 기기)
1. 연결: USB는 `iproxy 2222 22` → `ssh root@localhost -p 2222`(기본 비번 `alpine`), 또는 Wi-Fi로 기기 IP 직접.
2. 기기에서 `frida-server &` 실행 후 **`ps aux | grep frida`로 진짜 떠있는지 확인**(백그라운드 실행이 조용히 죽는 경우 있음 — Android와 동일).
3. PC에서 `frida-ps -U`로 기기 인식 먼저 확인(안 되면 objection도 무조건 실패).
4. objection attach → SSL 피닝/탈옥탐지 **자동 우회 시도**(흔한 패턴이 원커맨드로 패키징돼 Frida 스크립트 부담 적음).
5. 안 되는 부분만 class-dump·Ghidra 정적 분석.

## FairPlay 암호화 (중요)
- App Store 배포 IPA는 바이너리가 FairPlay 암호화 → class-dump/Ghidra가 제대로 안 먹힘.
- 확인: `otool -l 바이너리 | grep -A4 LC_ENCRYPTION_INFO` → `cryptid`가 **1이면 암호화** 상태.
- 해결: 탈옥 기기에서 `frida-ios-dump`로 런타임 복호화 덤프부터. (Android native anti-tampering SDK 우회와 비슷한 장벽)

## 바이너리 분석
- `otool -L 바이너리` → 링크된 라이브러리(TrustKit/AFNetworking 등 피닝·네트워킹 서드파티 유무로 감 잡기).
- Objective-C: class-dump / class-dump-z. **Swift면 class-dump가 잘 안 먹힘 → Ghidra + Swift 심볼 디맹글링.**
- objection `ios info binary`로 암호화 여부·PIE 등 확인.

## Ghidra 문자열 참조 패치 (메모)
- `s_...` 문자열의 XREF로 참조 주소를 찾아 그 분기/호출을 패치하는 방식. 문자열 상수를 기준으로 로직을 역추적하는 건 iOS/Android 공통 기법.

관련: 안드로이드 앱 진단 노트 · 모바일 SSL Pinning·통신구간 노트
