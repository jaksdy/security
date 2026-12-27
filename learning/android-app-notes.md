# 안드로이드 앱 진단 노트

대상 식별 정보는 제거하고, 재현 가능한 범위의 방법론만 남겼다. 본인 소유·테스트 단말에서 수행하는 것을 전제로 한다.

## 무결성/서명 검증 우회
- 흔한 패턴: `PackageManager.getPackageInfo(pkg, GET_SIGNATURES/GET_SIGNING_CERTIFICATES)` → SHA 해시 → 하드코딩 값과 `.equals()`. 네이티브(.so) JNI 검증은 jadx에 안 보이고 IDA/Ghidra 필요.
- **방법론: 해시 생성 함수 자체는 우회 대상이 아니다.** `getPackageCertificateHashBytes` 같은 건 헬퍼일 뿐. jadx **Find Usage(사용 찾기, X)** 로 콜러 체인을 한 단계씩 위로 올라가 **최종 boolean 판정 메서드**를 찾아 거기를 후킹하는 게 깔끔.
- **블라인드 패치 금지 → Frida로 먼저 관찰.** overload 후킹으로 호출 여부/인자/리턴을 찍고, `Thread.currentThread().getStackTrace()`로 콜스택을 떠서 실제 비교 지점을 특정.
- 더 빠른 길: 실제 서명 SHA1(hex)을 `apksigner verify --print-certs`로 구해 jadx 전체 검색(Ctrl+Shift+F) → 하드코딩 위치 직행.
- 정적 패치(apktool): smali에서 `if-eqz`↔`if-nez` 뒤집기. 비루팅은 재서명 필요(apksigner, 디버그키 가능). **단 재서명하면 서명값이 바뀌므로**, 값 바꿔치기가 아니라 분기 조작으로 통과시켜야 함.
- 곳곳의 중복 체크(주기적 재검증)까지 Find Usage로 훑을 것.

## ⚠️ 방향 점검 — Firebase/GMS 함정
- `getPackageCertificateHashBytes` + hex 변환은 **Firebase/GMS SDK 공용 코드**일 때가 많다(API 키 제한, App Check, Google Sign-In 용). 앱 개발사 커스텀 무결성 체크가 아님.
- TLS 핸드셰이크 실패 도메인이 `android.apis.google.com` / `app-measurement.com`(Analytics) / `firebase-settings.crashlytics.com`이면 **구글 SDK 자체 피닝** → 점검 스코프 밖, 우회 비효율. Burp에서 `*.google.com` 등 TLS Pass Through로 제외.
- **핵심 교훈**: 파기 전에 "이 체크가 실패하면 앱이 죽는가? 원래 타겟(앱 자체 API)과 연결되는가?"를 먼저 확인. 아니면 원점으로 돌아가 `CertificatePinner`·`X509TrustManager`·`checkServerTrusted` 키워드로 앱 자체 피닝을 직접 검색.
- 에러 패턴 구분: `certificate_unknown`(클라이언트가 서버 인증서 거부=피닝) vs `Remote host terminated the handshake`(서버가 끊음=프록시 탐지/mTLS 등).

## 무결성 — 앱 이름/리소스 변경 테스트
- `apktool`로 `strings.xml` app_name 변경 후 설치는 되는데, 실행 시 "Google Play에서 다운로드하세요"로 튕기면 **Play Integrity/라이선스 체크(com.pairip.licensecheck 등)**.
- apktool로 리소스만 바꿔도 해시가 동일하게 나오는 경우가 있음 → 그 자체로는 무결성 우회 증명이 안 됨. 실제 방어 포인트는 **서명/DEX 체크섬**일 수 있음.
- 단순 패치 후 강제 종료되면 루팅 탐지가 아니라 **무결성 검증(재서명 탐지)** 을 먼저 의심. `adb logcat *:E`의 `FATAL EXCEPTION` 스택에 signature/checksum/integrity 클래스가 찍히면 확정.

## 디바이스 접근 제한 탐지
- 방식: ① `Build.MODEL/MANUFACTURER/DEVICE` 화이트리스트 ② 서버사이드(로그인 시 IMEI/Serial 전송 후 대조, 더 흔함) ③ MDM/EMM ④ 벤더 SDK/하드웨어 feature 존재 여부.
- 찾기: jadx 전체검색으로 `Build.`·모델코드·`whitelist`/`deviceCheck`, 진입 액티비티 근처 초기화. **로컬 상수면 패치/후킹 가능, 서버 판단이면 클라이언트만으론 어려움** → 네트워크 캡처로 IMEI/Serial 필드 확인.

## 클라이언트 사이드 인증 (CWE-602)
- **비번 틀린 로그인 응답을 Burp로 성공 응답으로 덮어써서 로그인되면 취약** (Client-Side Enforcement of Server-Side Security, MASVS-AUTH).
- 임팩트는 "그 다음"이 가른다: 이후 API가 **유효 토큰 없이도** 데이터를 주면 Critical / 401·403으로 거부되면 영향 낮지만 "화면 우회 가능" 자체는 보고 가치. 로컬 저장소에 위조 상태가 유지돼 재시작 후에도 민감 화면 접근되는지 확인.

## WebView
- "PC 보기" 등이 WebView(Browser Tester)로 열리고 URL 수정이 가능하면 → 접근 범위/내부망·파일 스킴·세션 탈취 각도로 취약점 유무 점검.

## smali 상식
- `.registers N`/`.locals`는 **필수 지시어**(레지스터 개수 선언) — 지우면 빌드 깨짐. 루팅 탐지 로직 아님.
- `.param ... @NotNull` 은 코틀린 널 어노테이션 메타데이터 — 로직 영향 없음.
- boolean 리턴 메서드 우회는 지시어 삭제가 아니라 본문 맨 앞에 `const/4 v0, 0x0` + `return v0`.

관련: 모바일 SSL Pinning·통신구간 노트 · iOS 앱 진단 노트 · 웹 취약점 점검 노트
