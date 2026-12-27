# OkHttp Certificate Pinning 우회

OkHttp3 기반 네트워크 스택을 쓰는 Android 앱에서 Burp Suite 프록시를 위해 SSL/Certificate Pinning을 우회한 사례. 정적 패치와 런타임 후킹 접근을 모두 시도하고 비교함.

## 1. 진단 흐름

- 목표: Burp Suite로 트래픽 프록시 → SSL Pinning 우회 필요
- jadx로 디컴파일 → 처음엔 signature 검증 관련 코드부터 추적 시작 (아래 2번 참고, 오인 사례로 판명)
- 최종적으로 OkHttp의 `CertificatePinner`를 특정해 Frida 런타임 후킹으로 우회

## 2. Signature 검증 코드로 오인했던 사례

- `getPackageCertificateHashBytes()` + `bytesToStringUppercase()` 조합 코드를 처음엔 앱 자체 무결성 검증으로 의심했으나, 실제로는 **Google/Firebase 계열 SDK 내부의 흔한 패턴**으로 확인됨.
- 교훈: 패키지 시그니처 해시를 다루는 코드가 보인다고 바로 "앱 자체 무결성 검증"으로 단정하지 말 것. 콜체인(Find Usage)을 끝까지 추적해서 최종 판정 지점(boolean 리턴 또는 비교 로직)까지 확인해야 함.
- TLS 핸드셰이크 실패 로그의 호스트명을 확인하면 GMS/Firebase 자체 텔레메트리 채널인지 앱 자체 API 서버인지 빠르게 구분 가능(예: `app-measurement.com`, `firebase-settings.crashlytics.com`, `android.apis.google.com` 등은 구글 자체 채널). 전자는 진단 스코프 밖으로 보고 넘어가는 게 합리적.

## 3. TLS 에러 메시지로 원인 구분

- `(certificate_unknown) Received fatal alert: certificate_unknown` → 클라이언트(앱)가 Burp 인증서를 받고 거부하며 보내는 TLS alert. **클라이언트 측 pinning이 실제로 작동 중**이라는 신호.
- `Remote host terminated the handshake` → 서버 측(또는 WAF/CDN)이 핸드셰이크 도중 먼저 끊는 경우가 있지만, **클라이언트 측 인증서 피닝(OkHttp CertificatePinner 등)이 걸려서 클라이언트가 자체적으로 handshake를 중단할 때도 동일한 메시지로 로그에 남는 경우**가 확인됨. 이 메시지 하나만으로 서버/클라이언트 원인을 단정하지 말 것 — 다른 도메인(예: 자체 API 서버 vs 3rd-party SDK 채널)에서도 같은 앱이 정상 통신되는지 비교하거나, 패킷 레벨(Burp/Wireshark)에서 TLS alert가 클라이언트발인지 서버발인지 먼저 확인하는 게 우선.
- Burp Community/Pro의 "Intercept off"는 트래픽을 수동으로 멈추는 기능만 끄는 것이며, **여전히 프록시 엔진을 통과하고 인증서를 재서명**함. 순정 상태를 재현하려면 프록시 설정 자체를 None으로 바꿔야 함.

## 4. CertificatePinner 구조와 후킹 지점

- 클래스 경로: `okhttp3.CertificatePinner` (jadx에서 `Lc7/g;` 등으로 축약 표시될 수 있음 — R8 난독화 시 패키지/클래스명만 축약되고 OkHttp 공개 API 심볼 자체는 원본 유지되는 경우가 많음).
- 구조:
  - `CertificatePinner.Builder.add()`로 핀(pattern + sha256/sha1 해시) 등록
  - `OkHttpClient.Builder.certificatePinner()`로 최종 주입
  - 실제 판정은 `check$okhttp(String hostname, Function0<List<X509Certificate>> cleanedPeerCertificatesFn)`에서 수행 — **최종 후킹 대상**
  - `check(String, List)`, `check(String, Certificate...)` 오버로드는 모두 내부적으로 `check$okhttp`를 호출하므로 **하나만 후킹하면 모든 경로 커버**
- 호출 체인: `RealConnection.connectTls()`(jadx 상 난독화된 이름으로 보일 수 있음) → SSL 핸드셰이크 직후 `check$okhttp` 호출.
- jadx가 특정 메서드를 "Method not decompiled"로 표시하며 디컴파일 실패하는 경우 → Smali 뷰로 전환해 원본 바이트코드 레벨로 직접 확인.
- 검증된 Frida 후킹 스크립트:
```javascript
Java.perform(function () {
    var CertPinner = Java.use('okhttp3.CertificatePinner'); // 또는 난독화된 실제 경로
    CertPinner.check$okhttp.implementation = function (hostname, fn) {
        console.log('[+] check$okhttp bypassed for: ' + hostname);
        return;
    };
});
```

## 5. 정적 패치(apktool) 시도와 실패

- `check$okhttp`를 smali에서 직접 `return-void`로 패치하는 접근(문법적으로는 유효):
```smali
.method public final check$okhttp(Ljava/lang/String;Ly5/a;)V
    .locals 0
    return-void
.end method
```
- 그러나 패치 여부와 무관하게 **apktool로 디컴파일→재컴파일하는 행위 자체**가 앱의 네이티브 anti-repackaging 로직에 의해 감지되어 SIGSEGV로 크래시함.
- 검증: 아무 패치도 하지 않고 디컴파일→그대로 재컴파일→재서명만 해도 동일하게 크래시 재현됨 → 패치 내용과 무관하게 **리패키징 자체가 트리거**라는 게 확정됨. 상세 크래시 분석은 Anti-Repackaging·네이티브 무결성 검증 대응 참고.
- 결론: 강한 anti-repackaging이 걸린 APK는 정적 패치(apktool 왕복) 경로 자체가 원천 차단됨 → **원본 APK 무수정 + 런타임 후킹(Frida)** 방식으로 전환.

## 6. 비루팅 단말에서의 대안 3가지

| 방법 | 개념 | 트레이드오프 |
|---|---|---|
| `apk-mitm` | SSL 피닝 관련 코드/설정 자동 패치 (network_security_config 자동 삽입 등) | 가장 간단, 세부 제어 어려움 |
| `objection patchapk` | Frida Gadget을 APK에 직접 심어 재서명 → USB 연결 없이도 앱 실행 시 자동으로 스크립트 로드 | Gadget 로드용 재서명 필요 |
| `apktool`로 `network_security_config.xml` 수동 수정 | 사용자 인증서(Burp CA 등)를 신뢰하도록 네트워크 보안 설정에 직접 추가 | 가장 세밀한 제어, 수작업 필요 |

- 공통 제약: 세 방법 모두 **APK 재서명이 필요** → 서명/무결성 검증 로직이 있으면 재서명 자체가 걸릴 수 있음(5번 참고).
- 소스 코드 접근 가능한 경우, 피닝이 비활성화된 디버그 빌드를 따로 만드는 게 가장 깨끗한 해법.
- **실무 적용 순서**: 먼저 `apk-mitm`으로 자동 패치를 시도(코드 레벨 피닝을 자동 탐지·제거해주는 경우가 많아 성공률이 높음) → 실패하거나 피닝이 커스텀 `X509TrustManager`/`HostnameVerifier` 구현처럼 특이한 형태로 되어 있으면 jadx로 해당 클래스를 직접 찾아 스마트 패치(항상 신뢰하도록 치환)하는 순서로 접근.
- **재설치 시 주의**: 패치한 APK를 설치할 때 기존에 설치돼 있던 원본 앱이 남아있으면 서명 불일치로 설치가 거부됨(`INSTALL_FAILED_UPDATE_INCOMPATIBLE` 류) → 원본 앱을 먼저 삭제한 뒤 패치 버전을 설치. 앱 데이터가 초기화되므로 재현 시나리오(로그인 상태 등)에 영향이 없는지 사전 확인 필요.

## 7. 결과

- SSL/Certificate Pinning 우회: **성공**. 원본 APK 무수정 + 루팅 기기 + Frida 런타임 후킹(`check$okhttp` 무력화)으로 Burp 프록시에 트래픽 정상 캡처.

## 다음에 할 것
- WebView JS 인터페이스 노출 여부 점검 방법론 정리 (JavascriptInterface 어노테이션 검색, 등록된 브릿지명 Frida로 열거)
- network_security_config 수동 수정 방식의 실제 적용 사례 축적
