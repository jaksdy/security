# 모바일 SSL Pinning·통신구간 노트

대상 식별 정보는 제거하고, 재현 가능한 범위의 방법론만 남겼다. 본인 소유·테스트 단말에서 수행하는 것을 전제로 한다.

## 피닝 우회가 "부분 성공"일 때 (핸드셰이크 계속 실패)
Frida로 뚫었는데도 `Remote host terminated the handshake`가 뜨면 체크:
- **다중 피닝 레이어 누락**: 범용 스크립트(ssl-kill-switch 등)는 보통 OkHttp/TrustManager만 패치. WebView·네이티브(NDK/BoringSSL)·`network_security_config.xml`의 `<pin-set>`를 **별도 이중 구현**했으면 그 경로는 살아있음. objection `android sslpinning disable` 커버 범위와 앱의 실제 TLS 스택이 맞는지 확인.
- **프록시 탐지**: 피닝과 별개로 시스템 프록시/비표준 CA 체인 감지해 소켓 강제 종료.
- **후킹 타이밍**: TLS 연결 이후 attach되면 그 세션엔 패치 미적용 → `-f`(spawn) 또는 Gadget 모드.
- **Burp TLS 설정**: 지원 프로토콜/cipher가 앱 요구와 안 맞으면 Burp 쪽에서 협상 실패.
- 진단 순서: Frida 콘솔에 후킹 성공 로그가 찍히는지 → 그 **직후** 실패인지(다른 레이어) 아니면 애초에 후킹이 안 걸리는지(타이밍/범위) 구분.

## 비루팅 단말기 Burp 인증서
- Android 7+는 user CA를 앱이 기본 신뢰 안 함 → 사용자 인증서만으론 대부분 안 됨.
- 가장 실용적: **`apk-mitm target.apk`** (apktool 해제 → `network_security_config.xml`에 `<certificates src="user"/>` 추가 → 재서명까지 자동). 수동이면 `<base-config>`에 system+user trust-anchors 추가 후 재빌드.
- 커스텀 피닝까지 있으면 `objection patchapk --source target.apk`(frida-gadget 임베드) → `android sslpinning disable`.
- `adb push`는 `/sdcard/Download/`로(루트 `/` 바로 아래는 read-only). 확장자 `.cer`로.

## Flutter 피닝
- Flutter는 OS 네트워크 스택이 아니라 `dart:io`의 자체 HTTP(BoringSSL) 사용 → **범용 unpinning 도구로 안 뚫림**. reFlutter·커스텀 Frida(`ssl_verify`/boringssl 후킹)로 우회.
- "범용 도구로는 안 됐지만 뚫었다"는 것 자체가 **false sense of security**를 증명하는 유효 finding(CWE-295, MASVS-NETWORK).
- 심각도 = 우회 난이도(루팅+Frida 전제면 보통 Low~Medium) × 우회 후 실제 impact. **피닝 우회는 보통 "attack enabler"** 로 기술하고, 평문 트래픽에서 추가로 찾은 이슈를 메인 finding으로.

## 취약점 매핑 (국내 기준)
- **주통(주요정보통신기반시설) / 전자금융기반시설** 모바일은 MOB-FIN 계열, 금융보안원 모바일 점검항목(5분야 17항목 48세부).
- SSL Pinning 우회 성립 시:
  - **1차: 중요정보(통신구간) 보호** — 암호화 자체가 아니라 "암호화 채널의 신뢰성 검증" 실패. MITM으로 평문 수준 노출.
  - **2차: 거래정보 위변조 방지** — 변조 PoC까지 보이면 기밀성+무결성 둘 다로 교차 매핑(심사관 영향도 판단 쉬워짐).
- 참고 병기: **OWASP MASVS-NETWORK (MSTG-NETWORK-4, 피닝 검증)**.
- 정확한 항목 번호는 연도별 개정판마다 바뀌므로 **보유 최신 체크리스트에서 "통신구간/전송구간 암호화" 키워드로 대조**.

## ADB가 갑자기 안 잡힐 때 (진단 중 흔함)
- "장치 및 드라이브에서도 안 뜸" = 물리계층(케이블/포트/드라이버). ADB부터 손대도 소용없음.
- **노트북·케이블 다 바꿔도 동일하면 남는 공통분모는 폰** → 폰 USB-C 포트 접점 불량/보풀 의심(꽂았다 뺐다 반복으로 마모). 플래시로 포트 확인.
- 장치관리자 이벤트에 기기가 잡혔다 사라지는 **플래핑**이면 접점 불량 거의 확정.
- 우회로: **무선 디버깅** `adb pair IP:포트` → `adb connect` → `adb logcat *:E`.
- MTP는 **화면 잠금 해제 상태**여야 탐색기에 뜸(갤럭시).

관련: 안드로이드 앱 진단 노트 · iOS 앱 진단 노트
