# 모바일 앱 진단

Android·iOS 앱 보안 진단에서 반복적으로 부딪힌 문제와 우회 방법론을 주제별로 정리했다. SSL Pinning 우회, anti-repackaging/무결성 검증, 루팅·탈옥 탐지, Frida 환경 구성이 중심이다.

> ⚠️ **실제 점검 대상 앱을 특정할 수 있는 정보(앱·패키지·도메인·화면·코드 문자열)는 모두 제거했다.** 기법·판단 근거·트러블슈팅 방법론만 남겼으며, 모든 작업은 본인 소유/테스트 단말에서 수행했다.

## 목차

| 노트 | 내용 |
|---|---|
| [OkHttp SSL/Certificate Pinning 우회](okhttp-ssl-pinning-bypass.md) | `CertificatePinner.check$okhttp` 후킹, 정적 패치 vs 런타임 후킹, 비루팅 단말 대안 |
| [Anti-Repackaging·무결성 검증 대응](anti-repackaging-integrity.md) | 재서명 트리거 크래시 분석, 서명 지문 vs 내용 해시, smali 우회 전략, iOS RASP 자기방어 진단 |
| [Root·탈옥·Debug 탐지 우회와 한계](root-jailbreak-detection.md) | 전형적 탐지 패턴, smali 패치, 네이티브 극초반 판정의 타이밍 한계 |
| [Frida 환경 구축 (Windows·adb)](frida-setup.md) | frida-server 실행·버전 매칭, iOS 엔타이틀먼트(ldid), spawn/attach 타이밍 |
| [트러블슈팅 모음](troubleshooting.md) | logcat UTF-16 인코딩 함정, apktool 경로 문제, jadx 클래스 경로 표시 불일치, smali 라벨 충돌 |

## 핵심 관점

- 강한 anti-repackaging이 걸린 대상은 정적 패치(apktool 왕복) 경로가 원천 차단되는 경우가 많아, **원본 무수정 + 런타임 후킹(Frida)**으로 전환하는 것이 정석이다.
- 네이티브 레벨에서 프로세스 극초반(JNI_OnLoad 등)에 끝나는 판정은 Java 레벨 후킹으로 따라잡기 어렵다 — 어디까지가 "우회 성공"이고 어디부터가 구조적 한계인지 근거를 세워 판단하는 것이 중요하다.
