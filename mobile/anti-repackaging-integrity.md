# Anti-Repackaging·네이티브 무결성 검증 대응

APK 재서명/리패키징이나 IPA 무결성 훼손을 감지해 자체 종료(크래시)하는 벤더 anti-tamper SDK를 진단하고, 우회 방향을 잡아나간 과정 정리.

## 1. Anti-Repackaging 존재 여부 먼저 테스트하는 법

- 정적 패치(smali 수정) 전에, **아무 코드도 안 건드리고 apktool로 디컴파일→재컴파일→재서명만** 해서 설치해보는 테스트가 유용함. 이것만으로도 앱이 죽으면(특히 네이티브 크래시/SIGSEGV), 원인이 "내가 수정한 코드"가 아니라 "재서명 자체" 또는 "무결성/anti-repackaging 로직"이라는 게 명확히 분리됨.
- 실제 사례: `check$okhttp` 무력화 패치(OkHttp Certificate Pinning 우회 참고) 적용 여부와 무관하게 재컴파일 자체만으로 동일하게 크래시가 재현됨 → 패치 내용과 무관하게 **리패키징 자체가 트리거**라는 게 확정됨.
- 이런 로직은 보통 자체 제작 커스텀 SDK인 경우가 많고, logcat에서 특정 태그로 필터링하면(그 SDK 고유의 로그 태그 + 앱 이름을 같이 찍는 패턴) 존재를 확인할 수 있음.

## 2. 재서명 트리거형 크래시 분석

- tombstone 로그에서 **벤더 anti-tamper SDK가 심어놓은 네이티브 라이브러리 내부**에서 SIGSEGV(고의적 세그폴트) 발생을 확인. `fault addr`, `pc` 오프셋을 IDA/Ghidra로 열어 정확한 크래시 지점을 분석하는 것도 가능하나 시간 소요가 큼.
- 결론: 강한 anti-repackaging이 걸린 APK는 정적 패치(apktool 왕복) 경로 자체가 원천 차단됨. 원본 APK를 전혀 수정하지 않는 런타임 후킹(Frida) 방식으로 전환해야 함.

## 3. 무결성(서명) 검증 개념 정리

앱 변조(리패키징) 탐지 여부를 테스트할 때 흔히 하는 실수: **서명 지문(인증서 해시)이 같다는 것과 파일 내용이 안 바뀌었다는 것은 별개 개념**이라는 점.

- 서명 지문은 "누구의 키로 서명했는가"를 나타내는 값이지, "무엇을 서명했는가"의 내용 해시가 아님.
- 원본과 수정본을 **같은 키(같은 keystore)로 재서명**해서 비교하면, 내용이 얼마나 바뀌었든 인증서 지문은 항상 동일하게 나옴 — 도구/앱의 문제가 아니라 서명 구조상 당연한 결과.
- 앱 자체의 무결성 검증 로직이 실제로 존재하는지 확인하려면:
  1. 코드에서 `PackageManager` 서명 조회 API(`GET_SIGNATURES`/`GET_SIGNING_CERTIFICATES` 등) 및 해시 비교 관련 키워드를 검색해 정적으로 확인
  2. 수정+재서명한 APK를 실제 기기에 설치해 실행했을 때 앱이 자체적으로 서명 불일치를 감지해 경고/종료하는지 **동적으로** 확인 — 가장 확실함

## 4. smali 레벨 우회 전략 3가지

탐색 키워드: `MessageDigest`, `getSigningCertificateHistory`, `PackageInfo`, `SHA-256` — jadx/logcat에서 이 키워드로 검증 로직의 정확한 위치를 먼저 특정.

1. **분기 반전**: `equals()` 비교 직후의 조건분기 결과를 smali에서 강제로 뒤집기
2. **메서드 전체 치환 (권장)**: 검증 메서드 전체를 `const/4 v0, 0x1` + `return v0`(항상 true 리턴)으로 교체 — 라벨 충돌 회피에 가장 안전
3. **기대값 치환**: 하드코딩된 기대 SHA-256 값을 실제 재서명 인증서의 SHA-256으로 바꿔치기 (분기 로직 자체는 그대로 두고 비교 대상만 맞춤)

메서드 무력화 패치 시 라벨 충돌("There is already a label with that name") 대응은 트러블슈팅 모음 (인코딩·버전 불일치 등) 참고.

- 추가 확인 사례: 리패키징(재서명) 후 앱이 실행 즉시(크래시 로그 없이) 종료되는 패턴에서, 실제로 원본과 재서명 인증서의 SHA 지문이 다름을 직접 대조해 확인 → 위 3번의 "무결성 검증 로직이 실제로 존재하는지 동적으로 확인" 절차가 실전에서도 유효함을 재확인.

### 탐지 방식을 좁혀나가는 순서 (logcat → objection → smali)
1. **logcat 우선 확인**: 재서명 앱 실행 직후 logcat을 태그 제한 없이 띄워두고, 강제종료 직전 몇 줄에 특징적인 로그 태그나 예외 스택이 찍히는지 확인 — 벤더 SDK가 자체 로그 태그를 남기는 경우 여기서 바로 실마리가 잡힘.
2. **objection으로 1차 스캐닝**: `objection explore` 진입 후 `android root disable` / `android ssl_pinning disable` 등 내장 명령으로 알려진 패턴이 이미 걸리는지 우선 확인 — 루팅 탐지/피닝/서명 검증 중 어느 쪽이 실제 원인인지 이 단계에서 상당 부분 걸러짐.
3. **좁혀지지 않으면 smali 정적 검색**: 위 두 단계로도 특정이 안 되면 위 4번의 키워드(`MessageDigest`, `getSigningCertificateHistory`, `PackageInfo`, `SHA-256`)로 정적 검색해 후보 메서드를 특정한 뒤 개별적으로 후킹/패치해서 하나씩 소거.

## 4-1. "변조 감지 경고/종료"와 네트워크 TLS 피닝은 별도 로직인 경우가 많음

- 앱이 "보안 위협 감지" 류의 경고를 띄우고 종료되는 로직과, 네트워크 레이어에서 TLS handshake를 끊는 피닝 로직은 보통 **서로 다른 코드 경로**(전자는 서명/무결성 검증, 후자는 CertificatePinner/커스텀 TrustManager)라서, 하나를 우회했다고 다른 하나도 같이 풀리는 게 아님.
- 단, 일부 앱은 "APK 서명 변조 감지" **하나의 로직**이 경고창 표시와 네트워크 차단(자체 검증 실패 시 소켓을 닫는 방식)을 동시에 트리거하도록 설계된 경우도 있어, 이 경우엔 경고창 로직을 제대로 패치하면 handshake 에러도 같이 사라질 수 있음.
- 구분 힌트: 경고 문구가 "보안 위협이 감지되어 종료합니다" 류(변조 감지)인지, "네트워크 연결에 실패했습니다" 류(피닝 실패가 UI로 노출된 것)인지, 그리고 경고가 뜨는 시점이 앱 실행 직후인지 특정 API 호출(로그인 등) 시점인지로 1차 구분 가능.

## 5. iOS — 벤더 RASP의 극초반 자기방어 진단

탈옥 iOS 단말에서, 상용 RASP(제어흐름 난독화 포함)가 적용된 앱이 프로세스 극초반에 자체 종료되는 사례를 진단한 기법.

### Watchdog kill vs 진짜 크래시 구분 (.ips 판독)
- **워치독(watchdog) 킬**: bug_type이 스택샷 계열이고 reportNotes에 "This is a watchdog-triggered termination event" 문구가 명시됨. OS가 "앱이 제한시간 내 응답 안 함"으로 판단해 죽인 것 — 앱의 방어 로직이 아님. Frida spawn 시 injection이 오래 걸려 resume이 늦어지는 경우 흔히 발생(Frida 환경 구축 (Windows·adb) 6번 참고).
- **진짜 크래시**(EXC_BAD_ACCESS 등): bug_type이 일반 크래시 계열이고 exception.type/signal/subtype이 명시됨 — 실제 안티탬퍼 로직에 의한 자폭일 가능성 높음.
- `.ips.forced-by-frida` 확장자: Frida 자신이 크래시를 가로채 강제로 만든 리포트로, 표준 애플 크래시 리포터 포맷과 달라 grep으로 필드를 못 찾을 수 있음 — 전체를 그대로 열어서 확인.

### "의도적 자폭" 패턴 — 레지스터 0값 + 빈 프레임
크래시 리포트에서 pc, lr(리턴 주소), fp(프레임 포인터)가 전부 정확히 0이고 frames가 완전히 빈 배열이면, 우연한 메모리 손상과 구분되는 신호:
- 우연한 손상(진짜 버그)은 보통 pc/lr에 그럴싸한 쓰레기값이 남아 최소한 부분적인 백트레이스가 잡힘
- 레지스터가 정확히 0으로 초기화된 채 그 0번지로 점프하는 건, 함수 포인터를 NULL로 지운 뒤 호출하는 자폭(self-destruct) 패턴에 가까움 — 안티탬퍼 로직이 자기 실행 흔적(콜스택)까지 지우고 죽는 기법으로 추정.

### Process.setExceptionHandler로 크래시 순간 실시간 가로채기
오프라인 크래시 리포트가 빈 프레임이라 원인 함수를 특정 못 할 때, OS가 정식 크래시 리포트를 만들기 전에 Frida 스크립트로 먼저 가로채는 방법:
```javascript
Process.setExceptionHandler(function (details) {
  const ctx = details.context;
  send('pc=' + ctx.pc + ' lr=' + ctx.lr + ' sp=' + ctx.sp + ' fp=' + ctx.fp);

  const sp = ctx.sp;
  for (let i = 0; i < 600; i++) {
    const addr = sp.add(i * Process.pointerSize);
    let val;
    try { val = Memory.readPointer(addr); } catch (e) { break; }
    if (val.isNull()) continue;
    const mod = Process.findModuleByAddress(val);
    if (mod) send('sp+' + (i * Process.pointerSize) + ': ' + val + ' -> ' + mod.name + '+' + val.sub(mod.base));
  }

  return false;
});
```
함정: 스크립트 로드 시점에 `Process.enumerateModules()`를 한 번만 호출해 캐싱해두면, 아직 로드 안 된 앱 바이너리 대신 초반에 이미 로드된 무관한 모듈이 걸릴 수 있음 — 반드시 크래시 핸들러 "안에서" 그 순간 다시 enumerate해야 정확한 모듈 매핑이 나옴.

이 방법으로 확인된 특징: 크래시가 매번 동일한 sp 값(=동일 지점)에서 발생, 스택/레지스터 어디에도 앱 바이너리 소속 포인터가 없음, 스레드 수가 극소수 → 정상적인 앱 로직(main() 이후)이 아니라 dyld가 라이브러리 초기화 함수(constructor)를 호출하는 극초반 단계에서 발생하는 것으로 추정.

### otool/strings 없이 순수 Python으로 Mach-O 점검
기기에 otool/strings가 없을 때, 바이너리를 PC로 옮겨서(scp) 순수 Python으로 대체:
- **cryptid 확인** (LC_ENCRYPTION_INFO/LC_ENCRYPTION_INFO_64 로드 커맨드를 직접 파싱): cryptid=0이면 복호화된 상태로 정적분석 바로 가능, cryptid=1이면 App Store 암호화 상태라 문자열도 의미없이 나오고 런타임 복호화(frida-ios-dump 등) 선행 필요.
- **strings 대체**: `re.compile(rb'[\x20-\x7e]{6,}')`로 프린터블 ASCII 연속 구간 추출 — 외부 도구 없이 충분히 대체됨.
- 추출한 문자열에서 빌드 경로 흔적, 특징적 함수명 패턴, 연동 도메인 등을 종합하면 상용 RASP 벤더/제품명을 특정할 수 있는 경우가 많음. 특정되면 그 제품명으로 공식 소개의 핵심 기능(예: "제어흐름 난독화")을 확인하는 게 크래시 패턴(빈 프레임, 심볼 없음)이 왜 그렇게 나오는지 설명하는 데 도움이 됨.

## 6. 결론

- 강한 anti-repackaging/anti-tamper가 걸린 대상은 정적 패치(apktool/ldid 재서명) 경로 자체가 원천 차단되는 경우가 많음.
- 이 경우 접근을 **원본 바이너리 무수정 + 런타임 후킹(Frida)** 쪽으로 전환하는 것이 정석. 단, 그 이전에 Frida attach/spawn 자체가 극초반에 차단되는지 여부를 먼저 확인해야 함 — Root·탈옥·Debug 탐지 우회 시도와 한계 참고.

## 다음에 할 것
- tombstone의 fault addr/pc 오프셋을 IDA/Ghidra로 열어 정확한 크래시 함수 특정 (시간 소요 큰 작업이라 보류 중)
- 상용 RASP가 특정되면 해당 제품명 기준으로 알려진 공개 우회 사례/논문 재검색
- 커스텀 탈옥 트윅(dylib) 제작으로 dyld 초기화 시점 이전 개입 가능성 검토
