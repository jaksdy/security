# 책임있는 공개 및 CVE 신청 경로

취약점을 절대 공개 GitHub 이슈, PR, 소셜미디어, 블로그에 먼저 올리지 않는다. 반드시 비공개 채널로 먼저 프로젝트 측에 알릴 것 (responsible disclosure).

## 경로 결정 흐름

1. **프로젝트에 `SECURITY.md`나 보안 연락처가 있는가?** → 있으면 거기 명시된 이메일/양식으로 우선 제보
2. **huntr.com bounty 목록에 있는가?** → 있으면 huntr로 제보 (구조화된 프로세스 + CVE 자동 발급 + 보상)
3. **자체 CNA인가?** (목록: https://www.cve.org/PartnerInformation/ListofPartners) → 맞으면 프로젝트 보안 프로세스를 따르고 그쪽에서 CVE 번호 직접 발급
4. **GitHub 호스팅 프로젝트인가?** → GitHub Security Advisory의 "Report a vulnerability" 비공개 리포트 기능 (저장소 Security 탭). GHSA를 통해 CVE ID도 발급 가능
5. **위 어디에도 해당 안 되면** → MITRE에 직접 CVE 요청: https://cveform.mitre.org

## 각 경로 요약

### huntr.com
- 공식 양식으로만 제보 (https://huntr.com/guidelines)
- 유지보수자가 45일 내 검증, 무응답 시 huntr 팀이 직접 검증
- 검증 후 45일 뒤 자동 공개 + CVE 발급
- 작동하는 PoC 필수
- 라이브 시스템, 테스트 코드, 비자체 호스팅 버전 취약점 제외

### GitHub Security Advisory (GHSA)
- 저장소 → Security 탭 → "Report a vulnerability"
- 유지보수자와 비공개로 소통하며 패치 조율 가능
- 유지보수자가 원하면 GHSA에서 CVE ID 요청 가능 (Draft Advisory 상태에서 "Request CVE ID")

### 자체 CNA 프로젝트 (예: Django)
- 반드시 지정된 보안 이메일(예: security@djangoproject.com)로만 제보
- 공개 이슈 트래커에 올리지 않는다 — 이미 공개된 걸로 취급되어 반려될 수 있음
- 이미 알려진 패턴의 변형이면 사전에 NVD/변경 이력을 꼼꼼히 확인해서 중복 제보를 피할 것

### MITRE 직접 요청
- CNA가 없는 프로젝트에서 사용
- https://cveform.mitre.org 에서 "Request a CVE ID" 양식 작성
- 취약점 상세, 영향받는 소프트웨어/버전, 참고 자료(PoC, 커밋 링크) 첨부

## 타임라인 관례

업계 표준은 대략 90일 공개 유예(coordinated disclosure):

1. 비공개 제보
2. 유지보수자 확인/패치 (통상 30~90일)
3. 패치 릴리스 후 공개 (또는 유지보수자 무응답 90일 이상 지속되면 단독 공개 고려 가능 — huntr/GHSA 쓰면 이 협상을 플랫폼이 대신 관리)

## 흔한 실수

- 검증 안 된 후보를 여러 프로젝트에 동시에 대량 제보 (스팸으로 인식되어 향후 리포트 신뢰도 하락)
- PoC 없이 "이론적 취약점"만 설명 → 대부분 반려
- 이미 공개된 GitHub 이슈/커밋 메시지를 그대로 재포장해서 "새 취약점"으로 제보
- 비공개 채널을 거치지 않고 바로 공개 이슈나 블로그에 올려서 프로젝트를 무방비 상태로 노출시키는 것
