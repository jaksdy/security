# webscanner

AI(LLM)를 보조로 쓰는 웹 취약점 점검 도구. 학습·포트폴리오용.

> **허가받은 대상에만 사용하세요.** `scope.yaml`의 `allowed_hosts` 밖으로는 요청이 나가지 않도록 코드에서 막혀 있습니다.

## 실행

### 브라우저에서 (웹 UI)

```powershell
py -m scanner.web          # → 브라우저에서 http://127.0.0.1:8800
```

- 대상 URL(필요하면 로그인 정보·둘째 계정)을 넣고 **점검 권한 확인**을 체크한 뒤 시작
- 진행 상황(단계·진행률·수집 경로 그래프·콘솔·발견 목록)이 보고서 대시보드와 같은 화면으로 실시간 표시
- 끝나면 대시보드 보고서(HTML)·문서형 PDF·result.json 링크. 중지해도 그때까지 결과로 보고서를 만든다
- 기록은 `work/web/<작업번호>/` (저장소에 안 올라감). 비밀번호는 파일에 쓰지 않고 스캐너 프로세스의 환경변수로만 넘김
- 이 화면 자체는 127.0.0.1 에만 열리고, Host 헤더 검사(DNS 리바인딩 차단)·Origin 검사(CSRF 차단)를 한다

### 명령줄

```powershell
pip install -r requirements.txt
copy scope.example.yaml scope.yaml   # 대상 주소 수정

# 테스트 사이트 띄우기 (다른 터미널에서)
python -m http.server 8000 --bind 127.0.0.1 --directory testsite

# LLM 없이 실행
python -m scanner --scope scope.yaml --no-llm

# 분류 후 실제 점검까지 (검증 엔진)
python -m scanner --scope scope.yaml --no-llm --verify --out work/result.json

# 결과로 보고서: HTML 은 터미널풍 대시보드(화면용), --pdf 는 문서형 보고서(제출용, Edge/Chrome 필요)
# --accuracy 는 labs/dvwa_levels.py 가 만든 정확도 표, --doc 은 PDF 원본인 문서형 HTML 도 저장
python -m scanner.report work/result.json --out reports/report.html --pdf
python -m scanner.report work/result.json --accuracy labs/levels/accuracy.json --out reports/report.html --pdf

# SSRF(SF) 점검: scope 에 oob 항목을 넣으면 콜백 리스너가 같이 뜬다 (예: labs/scope.ssrf.yaml)

# Claude 사용: scope.yaml 에서 llm.provider: claude 로 바꾸고 API 키 설정
$env:ANTHROPIC_API_KEY = "..."
python -m scanner --scope scope.yaml
```

## 구조

| 파일 | 역할 | LLM |
|---|---|---|
| `scanner/config.py` | scope.yaml 읽기 | ✗ |
| `scanner/http_client.py` | 모든 요청이 거치는 관문 (스코프 검사, 속도 제한) | ✗ |
| `scanner/crawler.py` | 링크·폼을 따라가며 엔드포인트 수집 | ✗ |
| `scanner/llm/provider.py` | LLM 연결부 (none / claude / ollama 교체 가능) | - |
| `scanner/llm/planner.py` | 파라미터 분류 → 테스트 후보 선정 (LLM 실패 시 규칙 기반) | ✓ |
| `scanner/catalog.py` | 점검 항목 목록(`checks/web_checks.yaml`) 공용 읽기 | ✗ |
| `scanner/verify/base.py` | 점검 틀: `Check`, `Finding`, `Target`, `Context`. 점검 단위 site / endpoint / param | ✗ |
| `scanner/verify/engine.py` | 점검을 단위별 대상에 돌리고 결과 수집 (전제 조건 확인, 에러 격리) | ✗ |
| `scanner/verify/oracle.py` | 최종 판정 함수 (결정적 코드, 네트워크 요청 없음) | ✗ |
| `scanner/verify/request.py` | 점검 값을 넣어 보내는 도우미 (안전 규칙: 위험 URL·비밀번호 폼·POST 제한) | ✗ |
| `scanner/verify/checks/` | 점검 구현 22종 (주통 Web 18개 코드 + OWASP 전용 OW- 5개, `checks/web_checks.yaml` 기준) | ✗ |
| `scanner/oob.py` | SSRF 점검용 OOB 콜백 리스너 (127.0.0.1, 토큰별 수신 기록) | ✗ |
| `scanner/report.py` | result.json → 문서형 보고서(PDF) + 명령줄 (항목별 결과, 발견 상세, 조치 방안, 정확도) | ✗ |
| `scanner/report_dash.py` | result.json → 터미널풍 HTML 대시보드 (경로 그래프·발견 뷰어·정확도, 외부 라이브러리 없음) | ✗ |
| `scanner/__main__.py` | 명령줄 실행 진입점 (`--progress` 면 진행 신호 `@@ {json}` 도 출력) | ✗ |
| `scanner/web.py` | 브라우저 점검 화면: URL 입력 → 스캐너 자식 프로세스 실행 → 실시간 진행 → 보고서 | ✗ |

## 로드맵

- [x] 스코프 가드, 크롤러, 파라미터 분류(규칙/LLM)
- [x] 검증 엔진 틀 + 헤더 점검(OW-SH, OW-CK, SN)
- [x] Reflected XSS (마커 + 특수문자 반사 위치 판별, 실제 스크립트는 보내지 않음)
- [x] Stored XSS (같은 페이지에 다시 출력되는 경우)
- [x] DVWA 실측: xss_r, xss_s(Stored 2건), csp 검출
- [x] SQLi (에러 기반, 불리언 기반 — 탐지만)
- [ ] SQLi 시간 기반, Open Redirect
- [x] 경로 조작(FD), 명령/템플릿 인젝션(CI — 시간 지연·SSTI, 탐지만)
- [x] 응답 기반: 디렉터리 인덱싱(DI)·에러 페이지(EP)·관리자 페이지(AE)·불필요 메서드(WM)·CORS(OW-CO)
- [ ] 2계정 IDOR 테스트
- [ ] `--no-llm` vs LLM 벤치마크 (Juice Shop, DVWA)
