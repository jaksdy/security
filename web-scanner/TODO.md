# 고칠 것 목록

코드 리뷰 중 발견한 문제. `[x]`는 고친 것이고, 테스트는 `tests/test_fixes.py`에 있다 (`python -m pytest -q`).

## 버그

- [x] **allowed_hosts 대소문자** — 설정을 읽을 때 소문자로 정규화 (`config.py`)
- [x] **exclude_paths 접두사 비교** — 경로 단위 비교로 변경. `/logout` 제외 시 `/logout-history`는 통과 (`http_client.py: is_excluded_path`)
- [x] *(리뷰 중 추가 발견)* **allowed_hosts를 문자열로 쓰면 스코프가 뚫림** — `allowed_hosts: 127.0.0.1:8000`처럼 목록이 아닌 문자열로 쓰면 `in`이 부분 문자열 비교가 된다. 목록이 아니면 거부

## 안전

- [x] **위험한 GET 링크 요청** — 경로·쿼리에 `skip_link_words`(delete, remove, logout 등)가 있으면 요청하지 않음. 의도적으로 보수적이라 `/logout-history`처럼 안전한 링크도 건너뛸 수 있음 (`crawler.py: dangerous_word`)

## 설정·실행

- [x] **설정값 검증 부족** — 빈 파일, 목록 형식, 알 수 없는 키(오타), 값 범위(`max_requests_per_second > 0` 등), provider 이름을 확인하고 한국어 메시지로 안내
- [x] **중간에 멈추면 결과가 하나도 안 남음** — Ctrl+C·에러가 나도 지금까지 결과 저장. `result.json`에 `complete` 표시, 분류 전 항목은 `plan: null`
- [x] **`tag()` 함수가 반복문 안에 정의됨** — 모듈 수준 `format_tag()`로 이동

## LLM provider

- [x] **`except TypeError`가 너무 넓음** — 인증 관련 TypeError만 처리하고, 그 외는 그대로 올려 보냄
- [x] **Ollama 응답이 JSON이 아니면 멈춤** — `ValueError`도 처리
- [x] **Ollama는 포기 로직이 없음** — `disabled`/`_give_up`을 부모 클래스로 올림. Ollama 연결 실패 시 한 번만 안내 후 포기

## 분류기

- [x] **프롬프트에 대상 사이트 값이 그대로 들어감** — `<untrusted_data>`로 감싸고 그 안의 지시는 따르지 말라고 명시, 값 40자 제한. LLM이 묻지 않은 파라미터 이름으로 답해도 무시
- [x] **민감한 값이 LLM으로 전송됨** — `credential` 파라미터는 보내지 않고, 토큰처럼 보이는 긴 값은 `<token>`으로 가림
- [x] **LLM 호출 비용** — `llm.only_unknown: true`면 규칙으로 분류 못 한(`other`) 파라미터만 LLM에 묻는다. 벤치마크 때는 `false`
- [x] **파라미터 단위 / 엔드포인트 단위 점검 구분** — 검증 엔진에서 점검마다 `unit`(site / endpoint / param)을 정한다. param 점검만 분류기 결과를 따르고, SN 같은 폼 단위 점검은 엔드포인트마다 한 번 돈다 (`scanner/verify/base.py`). 분류 출력에는 여전히 `csrf_token -> CF, IS, SN` 처럼 보이지만 실행은 단위대로 함

## 검증 엔진

- [x] 틀: `Check`/`Engine`/`Finding`/`oracle.py` + `--verify`. 응답 헤더는 `ScopedClient.observed`에 기록해서 헤더 점검은 추가 요청 0회
- [x] 첫 점검: OW-SH(보안 헤더), OW-CK(세션 쿠키 속성), SN(평문·GET 비밀번호 폼) — `tests/test_verify.py`
- [x] **로그인 페이지가 SN 대상에 안 들어감** — `auth.py` `Session`이 로그인 전에 받은 로그인 페이지를 `login_page_html`/`login_page_url`로 남기고, `crawler.login_form_endpoints()`가 그걸로 로그인 폼만 엔드포인트로 되살림 → `merge_login_forms()`가 크롤링 결과에 중복 없이 더함(`__main__.py`). DVWA 실측: `login.php`가 엔드포인트로 들어와 SN이 "비밀번호 평문 전송" 새로 검출(XS·SI·CI는 기존 안전규칙대로 그대로 건너뜀)
- [x] **SN 의 HTTPS 강제 여부** — 비밀번호 폼이 https 면 같은 주소를 http:// 로도 접속해 리다이렉트(절대경로 https:// Location)되는지 확인. 상대경로 Location 은 강제로 안 침
- [ ] **세션 쿠키 판별이 이름 규칙뿐** — 애매한 이름은 LLM 판단 영역 (OW-CK)
- [x] **XS (Reflected)** — 마커+`"'<>`+마커를 보내고 반사 위치(본문/속성/스크립트/textarea)별로 탈출 문자가 살아 있는지 판정 (`checks/xss.py`, `tests/test_xss.py`)
- [x] **점검 요청 안전 규칙** — `verify/request.py`. 위험 키워드 URL, 비밀번호 칸 있는 폼은 항상 제외, POST 폼은 `submit_forms: true` 일 때만
- [ ] **XS: 스크립트 안 문자열 탈출** — `var a = '마커'` 처럼 JS 문자열 안이면 `'` 만으로도 탈출 가능. 지금은 `</script>` 로 닫는 경우만 판정 (놓칠 수 있음)
- [ ] **XS: 속성값에 > 가 들어 있는 태그** — `<a title="a>b" value="마커` 처럼 따옴표 안의 `>` 때문에 문맥을 본문으로 잘못 볼 수 있음. 필요해지면 HTML 파서 기반으로
- [ ] **XS: href/이벤트 속성** — `href="javascript:..."`, `onclick="..."` 처럼 특수문자 없이도 실행되는 자리는 아직 안 봄
- [x] **XS: Stored (같은 페이지)** — POST 폼은 제출 후 폼이 있던 페이지를 다시 열어 마커가 남았는지 확인. DVWA `xss_s` 의 `txtName`·`mtxMessage` 검출
- [ ] **XS: Stored (다른 페이지)** — 저장된 값이 관리자 화면 등 다른 페이지에 출력되는 경우는 아직 못 찾음. 크롤링한 페이지를 다시 훑어 마커를 찾는 방식 검토
- [x] **(DVWA 실측 중 발견) 버튼 값을 안 보내서 서버가 폼을 무시함** — DVWA 는 `isset($_POST['btnSign'])` 로 제출 여부를 확인. 첫 submit 버튼을 `Endpoint.buttons` 에 따로 두고 요청 때만 같이 보냄 (`crawler.py`, `verify/request.py`)
- [ ] **실측 후 DVWA 초기화** — `submit_forms: true` 로 돌리면 방명록에 마커가 남는다. 실측 후 `setup.php` 에서 Create / Reset Database
- [x] **SI (에러 기반 + 불리언 기반)** — 탐지만, 데이터 추출 페이로드 없음. DVWA `sqli`(에러, MySQL)·`sqli_blind`(불리언, 문자형) 검출, 다른 SI 대상 6개 오탐 없음 (`checks/sqli.py`, `tests/test_sqli.py`)
- [x] **SI: 시간 기반** — 에러도 숨기고 응답도 같은 페이지용. 규칙 고정 접미사(숫자형·문자형 × MySQL sleep)를 원래 값 뒤에 붙여 지연값 2개로 보내고 재확인(CI 와 같은 지연 오라클) → `--no-llm` 에서도 탐지. 다 막히면 LLM 루프
  - [ ] PostgreSQL 규칙 템플릿: `AND pg_sleep(N)` 은 void 타입 오류로 지연이 안 생겨 제외함(리뷰 2026-12-01). 불리언으로 감싼 형태 + 허용 목록 조정 후 다시 추가
- [x] **SI: 원래 값이 빈 칸이면 1 을 씀** — 검색어 칸처럼 "1"이 아무것도 매치 안 하면 참·거짓이 둘 다 "결과 없음"이 되어 구별 안 됨 → 원래 값이 비어 있을 때만, 원래 값에 기대지 않는 절대 조건(OR 로 강제 전체 매치, AND 로 강제 매치 없음, `oracle.ABSOLUTE_BOOLEAN_PAIRS`)을 추가로 비교
- [x] **정확도 측정 스크립트** — `labs/dvwa_levels.py`: DVWA low~impossible 4단계를 돌려 정답과 비교 (XS·SI 정탐 13, 오탐 0, 미탐 0. DOM XSS·쿠키 입력 등은 '미지원'으로 따로 표시). `labs/reset_dvwa.py` 로 DB 초기화
- [x] **(측정 중 발견) select 기본값을 빈 칸으로 수집** — 크롤러가 선택된/첫 option 값을 쓰도록 수정
- [x] **(측정 중 발견) 한 줄만 바뀌는 응답을 불리언 SQLi 로 못 잡음** — 안정된 페이지는 완전 일치로 비교, 참·거짓 모두 재확인
- [x] **FD (경로 조작)** — file 타입 파라미터에 상위 경로로 시스템 파일(/etc/passwd, win.ini)을 가리켜 고유 문자열이 나타나는지. 읽기 전용·탐지만 (`checks/fd.py`). DVWA `fi[page]` 검출(low·medium)
- [x] **CI (코드/명령 인젝션)** — ① SSTI: 산술식을 서버가 계산하는지 ② 시간 지연: 응답을 늦추는 입력이 실제 응답 시간을 늘리는지(서로 다른 지연값으로 재확인). 시스템 변경 명령 없음 (`checks/ci.py`). DVWA `exec[ip]` 검출
- [x] **(CI 구현 중 발견) 지연 점검은 기본 10초 타임아웃에 걸림** — `send(timeout=)` 추가, CI 는 `max(지연)+12초` 로 요청
- [x] **(CI 실측 중 발견) 끝나지 않는 명령 금지** — `ping -n` 은 리눅스에서 횟수 제한이 없어 서버에 무한 ping 이 쌓임. ping 템플릿 제거, 스스로 끝나는 `sleep` 구분자만 사용
- [x] **(CI 실측 중 발견) 느린 기준값** — `1` 을 넣으면 `ping 1`(0.0.0.1)이 13초 걸려 지연이 묻힘. 기준 대신 '서로 다른 지연값의 차이'로 판정하도록 변경
- [x] **CI: high exec — 검증기 LLM 보조 루프 추가** — 규칙 지연 템플릿이 모두 막히면 LLM 에게 우회 지연 템플릿을 받아(`verify/llm_assist.py: suggest_delay_templates`) **같은 시간 지연 오라클로 결정적 재확인**. 판정은 여전히 코드. DVWA high 는 `| `(공백 있는 파이프)만 막고 `|sleep`(공백 없는 파이프)은 통과 → LLM 이 이걸 제안. 가짜 서버로 "규칙만 미탐 → LLM 제안 탐지" 검증 (`tests/test_llm_assist.py`). **종단 실측은 ANTHROPIC_API_KEY + provider:claude 필요(미실행)**
- [x] **CI: 윈도우 시간 지연** — 리눅스 `sleep` 뿐이던 지연 입력에 윈도우(cmd.exe) `ping -n {d} 127.0.0.1`(기본 4번만 보내고 끝나 안전) 추가. 대상 OS 를 모르니 둘 다 시도, ping 은 1초 단위라 분수 지연(테스트용 등)이면 조용히 건너뜀
- [x] **FD: high 단계** — DVWA high `fi` 는 파일명이 `file` 로 시작해야 한다. `file` 접두사 + 상위 경로 변형 추가로 검출
- [ ] **CI: SSI/XPath/LDAP 에러 기반** — 아직 SSTI·시간 지연만. 에러 시그니처 방식 추가 가능
- [x] **정확도 측정 재실행** — FD·CI 추가 후 XS·SI·FD·CI 합계 정탐 18, 오탐 0, 미탐 0 (DOM XSS·쿠키 입력·high exec 등은 미지원으로 표시)
- [x] **응답 기반 5종 (DI·EP·AE·WM·OW-CO)** — `checks/server.py`, site 단위. 파라미터 없이 정해진 경로/메서드/헤더로만 요청. DVWA 실측: EP(Apache 버전 배너) 검출, 나머지는 기본 설정상 노출 없음, 오탐 0 (`tests/test_server_checks.py`)
- [ ] **OW-CO 는 호스트 루트만 검사** — 엔드포인트별 CORS(특히 API)는 아직. 필요하면 unit 을 endpoint 로
- [x] **AE 경로 사전이 짧음** — 흔한 10개만 → 범용 경로(admincp·backend·dashboard 등)·흔한 CMS(WordPress·Joomla·Drupal)·DB/서버 관리 도구(phpMyAdmin·Adminer·Tomcat Manager)까지 38개로 보강
## 남은 점검 10개 (새 세션에서: "webscanner 남은 점검 이어서")

사용자 지시: 남은 점검 다 추가하고 → HTML+PDF 보고서로. 전부 탐지만, 판정은 oracle 결정적 코드.

- [x] **전제조건 없음 (바로) — 3종 완료** (`verify/checks/content.py`, `tests/test_content_checks.py`)
  - [x] **OW-OR** 오픈 리다이렉트 — url 타입 param. 리다이렉트를 따라가지 않고(`send(follow=False)`) Location/meta refresh/js location 이 `evil.example` 로 가는지만 판정(링크 반사는 제외). `//`·역슬래시·스킴만·원래값 덧붙이기 우회 포함. DVWA 4단계 정탐 3·오탐 0
  - [x] **OW-VC** 알려진 취약 컴포넌트 — Server·X-Powered-By 헤더 + JS 배너/파일명에서 버전 추출, `checks/components.yaml`(min<=v<below 규칙) 비교. **데이터는 학습용 샘플 — 실서비스는 OSV/NVD 피드로 교체**. 외부 CDN 은 파일명만. DVWA 해당없음·오탐 0
  - [x] **IL** 정보 누출 — 노출 파일(`.git/HEAD .env .DS_Store *.zip *.sql *.bak phpinfo server-status`)은 **파일 고유 내용으로 확인(soft-404 방지)**, `*.php` 백업본 탐색. 본문 주민번호(검증번호 통과분)·카드번호(Luhn)·민감 HTML 주석. **증거엔 가린 값만**. DVWA phpinfo 검출(처음 4000B 만 봐서 놓쳤다가 20만B 로 수정)
- [ ] **로그인 필요 (auth, 세션 이미 지원)**
  - [x] **IS** 불충분한 세션 관리 — site 단위(`checks/session.py: SessionManagement`). ① 깨끗한 쿠키로 3번 로그인해 세션ID 모아 약한지(`weak_session_ids`: 중복·16자미만·숫자연속) ② 로그인 전후 세션ID 동일=고정 ③ `logout_url` 있으면 로그아웃 후 이전 쿠키 재사용되는지 ④ 쿠키 JWT 의 alg=none·exp없음·약한비밀키(토큰만 로컬 계산). **쿠키를 바꾸므로 끝에 clear+재로그인으로 복원**. Session 에 `fresh_login_ids`·`is_authenticated`(landing_url 로 판별 — login.php 는 DVWA 가 로그인해도 폼을 보여줘 못 씀)·`logout`·`session_cookie_value`(JWT 아닌 세션쿠키 우선) 추가. DVWA 실측: 세션ID 매 로그인 변경·로그아웃 정상 폐기 → **0건, 오탐 0**(참 음성)
  - [x] **CF** CSRF — endpoint 단위(`checks/session.py: Csrf`). **파괴 금지 원칙**: ① 상태변경 요청(POST 또는 비밀번호칸)에 토큰 없음 → 구조적 확인(SameSite 없으면 confirmed, 있으면 candidate) ② 토큰 있고 비밀번호칸 → 토큰 빼면 비밀번호 바뀔 위험이라 **능동확인 안 함**, SameSite 만 candidate ③ 토큰 있고 무해(비번칸 없음)+submit_forms → 토큰 비우기/틀린값으로 보내도 같은 응답인지 능동확인(`token_ignored`). DVWA low 실측: 토큰 없는 상태변경 11건 candidate(low 는 실제로 토큰 없음·정탐이나 공격적 → 중요요청 선별은 LLM 몫). 능동 제출 없음
  - [x] **FU** 악성 파일 업로드 — param(input type=file) 단위(`checks/upload.py`). **상수 하나만 echo 하는 무해 PHP 마커**(`<?php echo "WS"."…"; ?>`, 시스템명령·파일조작 없음)를 확장자 우회(.php/.php.jpg/.pHp/.phtml)로 올리고, 저장 경로를 GET 해서 마커가 **실행된 결과**로 나오면 confirmed(코드실행), 원본이 그대로면 candidate(저장·노출). `upload_files` 꺼지면 skip. 파일명 `wsmark_` 접두사 → reset 이 지움. 저장경로는 `urljoin` 으로 상대경로(../../hackable/uploads) 해결. **DVWA low 실측: confirmed RCE**
  - [x] **CC** 쿠키 변조 — site 단위(`checks/logic.py`). 로그인 쿠키 중 userid=/role=/admin= 등 권한·식별 의미(`oracle.tamper_values`)만 바꿔 인증 페이지 재요청, 응답 달라지면(`response_changed`) candidate. 세션ID(불투명 난수)는 대상 아님. 끝에 쿠키 복원. **한계: 크롤러가 쿠키를 따로 안 모아 '현재 쿠키'만**. DVWA 실측 0건(PHPSESSID·security 는 권한쿠키 아님)
  - [x] **PV** 프로세스 검증 — endpoint 단위(`checks/logic.py`), manual. 금액·수량·단계(price/amount/qty/step…) 의미 파라미터나 단계형 URL 을 `oracle.process_candidates` 로 찾아 **후보만 candidate 로 제시**(자동판정 없음, 요청도 안 보냄). DVWA 실측: captcha 의 step 1건 candidate
- [ ] **인프라 선행**
  - [x] **AC** 접근제어 우회(IDOR·인증우회) — param(GET id/email) 단위(`checks/access.py`), needs auth+second_account. 계정 A 응답을 ①세션 없이 ②계정 B 세션으로 재전송해 비교(`oracle.access_control_verdict`, similarity). ① 세션 없이 같은 내용=인증 우회(IA, **confirmed**) ② 로그인 필요하지만 B 도 접근=IDOR(IN, **candidate** — 데이터가 남의 것인지까지는 코드로 못 가려 사람/LLM 판단, 카탈로그 llm_assist). **GET 만 재전송(POST 파괴 방지)**, 쿠키 A↔없음↔B 바꿔끼우고 복원. 배선: config `second_account`(auth 와 같은 형식), `__main__` 이 별도 client 로 B 로그인→쿠키만 Context 에, `available` 에 second_account 추가, Session.`looks_like_login` 추가. DVWA 2계정(admin·gordonb) 실측: candidate 2건(sqli·info.php — 둘 다 공유 데이터라 후보로만, confirmed 0). **DVWA 기본 랩엔 진짜 per-user IDOR 가 없음** → 실제 시연은 Juice Shop(SPA 크롤링 선행) 등 필요
  - [ ] **SF** SSRF — needs oob. OOB 콜백 수신 수단(로컬 리스너) 필요. 없으면 engine 이 needs 로 자동 skip. 보류 가능
  - [ ] **AC 개선**: id 변조(3번째 방법)·'B 본인 데이터와 다른지' 판별은 미구현. per-user 판정을 LLM 으로 넘기면 sqli 같은 공유 데이터 후보를 걸러낼 수 있음
- [x] 배선 완료: `Context.available` 에 session 있으면 auth, 둘째 계정 로그인되면 second_account. oob 는 아직(SF 용)
- [~] **이번 세션 공용 배선 선작업(IS·CF·FU·CC 용, 점검 클래스는 아직 없음)** — `Finding.confidence`(confirmed/candidate), `ScopedClient` 쿠키 스냅샷/복원/clear, config `logout_url`·`upload_files`, `send(files=)` multipart, `reset_dvwa.py` 업로드 마커 정리. `oracle.py` 에 IS(세션ID 약함·JWT)·CF(토큰·SameSite)·CC(권한쿠키 변조)·FU(업로드 경로)·PV(후보) 판정 함수도 추가됨 → 다음은 이 오라클들을 쓰는 점검 클래스 + 테스트
- [ ] **검증기 LLM 보조 루프 방향 전환(2026-11-27 합의)** — "일반 스캐너와 뭐가 다르냐"에 대한 답으로, 규칙이 막힌 뒤 LLM 이 **다음 공격 입력을 제안**하고 판정은 결정적 오라클이 하는 제안→검증 루프. CI(exec high)로 시범 완료. SI(시간기반 우회)·CF(중요요청 선별)·AC 로 확장 예정. `--no-llm` 벤치마크를 '분류 정확도'가 아니라 '실제 탐지율'로 보여주는 게 핵심 근거
- [ ] 그 다음: **HTML + PDF 보고서** (`result.json` 의 verify + `labs/dvwa_levels.py` 정확도표를 데이터로, 디자인 스킬로 HTML→PDF)

## 연습 대상에서 확인한 것 (labs/)

- [x] **로그인 세션 지원** — scope 의 `auth` 항목으로 폼 로그인. 숨은 CSRF 토큰·버튼 값 자동 포함, 로그인 후 추가 쿠키(`security: low`), 세션이 끊기면 최대 3번 재로그인 (`scanner/auth.py`, `tests/test_auth.py`)
  - [x] DVWA 실측 — 로그인 후 요청 54회, 엔드포인트 58개 (비로그인 때 3개). 취약점 페이지 전부 수집됨
- [x] **xss_r 의 `name` 파라미터에 XS 가 안 붙음** — `web_checks.yaml`의 XS `param_types`에 `template` 추가
- [x] **입력 타입을 분류에 안 씀** — `Param.input_type` 추가. `file`·`password`·`email`·`number`·`url`·`search`·`textarea`는 이름보다 먼저 적용, LLM 프롬프트에도 전달 (`planner.py: classify_param`)
- [x] **같은 이름 파라미터 중복** — 폼·URL 모두 엔드포인트 안에서 이름 중복 제거
- [x] **건너뛴 URL 출력이 너무 김** — 스코프 밖 호스트는 상위 5곳 개수로 요약, 전체 목록은 `result.json`의 `skipped`
- [ ] **hidden 필드 분류** — `MAX_FILE_SIZE` 같은 hidden 값은 여전히 `other`라 CI·SI·XS 대상이 된다. hidden 은 사용자가 바꾸지 않는다고 서버가 믿는 값이라 변조 대상으로는 의미가 있지만, 점검 우선순위는 낮춰도 됨 (LLM 판단 영역)
- [x] **submit 버튼을 파라미터로 수집** — `submit`, `button`, `image`, `reset` 입력은 점검 대상에서 제외 (로그인할 때는 버튼 값도 같이 보냄)

## 크롤러 한계

- [x] **스코프 밖 URL도 max_pages에 포함** — 실제로 보낸 요청 수로 셈
- [x] **정적 HTML만 분석 → 브라우저 크롤링 추가** (`browser_crawl: true`, `scanner/browser_crawler.py`) — Playwright 로 페이지를 렌더링해 화면의 링크(해시 경로 `#/login` 포함)와 브라우저가 보내는 XHR/fetch 를 엔드포인트로 모은다. Juice Shop: 엔드포인트 1개 → 16개(`/rest/products/search?q=` 등). GET 만 실제 전송, POST 는 기록만, 클릭·입력 없음, 모든 요청은 스코프·속도 제한 관문을 거침. 기본 꺼짐
  - [x] **JSON 바디 API** — 브라우저가 가로챈 JSON POST 를 엔드포인트로 기록(`Endpoint.json_body`, `Param.location="json"`)하고 점검 때 원래 바디를 복사해 점검 칸만 바꿔 보낸다(다른 칸의 타입·중첩 구조 보존). 비밀번호·토큰 류 값은 저장하지 않고, 비밀번호 칸이 있는 API 는 폼처럼 점검하지 않는다. 최상위의 단순 값(문자열·숫자)만 점검 칸이고 중첩 객체·배열 안은 아직 못 본다
  - [x] **SPA 폼 모의 제출** — 폼에 무해한 값을 채우고 제출 버튼을 눌러 앱이 보내려는 요청을 가로챈다. GET/HEAD 가 아닌 요청은 서버로 보내지 않고 막으므로 서버 상태는 안 바뀐다. 위험 키워드 버튼은 누르지 않는다. 폼이 아닌 곳(검색창 Enter, 버튼 클릭만으로 동작)은 아직 못 봄
  - [x] **경로에 값이 들어가는 API** (`/rest/products/1/reviews`) — `crawler.path_id_params`: 경로를 '/'로 나눈 조각 중 순수 숫자만 `Param(name="id_<순번>", location="path:<순번>")`로 보고(영문 slug 등은 안전하게 추측 못 해 제외), `endpoint_from_url`(정적·브라우저 크롤러 공용)이 쿼리와 합쳐 담는다. 이름이 `id_`로 시작해 분류기(`classify_by_rule`)가 기존 'id' 타입으로 보고 SI·AC 를 그대로 붙인다(분류기 안 고침). `request.send()`가 `location.startswith("path:")`인 override 는 쿼리·폼이 아니라 그 자리의 URL 경로 조각(quote(safe="")로 인코딩)을 바꿔 보낸다 — AC 의 id 값 변조(이웃 ±1)·SI 의 불리언/시간 기반이 수정 없이 그대로 동작(테스트로 확인). 테스트 7개(`tests/test_path_params.py`). Juice Shop 재실측 완료 — 아래 클릭 자동화가 `/rest/products/1,6,24,52/reviews`, `/api/Products/1` 을 실제로 찾아내고, `id_3`(path:3) 파라미터로 정확히 담기는 것 확인(발견은 없음 — 이 API 들은 단순 id 변조에 취약하지 않음)
  - [x] **검색창(폼 밖) 자동화** — `browser_crawler._dry_run_search`: `<form>` 밖에 혼자 있는 입력 칸 중 type·name·id·aria-label·placeholder·role 에 'search'(또는 '검색')가 있으면 무해한 글자("wstest")를 넣고 Enter 만 누른다. 클릭처럼 '무슨 동작인지 모르는' 위험이 없다 — GET 외엔 `_on_route` 가 그대로 막는다.
  - [x] **일반 버튼 클릭 자동화(상품 카드 등)** — 사용자 지시로 안전장치를 완화: `_on_route`가 PUT/PATCH/DELETE 는 항상 차단, POST 는 `submit_forms`일 때만 전송(그 외엔 기록만, 서버엔 안 나감); '무슨 동작인지'는 메서드가 막고 '라벨이 위험한지'만 `_click_buttons`가 따로 거른다(스코프의 `skip_link_words`). `<form>` 밖의 button/`role=button`을 최대 `MAX_CLICKS_PER_PAGE`(15)개 누른다. 실측 중 겪은 문제 두 가지와 해법:
    1. 웰컴 배너 같은 오버레이가 로드 후 지연 렌더링되어 첫 `_dismiss_overlays` 호출로는 못 잡음 → 1초 대기 후 한 번 더 호출(`crawl()`에서 두 번 부름)
    2. 언어 전환처럼 화면 전체를 다시 그리는 클릭이 그 전에 모아둔 버튼 핸들을 전부 못 쓰게(DOM 에서 떨어져나가게) 만들어, 뒤쪽 후보(상품 카드)를 영영 못 누름 → 클릭마다 버튼 목록을 다시 읽고(`break`로 바깥 while 루프 재진입), 메뉴를 여는 토글(`aria-haspopup`)과 내비게이션 바·드로어(`mat-toolbar`, `mat-sidenav`, `nav`, `header`, `[role=toolbar]`) 안의 버튼은 건너뜀(Esc 로도 안 닫히는 경우가 있고, 콘텐츠도 아님)
    Juice Shop 실측: `/rest/products/1,6,24,52/reviews`, `/api/Products/1` 발견. 테스트 6개(상품 카드 클릭, 폼 안 버튼 중복 클릭 방지, 오버레이 치우기, DOM 재렌더링 뒤 재조회, PUT/DELETE 차단, POST 는 submit_forms 일 때만)
  - [ ] **로그인된 SPA 크롤링 실측** — 쿠키는 넘기지만 SPA 는 토큰을 localStorage 에 두는 경우가 많아 Juice Shop 로그인 상태 크롤링은 아직 시험 안 함
- [ ] **쿠키·헤더·JSON 바디 미수집** — 쿼리스트링과 폼만 본다. CC(쿠키 변조), API 점검에 필요

## 환경

- [x] **Docker Desktop 실행 불가** — 두 가지 문제가 겹쳐 있었다. 2026-11-26 해결, 재시작 후에도 정상 확인
  1. Windows 하이퍼바이저가 꺼져 있었음 → 재부팅 후 켜짐. NoxPlayer 등이 다시 끌 수 있으니 Hyper-V 끄라는 안내는 거절할 것
     - 재발 시: 관리자 PowerShell에서 `bcdedit /set hypervisorlaunchtype auto` 후 재부팅
  2. Docker Desktop 4.70~4.91의 소켓 버그(`dockerInference`, `engine.sock` 접근 불가, docker/desktop-feedback#460) → 4.100.1로 업데이트
     - 재발 시: Docker 종료 후 `%LOCALAPPDATA%\Docker\run`, `%LOCALAPPDATA%\docker-secrets-engine` 폴더 이름을 바꾸고 다시 실행
