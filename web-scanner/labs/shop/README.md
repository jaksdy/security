# JW SHOP — 연습용 JSP 쇼핑몰

"AI 로 빠르게 만들고 보안은 적당히 챙긴" 국내형 쇼핑몰을 흉내 낸 실측용 사이트.
대부분은 안전하게 짰고(PreparedStatement, 출력 이스케이프, 세션 재발급 등), 실무에서 자주 보이는 실수 몇 개만 남겼다.
DVWA 처럼 "취약점 전시장"이 아니라서 **오탐(안전한 곳을 취약하다고 하는지)** 을 보기에 좋다.

- 구성: Tomcat 9 (JDK 17) + MariaDB 10, JSP 스크립틀릿 (JSTL·프레임워크 없음)
- 실행: `docker compose -f labs/compose.yaml up -d --build shop shop-db` → http://127.0.0.1:4300
- 계정: user1 / user1234!, user2 / user2345!, admin / admin1234!
- 점검: `py -m scanner --scope labs/scope.shop.yaml --verify --no-llm --out labs/result.shop.json`
- 브라우저로 점검: `py -m scanner.web` → http://127.0.0.1:8800 에 `http://127.0.0.1:4300/index.jsp` 입력
- 정리: `py labs/reset_shop.py` (스캐너가 등록한 리뷰·주문·가입 회원 삭제)
- JSP 는 읽기 전용 마운트라 `app/` 을 고치면 다시 빌드 없이 반영된다.

## 화면·API

| 경로 | 내용 |
|---|---|
| index.jsp | 배너·바로가기·특가·신상품 |
| list.jsp?cat=&sort= / search.jsp?q= | 카테고리 목록·정렬 / 검색 |
| product.jsp?id= | 상세(할인가·도착 예정일), 장바구니 담기(AJAX), 바로 구매, 리뷰 |
| signup.jsp | 회원가입 (아이디 중복확인 AJAX, 약관 동의, 입력 검증) |
| login.jsp / logout.jsp | 로그인(세션 재발급, 장바구니 유지) / 로그아웃 |
| cart.jsp, order_cart.jsp | 장바구니 → 주문 |
| mypage.jsp, order.jsp?no= | 주문 내역·주문 상세 |
| notice.jsp, download.jsp?file= | 공지·첨부 다운로드 |
| admin/index.jsp | 회원 관리 (ADMIN 메뉴에만 링크) |
| **api/check_id.jsp?username=** | 아이디 중복 확인 JSON (GET) |
| **api/cart.jsp** | 장바구니 JSON (POST action=add/remove, productId, qty) |

## 남겨 둔 약점 (정답)

| 코드 | 위치 | 실수 내용 | 소스 |
|---|---|---|---|
| SI | list.jsp [sort] | ORDER BY 는 바인딩이 안 돼서 문자열로 붙임 + DB 오류 메시지 출력 | list.jsp |
| XS | search.jsp [q] | 입력칸은 이스케이프했지만 "'…' 검색 결과" 제목에서 빠뜨림 | search.jsp |
| XS (저장형) | product.jsp ← review_write.jsp [content] | 줄바꿈을 `<br>` 로 바꾸면서 이스케이프 누락 | product.jsp |
| AC (IDOR) | order.jsp [no] | 로그인만 확인, 내 주문인지(member_id) 확인 안 함 → 남의 주소·연락처 노출 | order.jsp |
| AC/AE (권한) | /admin/index.jsp | 로그인만 확인, ADMIN 권한 확인 안 함 (메뉴만 숨김) | admin/index.jsp |
| FD | download.jsp [file] | `../` 를 한 번만 지움 → `....//` 로 우회 | download.jsp |
| OW-OR | login.jsp [returnUrl] | `http` 로 시작하는 것만 막음 → `//다른사이트` 통과. **로그인 POST 성공 때만** 이동 | login.jsp |
| CF | review_write.jsp, order_new.jsp | CSRF 토큰 없음, SameSite 미설정 | |
| OW-SH / OW-CK | 전체 | 보안 헤더 없음, JSESSIONID SameSite·Secure 없음 | web.xml |
| OW-VC | 전체 | jQuery 1.12.4 (CDN) | header.jspf |
| SN | login.jsp | HTTP 로 로그인 (연습 환경 특성) | |
| AC (권한 상승) | signup.jsp [role] | 관리자용 회원 등록 코드를 재사용해 숨은 `role` 파라미터를 그대로 저장 → `role=ADMIN` 으로 가입 가능 | signup.jsp |
| BF | signup.jsp | 비밀번호 정책이 길이(8자)만 확인 | signup.jsp |
| CF | order_cart.jsp | 장바구니 주문도 CSRF 토큰 없음 | |
| (정보) | api/check_id.jsp | 아이디 존재 여부 응답 (계정 추측) — 대부분의 서비스가 감수하는 수준 | |

## 안전하게 짠 곳 (여기서 나오면 오탐)

- product.jsp [id], order.jsp [no] 는 `Integer.parseInt` → SQL 주입 불가
- search.jsp 의 SQL (LIKE 값 바인딩), login.jsp 의 SQL
- 상품명·리뷰 작성자·입력칸 value 는 이스케이프
- 로그인 시 세션 재발급(세션 고정 방지), 로그아웃 시 `session.invalidate()`
- 자체 에러 페이지 (톰캣 버전·스택트레이스 안 보임), 디렉터리 목록 꺼짐
- 주문 금액은 화면 값이 아니라 DB 가격 × 수량, 수량 1~10 서버 검증 (장바구니 API 도 동일)
- 회원가입 입력 검증(아이디·이메일·휴대폰 형식, 약관 동의), 중복 아이디는 DB UNIQUE 로 막음

## 첫 실측 (2026-11-28, 규칙만 --no-llm)

| 결과 | 항목 |
|---|---|
| 정탐 | SI list[sort], XS search[q], XS(저장형) product[content], FD download[file], AC order[no] (후보), AE /admin/ (user1 로 접근됨 — 권한 미확인 정탐), CF ×2, OW-SH, OW-CK, OW-VC |
| 미탐 | OW-OR login[returnUrl] — 리다이렉트가 로그인 POST 성공 때만 일어나 GET 파라미터 점검으로는 안 보임. SN — 보고 안 됨 (확인 필요) |
| 오탐 | 없음 (PV order_new[qty] 는 "수동 확인" 후보 — 서버가 1~10 검증하므로 사람이 보면 안전) |
| 맞게 안 나옴 | IS (로그아웃 후 세션 재사용 불가), EP, DI, product[id]·search SQL |

## 2차 실측 (2026-11-28, 새 디자인 + 회원가입, 웹 UI 로 실행, 규칙만)

14건, 에러 0. 1차와 같은 정탐(SI·XS 2·FD·AC 후보·CF 2·OW-SH·OW-CK·OW-VC·PV 후보), 오탐 없음. 달라진 점과 못 찾은 것:

- **AE 가 사라짐** — AE 점검은 응답 앞 2000자에 영어 `admin` 이 있는지만 본다. 헤더가 길어지자 관리자 페이지 본문이
  2000자 밖으로 밀려 못 찾음 (1차 정탐은 회원 목록의 `admin` 아이디 덕분이었음). → 스캐너 개선 거리: 한글 신호, 일반 계정으로 열리는지 비교
- **signup [role] 권한 상승 미탐** — 화면에 없는 파라미터라 블랙박스로는 원리상 추측 필요 (LLM 제안 대상)
- **API 미수집** — api/check_id.jsp·api/cart.jsp 는 링크가 아니라 JS 안에서 호출돼 크롤러가 못 찾음 (JS 분석·브라우저 크롤링 필요)
- **CF signup·order_cart 미보고** — signup 은 비밀번호 칸이 있는 폼이라 안전 규칙으로 안 보냄, order_cart 폼은 장바구니가 비어 있으면 화면에 안 나옴

## 3차 실측 (2026-11-28, 로컬 LLM 비교: 규칙만 ↔ Ollama qwen3:14b)

같은 스코프를 규칙만(`provider: none`)과 로컬 모델(`provider: ollama / qwen3:14b`)로 각각 돌려 비교.

| 모드 | 탐지 수 | 소요 시간 | 비고 |
|---|---|---|---|
| 규칙만 | 14건 | 0.9분 | 기준선 (2차와 동일) |
| qwen3:14b | 13건 | 31.2분 | AC(IDOR) 1건 미탐 — 탐지력이 아니라 **세션 타임아웃 초과 부작용** |

- **판정은 안 바뀐다.** 판정은 전부 결정적 오라클이 내리고 LLM 은 (1) 파라미터 분류 (2) 막혔을 때 우회 입력 제안만 한다.
- **분류는 14b 가 더 정교했다** (`sort`→search, `productId`→id, `rating`→number 등 규칙이 `other` 로 두던 것). 하지만 `other` 기본 처리가 이미 같은 점검을 붙여서 **탐지 목록은 규칙과 동일**했다.
- **AC 미탐의 진짜 원인**: JSP `session-timeout` 은 30분(web.xml)인데 14b 분류가 느려 verify 단계가 31분 뒤로 밀렸다. AC(IDOR) 점검이 둘째 계정 쿠키를 바꿔 끼울 때 그 쿠키가 이미 만료돼 로그인 페이지로 튕기며 "B 가 못 봄 = 안전" 으로 **오판(미탐)**. → 스캐너 개선 거리: verify 직전 또는 세션 만료 감지 시 재로그인해 세션·둘째 계정 쿠키를 새로 받기.
- 참고: DVWA 비교에서 유일하게 LLM 이 보탤 수 있는 케이스(high 명령 인젝션 필터 우회)에서 14b 는 통하는 payload(`|sleep`, 공백 없음)를 가끔만 제안(샘플링마다 흔들림), 9b 는 사실상 무력. 이 용도는 클라우드 Claude 가 안정적이었다.
- 코드 수정: 14b 가 배열 대신 객체(`{"|sleep {d}": ...}`)로 답할 때 추출이 통째로 버리던 버그를 `scanner/verify/llm_assist.py` 에서 고침.

## 4차 실측 (2026-11-30, 로컬 PC, 판정 구조 v2 — 등급·브라우저 실행 증명, 규칙만)

`python -m scanner --scope labs/scope.shop.yaml --no-llm --verify` · 헤드리스 브라우저 켜짐 · 에러 0

| 등급 | 건수 | 내용 |
|---|---|---|
| proven/exec | 2 | XS search[q] (Reflected), XS product[content] (Stored) — Chromium 에서 마커 함수가 실제로 호출됨 |
| proven/content | 1 | FD download[file] (/etc/passwd 고유 문자열) |
| proven/observed | 6 | OW-SH ×4, OW-CK (JSESSIONID SameSite), OW-VC (jQuery 1.12.4) |
| signal | 5 | SI list[sort] (에러 기반이라 신호), CF ×2 (토큰 없음 = 구조적 약점), PV order_new[qty], AC order[no] (IDOR 의심) |

- 3차와 같은 14건, 오탐 없음. 달라진 건 **등급**: 예전 "확정" 이던 SI 에러 기반·CF 토큰 없음은 신호로 내려가고, XSS 2건은 브라우저 실행으로 증명됐다.
- 시도 기록(attempts)이 실제로 남는다. 예: CI 11개 대상·228회, SI 13개 대상·116회 → 보고서의 "미검출" 칸 근거.
- 여전히 미탐: AE /admin/ (한글 화면이라 신호 못 잡음), OW-OR login[returnUrl] (POST 로그인 흐름), signup[role] (숨은 파라미터) — v2 5단계(AI 판정) 대상.
