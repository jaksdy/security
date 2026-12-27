# Variant Analysis 1라운드 — Django / FastAPI·Starlette (2026-08-13)

Django 1-day diff 모음과 FastAPI-Starlette 1-day diff 모음을 few-shot으로 써서 실제 variant
analysis(같은 취약점 패턴이 아직 남아있는 곳 찾기)를 진행한 결과. **결론부터: 이번 라운드에서는
report할 만한 것을 못 찾음.** 다만 후보 발굴 → 실제 벤치마크로 검증 → 기각까지 스테이지 2~3을
제대로 거친 과정이라 기록해둔다. (cve-hunting 스킬의 "체크리스트 통과 못하면 솔직하게 말하라"를
실제로 적용한 사례.)

관련: CVE 프로젝트, 전체 프로세스 플로우차트

## 방법

서브에이전트 2개를 병렬로 돌려서 각각 Django 소스와 Starlette/FastAPI 소스를 실제로 fetch해서
읽게 하고 우리가 수집한 diff와 같은 패턴(공격자 제어 헤더/문자열이 길이 검사 없이
urlsplit/파싱 로직으로 들어가는 곳)이 남아있는지 찾게 함.

## Django — 후보 3개 발견, 전부 실제 벤치마크로 기각

**후보 1&2 (초기 confidence 5, 기각):** `django/http/request.py`의
`HttpRequest.build_absolute_uri()`와 이를 호출하는 `django/contrib/auth/middleware.py`의
`LoginRequiredMiddleware.handle_no_permission()`. `urlsplit()`를 길이 제한 없이 호출하는 건
맞지만 실제로 `location = "//%s" % self.get_full_path()`에서 `full_path`가 항상 `/`로 시작하기
때문에 `urlsplit("///...")`는 **netloc이 항상 빈 문자열로 파싱되고 공격자 데이터는 path로
들어간다.** CVE-2025-27556/64458이 위험했던 이유는 데이터가 **netloc**에 들어가서
NFKC-디컴포지션 검사(`／` 같은 confusable 문자가 `/?#@:`로 분해되는지 체크하는 로직)를 태우기
때문인데, 이 경로는 애초에 그 로직을 타지 않음. `python3 -c "urlsplit('///' + 'é'*300000)"`로
직접 확인 — netloc_len=0, path에 다 들어감, 0.5ms.

**후보 3 (confidence 4 → 부분적으로 재현되나 규모가 안 나옴):**
`django/middleware/common.py`의 `BrokenLinkEmailsMiddleware.is_ignorable_request()` —
`urlsplit(referer)`. 여기는 `referer`가 완전한 URL 문자열이라 attacker가 실제로 netloc에 긴
confusable 문자를 넣을 수 있음 (`Referer: https://<페이로드>.example.com/`, `?` 없이 보내면
"검색엔진" 휴리스틱도 우회됨). 그래서 직접 벤치마크:

```python
# fullwidth solidus(U+FF0F, NFKC로 "/"로 분해되는 confusable 문자)를 netloc에 채워서 테스트
urlsplit('https://' + ('／'*n) + '.example.com/x')
```

| n (문자 수) | 소요 시간 (Linux) |
|---|---|
| 1,000 | 0.44ms |
| 10,000 | 0.23ms |
| 100,000 | 2.26ms |
| 500,000 | 29.2ms |
| 1,000,000 | 51.9ms |

선형보다는 약간 위로 휘는 곡선이긴 하지만(quadratic까진 아님), 문제는 **이 정도 크기의 헤더값을
실제로 보낼 수 있는 서버가 거의 없다는 것** — nginx/gunicorn/uvicorn 기본 헤더 크기 제한은
보통 8~16KB 수준이라, Django 코드에 도달하기도 전에 프론트 서버가 잘라버림. 8~16KB 수준에서는
이 표 기준으로도 1ms 미만이라 DoS라고 부를 수준이 전혀 아님. (참고: Windows에서 실제로 얼마나
느려지는지는 이 환경이 Linux라 직접 확인 못 함 — 완전히 배제하는 건 아니지만, "netloc까지
도달 못 함"인 후보 1&2보다 훨씬 약한 후보였고 크기 제약 때문에 실전성이 낮다고 판단.)

**후보 4 (confidence 2, 조사 안 함):** `django/views/generic/base.py`의 `RedirectView` —
`query_string=True` + 특정 URLconf 설정이 있어야만 성립하는, 개발자 설정 의존적인 케이스라
후순위로 미룸.

## Starlette / FastAPI — 후보 없음

BadHost(CVE-2026-48710)와 같은 패턴(헤더를 검증 없이 URL 조립에 사용)을 가진 다른 지점을
찾아봤으나, `request.url`/`base_url`을 만드는 경로가 전부 이미 패치된 `URL.__init__` 하나로
수렴함. `TrustedHostMiddleware`, CORS의 `Origin` 처리, `Host` 라우트 매처(`routing.py`)도
확인했으나 각각 다른 매커니즘(정규식 완전매치, 단순 비교)을 쓰고 있어 BadHost와 같은
scheme/host/path 혼동 프리미티브가 없음. FastAPI의 OpenAPI/docs 라우트도 헤더를 신뢰하는
지점이 없었음.

## 배운 것 / 다음에 적용할 교훈

1. **"길이 제한 없이 urlsplit 호출"이라는 구조적 패턴 매칭만으로는 부족하다** — 실제로 공격자
   데이터가 취약한 컴포넌트(netloc)에 도달하는지 문자열 조합 로직을 끝까지 추적해야 함. 후보
   1&2는 겉보기엔 완벽히 같은 패턴이었지만 `"//" + 항상슬래시로시작하는값`이라는 사소한 조합
   방식 때문에 netloc이 항상 비게 됨.
2. **실제 타이밍 벤치마크 없이는 "느리다"를 주장하면 안 된다** — 이론적으로 코드 경로가 같아
   보여도 실제로 몇 ms인지, 그리고 그 크기의 입력이 실제로 서버까지 도달 가능한지(HTTP 헤더
   크기 제한)를 반드시 확인해야 함.
3. 다음 라운드 후보: Django 1-day diff 모음의 CVE-2025-64460(XML deserializer O(n²) 텍스트
   누적) 패턴은 이번에 다루지 않음 — 재귀적으로 리스트를 누적하는 다른 시리얼라이저/템플릿
   렌더링 코드가 있는지는 다음 라운드 후보.
4. cve-hunting 스킬의 대상 선정 가이드가 원래 권장한 대로, Django/FastAPI 같은 메가
   프레임워크는 이미 많이 감사됐을 가능성이 높다 (이번 결과가 그 증거이기도 함) — huntr.com
   bounty 목록이나 유지보수자 적은 중소 패키지 쪽으로 대상을 옮기는 게 ROI가 더 나을 수 있음.
