> [!note] 2026-11-07 작성 당시의 기록이다. 이후 제보·공개 결과는 eml_parser — punycode DoS 제보·공개 (GHSA-hq2v-5mvc-g686) 참고.

# eml_parser variant analysis — 발견 1건 (2026-11-07)

대상: `GOVCERT-LU/eml_parser`, HEAD `c3c9a0833dc51c72e8cdd561fc219bbd65f2688d` (2026-10-28).
확인 환경: WSL Ubuntu, Python 3.14.4, `idna==3.20` (pyproject.toml의 `idna>=3.20` 하한과 동일),
`eml_parser`를 해당 HEAD에서 `pip install -e .`로 로컬 설치.

**결론: 새로운(기존 8개 GHSA와 다른 근본 원인의) 알고리즘 복잡도 DoS를 하나 찾았고, 실제
라이브러리를 돌려서 End-to-End로 재현/측정까지 완료했습니다.** 아직 보고 전 단계입니다 — SECURITY.md가
없는 타겟이므로 리포트 경로는 MITRE CNA-LR 직접 신청이 필요하고, 그 전에 추가 변종 조사를 마칠지
여기서 끝내고 바로 리포트 절차로 갈지는 사용자 판단이 필요합니다.

## 한 줄 요약

`EmlParser.get_ascii_host()`가 URL 호스트를 ASCII/punycode 형태로 바꿀 때 Python 표준 라이브러리의
`str.encode("punycode")`를 호출하는데, 이 코덱은 "서로 다른 비-ASCII 코드포인트가 많이 섞인" 입력에서
경험적으로 2차(quadratic) 시간이 든다. 개별 호스트 1개당 비용은 `idna` 패키지 자체의 방어적 길이
제한(전체 도메인 1024자)에 의해 ~0.09초로 상한이 걸려 있어 작아 보이지만, **한 메일 본문에 이런
호스트가 몇 개 들어가는지에는 아무 제한이 없다.** 그 결과 메일 본문 텍스트(첨부파일도, 깊은 MIME
중첩도, 헤더 개수도 전혀 필요 없음 — 순수 본문 텍스트만으로) 바이트당 처리 비용이 평범한 텍스트보다
**약 800~900배** 느려진다. 이는 디폴트 생성자 `EmlParser()`로, 어떤 옵션도 켜지 않고도 트리거된다.

## 근본 원인

`eml_parser/parser.py`의 `get_ascii_host()`:

```python
@staticmethod
def get_ascii_host(host: str) -> str | None:
    if not host.isascii() or '%' in host:
        try:
            labels = idna.uts46_remap(urllib.parse.unquote(host), std3_rules=False, transitional=False).split('.')
            for position, label in enumerate(labels):
                if label.isascii():
                    continue
                idna.check_initial_combiner(label)
                idna.check_bidi(label)
                if not all(idna.valid_contextj(label, index) for index, char in enumerate(label) if char in '‌‍'):
                    return None
                labels[position] = f'xn--{label.encode("punycode").decode("ascii")}'
        except idna.IDNAError:
            return None
        host = '.'.join(labels)
    return None if eml_parser.regexes.forbidden_domain_char_regex.search(host) else host
```

이 함수는 `parse_email()`의 본문 URL/도메인 재추출 루프(아래)에서, **중복 제거된 각 URL마다 한 번씩,
무조건** 호출된다:

```python
for url in dict.fromkeys([*list_observed_urls, *list_observed_urls_noscheme]):
    ...
    host = urllib.parse.urlparse(url if ':/' in url else '//' + url).hostname
    ascii_host = self.get_ascii_host(host.rstrip('.')) if host else None
    ...
```

그리고 `list_observed_urls`/`list_observed_urls_noscheme`는 `get_uri_ondata()`가 **디폴트 생성자
설정에서도** 채운다 — `include_www`/`include_href`/`include_raw_body` 옵션과 무관하게, 본문의 모든
텍스트 조각에 대해 `url_regex_simple.findall(body)`가 항상 실행된다(`include_www=True`일 때만
`url_regex_www`로 바뀌는 것뿐, "URL을 찾는다" 자체는 끌 수 없음).

**비용이 어디서 오는가:** `idna.check_initial_combiner`/`check_bidi`/`valid_contextj`는 실측상
무시할 수준(μs 단위)이고, 전체 비용은 거의 전부 `label.encode("punycode")` 한 줄에서 나온다.
Python 표준 라이브러리의 punycode 코덱(RFC 3492 "generalized variable-length integers" 인코더)은
레이블에 서로 다른 비-ASCII 코드포인트가 많을수록(특히 전부 distinct하고 증가하는 순서일 때)
경험적으로 2차 시간이 든다 — 길이를 2배로 늘리면 시간이 약 4배로 늘어나는 패턴을 여러 스케일에서
일관되게 확인했다(아래 측정값 참고). 이는 eml_parser 자체 버그가 아니라 CPython 표준 코덱의 알려진
특성이지만, eml_parser가 **길이/개수 제한 없이 신뢰할 수 없는 입력에 직접 먹인다**는 게 노출 지점이다.

`idna` 패키지(현재 핀: `idna>=3.20`)의 `uts46_remap()`은 전체 도메인 문자열이 1024자를 넘으면
`IDNAError("Domain too long")`를 던지고, `get_ascii_host()`의 `except idna.IDNAError: return None`가
이를 즉시(거의 0초) 잡아낸다. 즉 **호스트 1개당** 최악의 비용은 이 1024자 캡에 의해 ~0.09초 선으로
막혀 있다. 하지만:

- 이 캡은 "개별 호스트당" 한도일 뿐, **메시지 전체에서 이런 호스트가 몇 개나 나오는지**는 전혀
  제한하지 않는다.
- 본문 텍스트 자체의 전체 크기 제한도 없다(`MAX_TEXT_ATTACHMENT_SIZE`는 "첨부파일"에만 적용되고,
  메일의 1차 inline 본문 text/plain·text/html 파트는 첨부파일이 아니므로 이 제한을 받지 않는다 —
  `is_text_part()`가 attachment 여부를 가려서 체크하기 때문).
- 따라서 공격자는 ~1000자짜리 distinct-코드포인트 호스트를 본문에 필요한 만큼 반복해서 넣기만
  하면, "호스트당 비용(~0.09초) × 호스트 개수"가 그대로 쌓인다. 이는 본문 크기에 대해 **선형**이지만,
  바이트당 비용이 평범한 텍스트의 수백 배에 달하는 선형이다.

## 실측 (실제 eml_parser 라이브러리로 End-to-End 검증, 추측 아님)

재현 스크립트는 전부 WSL 로컬 scratch 디렉터리(`/mnt/c/.../scratchpad/probe_eml_dos*.py`)에
저장되어 있으며, 전부 무해한 더미 데이터(CJK 유니코드 문자, 실제 공개 Public Suffix 항목인
`xn--p1ai`)만 사용했고 실행 가능한 공격 페이로드는 전혀 생성하지 않았다 — 순수하게 "이 코드 경로의
처리 시간"을 측정하기 위한 것이다.

| 테스트 | 결과 |
|---|---|
| `str.encode("punycode")` 단독, 길이 500/1000/2000/4000/8000/8192, 서로 다른 코드포인트로 채움 | 0.02s / 0.08s / 0.34s / 1.34s / 5.30s / 5.51s — 길이 2배마다 시간 약 4배 (2차 스케일링) |
| 같은 길이(8000)라도 코드포인트가 **반복/좁은 범위**면 | 1.4s (2000종 반복) vs **5.1~5.4s** (전부 distinct, 넓게 퍼짐) — "다양성"이 핵심 변수임을 확인 |
| `idna.uts46_remap()`에 길이 8009 호스트 전달 | 즉시 `IDNAError("Domain too long")` (1024자 캡, `get_ascii_host()`가 0초로 흡수) |
| `check_initial_combiner`/`check_bidi`/`valid_contextj` (길이 1000) | 각각 0.0000s~0.0001s — 무시 가능, 비용은 전부 punycode encode |
| `get_ascii_host()` 단독, 길이 1000 distinct 호스트 | ~0.087s (캡 바로 아래에서의 단일 호스트 비용) |
| **`EmlParser().decode_email_bytes()` 전체 파이프라인**, 본문에 ~1000자 호스트 URL 100개 (본문 총 ~100KB), **디폴트 생성자, 추가 옵션 없음** | **2.5초** |
| 같은 크기(~100KB)의 평범한 영문 텍스트 본문 (URL 없음) | **0.003초** |
| → 바이트당 비용 비율 | **약 830배** |

100개 URL 기준 100KB 본문에 2.5초이므로, 선형 추정(실측 패턴상 "호스트 개수에 선형"이 맞음 — 각
호스트는 독립적으로 캡에 걸려 ~0.09초로 상한이 있으므로, 전체 시간은 거의 정확히 "호스트 개수 ×
0.09초"에 수렴한다)으로:

- 1MB 본문(약 1000개 호스트 분량) ≈ **25초**
- 5MB 본문 ≈ **125초(2분)**
- 10MB 본문(많은 메일 게이트웨이의 스캔 크기 상한에 가까움) ≈ **250초(4분 이상)**

첨부파일도, 깊은 MIME 중첩도, 비정상적으로 많은 헤더 필드도 전혀 필요 없이, **순수 본문 텍스트
하나**만으로 이 비용이 발생한다. 그리고 이 경로(`get_uri_ondata` → 도메인 재추출 루프 →
`get_ascii_host`)는 `EmlParser()`를 옵션 없이 생성해도 항상 실행되는 디폴트 동작이다.

## 이게 기존 8개 GHSA와 다른 "새 발견"인 이유

1-day diff에서 수집한 6개 근본 원인(반복 전체 스캔형 2차 루프, 탐욕적 정규식 백트래킹, 무제한 재귀,
HTML 엔티티 디코딩 순서) 중 어느 것과도 코드 경로/메커니즘이 겹치지 않는다. 특히 가장 최근에 고쳐진
MSL-2026-030(헤더 필드 "개수"에 상한이 없던 문제)과 **구조적으로 같은 클래스**다 — "개별 항목 하나는
저렴하거나 적절히 캡핑되어 있지만, 그런 항목이 메시지당 몇 개까지 허용되는지에 상한이 없다"는 패턴이
헤더 쪽에는 이제 `MAX_PARSED_HEADER_FIELDS`/`MAX_PARSED_HEADER_BYTES`로 막혀 있는데, **본문의
URL→ASCII-host 변환 경로에는 그 대응 짝이 없다.**

## 제안하는 수정 방향 (참고용 — 실제 패치는 메인테이너 몫)

- `get_ascii_host()`를 호출하기 전에 비-ASCII 레이블 하나의 "distinct 코드포인트 다양성"이 아니라
  단순히 **메시지(또는 본문 part)당 `get_ascii_host()` 호출 총 횟수 또는 비-ASCII 호스트 총 처리
  바이트 수**에 상한을 두는 것이 가장 이 프로젝트의 기존 완화 전략(`MAX_PARSED_HEADER_FIELDS`류)과
  일관적이다.
- 또는 `idna`의 1024자 캡보다 훨씬 작은, "실제 DNS 레이블 한도"인 63자로 레이블 길이를 먼저 걸러내는
  방법도 있다(실제 유효한 호스트명의 각 레이블은 RFC 1035상 63자를 넘을 수 없으므로, 63자를 넘는
  레이블은 어차피 유효한 호스트가 아니라고 보고 `get_ascii_host` 호출 자체를 건너뛸 수 있다 — 다만
  이 경우도 "63자짜리 호스트를 몇 개나 반복할 수 있는가"는 여전히 무제한이라 완전한 해법은 아님).

## 추가 라운드 — 같은 패턴("개별 항목은 캡핑되어 있거나 저렴하지만, 항목 총 개수는 무제한")을 가진 다른 지점 탐색

1건 더 찾기 위해, "비싼 레퍼런스 라이브러리 호출이 메시지당 몇 번이나 일어날 수 있는가" 기준으로
세 곳을 추가로 점검했다. 결론: **새로운 취약점은 못 찾음** (전부 이미 안전함을 실측으로 확인).

1. **`idna`/`punycode` 사용처가 코드베이스에 더 있는가** — `grep -rn 'idna\|punycode'`로 전수 확인.
   `get_ascii_host()`의 `label.encode("punycode")` 한 줄이 유일한 호출 지점. 쌍둥이 버그 없음.

2. **`get_obfuscated_ip()` → `socket.inet_aton()`의 긴 숫자열 처리** — justhtml에서 봤던 "`int()`
   변환 전 자릿수 제한 없음" 패턴과 같은 계열인지 확인 (예: `"9"*100000`처럼 수만 자리 숫자열이
   `ipv4_obfuscated_regex`를 통과해 `socket.inet_aton()`에 그대로 들어갈 수 있는지). 실측 결과
   10만 자리까지 전부 0.0005초 이내에 `OSError`로 즉시 거부됨 — CPython의 `inet_aton`은 Python
   `int()`의 큰 정수 변환 경로를 타지 않는 C 레벨 구현이라 해당 안 됨. **안전.**

3. **`decode_body()`가 charset이 선언되지 않은 본문에 대해 크기 제한 없이 `charset_normalizer`
   탐지를 돌리는 경로** — 코드를 보면 `_redetect_if_damaged()`에만 `MAX_CHARSET_DETECTION_SIZE`
   (256KB) 체크가 있고, `charset` 파라미터가 처음부터 `None`인 경우(Content-Type에 charset이
   없는 흔한 경우)는 크기 체크 없이 바로 `decode_string()` → `charset_normalizer.from_bytes()`로
   간다는 점에서 구조적으로 "캡 없는 개별 항목 비용"처럼 보여 유력한 후보였다. 실측으로 순수
   랜덤 바이트(64KB~16MB)와, charset_normalizer의 "여러 인코딩 중 어느 것이 맞는지 판단" 로직을
   더 적극적으로 타게 만든 애매한 멀티바이트 패턴(64KB~4MB) 양쪽 다 테스트: **16MB가 0.19초,
   4MB가 0.08초로 거의 선형**이었고 2차 블로업 징후가 전혀 없었다. `charset_normalizer`
   라이브러리 자체가 전체 버퍼를 다 훑지 않고 샘플링하는 방식으로 이미 잘 구현되어 있는 것으로
   보인다. **안전 (적어도 이 정도 규모에서는).**

이 3가지 중 (1), (2)는 명확히 안전, (3)은 구조적으로는 의심스러웠으나 실측상 문제 없음으로
확인됐다 — "구조를 보고 의심했지만 실제로 돌려보니 아니었다"는 것 자체가 이 작업의 방법론(추측이
아니라 반드시 실측 검증)이 제대로 작동한 사례로 기록해둔다.

## 현재 상태 / 다음 단계

- 이 발견은 아직 외부에 보고되지 않았다.
- SECURITY.md가 없으므로 공식 채널(GHSA)이 아니라 MITRE CNA-LR 직접 신청 경로가 필요 (핸드오프
  문서에 이미 기록된 내용).
- 재현에 사용한 모든 스크립트는 로컬 scratch 디렉터리에만 있고, 실행 가능한 공격 페이로드나 실제
  피해를 유발하는 코드는 생성하지 않았다 — 전부 타이밍 측정용 더미 데이터.
- 같은 패턴으로 한 라운드 더 탐색했지만 추가 발견은 없었다(위 섹션 참고) — 발견은 현재 1건.
- 사용자 판단 필요: 여기서 멈추고 바로 공개/보고 절차(CNA-LR 신청 준비, CVE 설명문 작성 등)로
  넘어갈지, 아니면 아직 안 본 다른 근본 원인 계열을 탐색할지.
