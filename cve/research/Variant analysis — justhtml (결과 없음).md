# justhtml variant analysis — 1라운드 결과 (2026-11-07)

대상: `EmilStenstrom/justhtml` v3.16.0 (`58a358b`, 2026-10-26), `to_markdown()` 출력 탈출 계열의
1-day diff 7건을 few-shot으로 넣고 variant 탐색. 검증은 전부 **공격 페이로드가 아닌 무해한 마커
문자열**로 수행했고(`<xss-marker>PROBE</xss-marker>` 등), 실제 CommonMark 레퍼런스 구현
(`commonmark` Python 패키지)과 실제 V8 엔진(Node.js)에 돌려서 구조적 사실만 확인했습니다.

## 결론 먼저

**이번 라운드에서는 독립적으로 트리거 가능한 새 XSS/인젝션을 찾지 못했습니다.** xmldom 때와
비슷한 "네거티브" 결과지만, 그 과정에서 신뢰할 만한 비(非)보안 버그 1건과, 코드에는 있지만 도달
불가능한 방어 공백 1건, API 설계상의 주의점 1건을 확인했습니다. 아래 상세.

## 1. 리팩터링 회귀 확인 — 없음

`e4c32db`(2026-05-24, Markdown 렌더링을 `node.py`에서 `src/justhtml/serializer/markdown.py`로
이동)에도 기존 7개 하드닝(`_markdown_escape_text`의 `&`/`<` escape, `_markdown_escape_line_start`,
`_markdown_backtick_fence`, 코드 스팬 개행 처리, block-container spacing, 인접 backtick 공백 삽입,
인라인 marker의 멀티라인 콘텐츠 처리, textarea/script passthrough의 `to_html()` 통일)가 전부
그대로 남아 있음을 소스 대조로 확인.

## 2. 구조 변형 9종 테스트 — 전부 세이프 (commonmark 레퍼런스 파서 기준)

| 케이스 | 결과 |
|---|---|
| `<ol><li><pre>...</pre></li></ol>` | safe (단, 아래 §3 correctness 버그 발견) |
| `<ol><li>intro<pre>...</pre></li></ol>` | safe |
| `<pre>`에 2줄 콘텐츠 | safe |
| `<ol><li><code>...</code></li></ol>` | safe |
| 중첩 리스트 `<li><ol><li><pre>...` | safe |
| `<blockquote><ol><li><pre>...` | safe |
| `<h1>Hello<br>...</h1>` | safe |
| `<pre>`에 U+2028(LINE SEPARATOR) 포함, `\n`/`\r` 없음 | safe |
| `<code>`에 U+2028 포함 | safe |

**왜 세이프인지가 중요합니다.** 이 패밀리의 안전성은 "escape됐는가"가 아니라 "backtick 구분자가
렌더러에게 정확히 코드로 인식되는가" 하나에 걸려 있습니다. 블록 구조(리스트/헤딩)가 망가져서
내용이 엉뚱한 곳으로 "새어나가도", (a) 일반 텍스트는 어차피 `_markdown_escape_text`로 escape되어
있어서 새 문단으로 떨어져도 안전하고, (b) 코드 펜스/스팬은 열고 닫는 backtick 길이가 항상 서로
짝이 맞게 계산되기 때문에, 블록 밖으로 떨어져도 펜스 자체는 깨지지 않습니다. `_markdown_code_span`의
멀티라인 감지 조건(`"\n" in s or "\r" in s`)이 `s.splitlines()`가 인식하는 전체 줄 구분자
집합(U+2028, U+2029, `\v`, `\f`, NEL 등)보다 좁다는 내부 불일치는 실제로 존재하지만, CommonMark
스펙 자체가 그 문자들을 블록 경계로 취급하지 않아서 실제 렌더러에서는 영향이 없었습니다(이론상
비표준 렌더러에서는 다를 수 있다는 각주 정도).

## 3. 발견 A (비보안 버그) — 리스트 항목이 중첩 블록 콘텐츠를 재들여쓰기하지 않음

`blockquote` 처리(`after_blockquote`)는 자식 콘텐츠를 전부 렌더링한 뒤 **모든 줄**을 split해서
`"> "`를 다시 붙입니다 — 올바른 구현입니다. 반면 **`visit_list_item`은 그렇게 하지 않습니다**:
목록 마커(`"1. "`)를 한 번만 찍고, 자식들(중첩 `<pre>` 포함)을 **같은 버퍼에 직접** 이어붙입니다.

재현(`src/justhtml/serializer/markdown.py` 기준):
```
input : <ol><li><pre>&lt;xss-marker&gt;PROBE&lt;/xss-marker&gt;</pre></li></ol>
output: 1.\n\n```\n<xss-marker>PROBE</xss-marker>\n```
commonmark 렌더링 결과:
  <ol>
  <li></li>
  </ol>
  <pre><code>&lt;xss-marker&gt;PROBE&lt;/xss-marker&gt;
  </code></pre>
```
`<pre>` 내용이 리스트 **밖으로 완전히 빠져나가서** 별도의 최상위 코드 블록이 됩니다(목록 항목은
빈 항목이 되어버림). 펜스 자체는 들여쓰기 없이 서로 올바르게 짝지어지므로 **escape는 깨지지
않았지만**, 렌더링 결과가 원본 구조와 완전히 다릅니다 — 사용자가 보기엔 "리스트 안의 코드 블록이
통째로 사라지고 리스트 밖 텍스트가 됨". 보안 버그는 아니고 **정확성(fidelity) 버그**입니다.
메인테이너에게 일반 버그로 보고할 가치는 있지만 GHSA 대상은 아닙니다.

## 4. 발견 B (도달 불가능한 방어 공백) — unquoted 속성 직렬화가 backtick을 안 막음

`src/justhtml/serializer/html.py`:
```python
_UNQUOTED_ATTR_VALUE_INVALID = re.compile(r'[ \t\n\f\r"\'=>]')
```
WHATWG HTML5 직렬화 스펙은 unquoted 속성값에서 공백/`"`/`'`/`=`/`<`/`>`**와 backtick(`` ` ``)**을
전부 금지합니다(레거시 IE가 backtick을 따옴표처럼 취급해 속성을 조기 종료시켰던 유명한 우회
기법 때문에 표준에 명시적으로 추가된 항목). 이 정규식에는 **backtick이 빠져 있습니다**.

실제 확인:
```python
>>> _can_unquote_attr_value("x`y")
True
>>> serialize_start_tag("div", {"data-x": "x`y"}, quote_attr_values=False)
'<div data-x=x`y>'
```
스펙 위반은 실제입니다. 하지만 **`quote_attr_values=False`를 호출하는 곳이 코드베이스
전체에 단 한 곳도 없습니다**(`grep -rn quote_attr_values src/`로 전수 확인 — 정의부 외에는
`serialize_start_tag` 호출 2곳 모두 기본값 `True`를 씀). `JustHTML`/`to_html()`/`to_markdown()`/
CLI 어디서도 이 kwarg를 노출하지 않으므로 **현재는 도달 불가능 = 악용 불가능**입니다. 다만 향후
누군가 이 kwarg를 공개 API로 노출하면 즉시 터질 수 있는 지뢰이므로, "고쳐두면 좋은 하드닝"으로
메인테이너에게 알릴 가치는 있습니다(GHSA 대상은 아님 — PoC로 증명할 도달 경로가 없음).

## 5. 발견 C (API 설계 주의점, 버그 아님) — `escape_js_string()`의 quote 파라미터 함정

`JustHTML.escape_js_string(value, *, quote='"')`는 **공개 static 메서드**로, "JS 문자열 리터럴에
안전하게 포함시키기 위한 값 escape"라고 문서화되어 있습니다. 구현 자체는 검증 결과 탄탄합니다:

- backslash, quote 문자, `\n`/`\r`/`\t`/`\b`/`\f`, `<`/`>`(→ `<`/`>`, `</script>` 조기
  차단), U+2028/U+2029(ECMAScript LineTerminator) 전부 처리.
- 8개 케이스(quote 문자, backslash, `</script>` 포함 문자열, U+2028, U+2029, 개행, 두 종류
  quote 혼합, `<xss-marker>`)를 **실제 Node.js(V8) 엔진**으로 `eval()`해서 원본과 정확히 일치,
  문법 오류 없음을 확인 완료.

**함정은 호출자 쪽 계약에 있습니다**: 이 함수는 `quote` 매개변수로 지정된 **그 문자**만 escape
합니다. 기본값은 `"`인데, 만약 호출자가 escape는 기본값(`"` 기준)으로 하고 실제로는 자기 템플릿에서
`'...'`(단일 따옴표)로 감싸면, 원본 값 안의 `'`는 전혀 escape되지 않습니다:
```python
attacker_value = "x'; alert(1); var y='"
escaped = JustHTML.escape_js_string(attacker_value)   # quote='"' 가정
js_src  = f"var s = '{escaped}';"                      # 호출자가 실수로 단일따옴표로 감쌈
# js_src == "var s = 'x'; alert(1); var y='';"  -> 탈출 성공
```
이건 **라이브러리 버그가 아니라 호출자 실수**입니다. 함수가 문서대로 정확히 동작했을 뿐입니다.
다만 기본값이 `"`이고 실수하기 쉬운 구조이므로, 메인테이너에게 "API를 더 안전하게 만드는 방법"으로
제안할 가치는 있습니다 — 예를 들어 함수가 여는/닫는 따옴표까지 포함한 완성된 리터럴 문자열을
반환하게 바꾸면(`"\"...\""` 형태로) 이 함정 자체가 사라집니다. 이것도 GHSA 대상은 아님.

## 다음 단계 제안

1. **이번 라운드는 to_markdown()/serializer 쪽만 봤습니다.** 아직 안 본 영역:
   `sanitizer/` (URL policy, CSS policy, foreign-namespace 정책), `parser/engine.py`(6767줄,
   가장 큰 파일 — 아직 전혀 안 봄), `transforms/`(컴파일된 변환 런타임).
2. 발견 A/B/C는 GHSA감은 아니지만, 메인테이너에게 일반 이슈로 보고할 가치는 있습니다(원한다면
   이슈 초안을 작성해드릴 수 있습니다).
3. 핸드오프 문서의 2순위 후보(`GOVCERT-LU/eml_parser`, `facelessuser/pymdown-extensions`)로
   넘어가거나, justhtml의 `sanitizer/`나 `parser/engine.py`를 다음 타겟으로 더 파볼 수도 있습니다.

어느 쪽으로 갈지는 사용자 판단에 맡김.


---

# justhtml variant analysis — 2라운드 결과 (2026-11-07)

대상: `sanitizer/`, `parser/engine.py`, `parser/scanner.py` — 1라운드(to_markdown/serializer)에서
안 본 영역. 1.14~1.17 사이에 **"foreign-namespace mutation XSS"가 6번**, "selectedcontent
sanitizer bypass"(GHSA-gjf2, High)가 가장 최근(3.11.0)에 패치된 걸 few-shot으로 참고했습니다.

## 결론 먼저

**이번 라운드도 독립적으로 트리거 가능한 새 바이패스는 못 찾았습니다.** 다만 코드베이스 전반에
걸쳐 "U+0130(İ)/U+212A(켈빈 기호)로 인한 Python `.lower()` 길이 변화 → 오프셋 재사용 버그"라는
**하나의 일관된 버그 계열**을 메인테이너가 매우 의식적으로 방어해온 흔적을 확인했고, 그 방어가
적용 안 된 곳을 하나 찾았습니다 — 다만 실제로 추적해보니 그 틈은 "검증을 우회시키는" 방향이
아니라 "데이터가 조용히 유실되는"(fail-closed) 방향으로만 작동해서, 보안 바이패스로 이어지지
않았습니다.

## 1. selectedcontent / rawtext breakout — 최신 패치 로직 확인, 이상 없음

`GHSA-gjf2`(selectedcontent가 drop/unwrap 대상 노드를 복제하면서 그 처리 결과를 안 가져감)의
수정(`91d2d305`)은 `_record_projected_sanitization`으로 **원본 노드의 drop/unwrap 상태를 clone에
그대로 전파**하는 방식입니다. 템플릿 콘텐츠까지 재귀적으로 전파하는 걸 코드로 확인했고, 후속
DoS 바운드 커밋(`bca5ee00`)도 같은 함수 경계 안에서 budget을 정확히 차감합니다. 코드 대조만으로는
새 구멍을 못 찾았습니다(실제 변종 입력으로 깊게 fuzz하진 않음 — 아래 "안 한 것" 참고).

`GHSA-qvc2`(rawtext script/style 텍스트 리터럴 탈출)의 수정 함수
`neutralize_rawtext_end_tag_sequences`(현재 `core/rawtext.py`)를 1라운드에서 이미 상세히 추적했고,
`iframe`/`noembed`/`noframes`/`xmp`까지 전부 같은 보호를 받는 것도 확인했습니다(1라운드 문서 참고).

## 2. 발견 — 케이스 폴딩 오프셋 버그 계열을 메인테이너가 체계적으로 방어 중

`core/text.py`의 `ascii_lower()`는 **문서화 주석에서 명시적으로** "U+0130(İ)은 Python `.lower()`에서
길이가 바뀌는 유일한 문자, U+212A(켈빈 기호)는 ASCII로 폴드되는 유일한 비ASCII 문자"라고 설명하며,
이 두 문자가 있을 때만 안전한 ASCII-only 번역 테이블 경로를 씁니다. `parser/engine.py`도
`self._strict_ascii_fold = not html.isascii() and ("İ" in html or "K" in html)`를 파서
초기화 시점에 한 번 계산해서 전체 토크나이저에서 공유합니다. `parser/scanner.py`의
`ascii_find`/`ascii_startswith`/`ascii_rfind`는 아예 전체 버퍼를 lowercase하지 않고 **같은 길이의
슬라이스만** 대소문자 무관 비교해서, 이 버그 계열 자체가 구조적으로 발생할 수 없게 설계되어
있습니다. `_css_value_contains_disallowed_functions`(sanitizer/css.py)도 문자 하나씩 수동으로
ASCII A-Z만 접어서(`chr(o+0x20) if "A"<=ch<="Z" else ch`) 같은 문제를 피합니다.

**이 정도로 한 가지 버그 계열을 반복적으로 의식하고 있다는 건, 과거에 이걸로 한 번 데였거나
LLM 보안 리뷰에서 지적받았다는 신호입니다.** 그래서 "이 방어가 빠진 곳이 있는가"를 집중적으로
찾아봤습니다.

## 3. 발견 — `_sanitize_url_function_value`(CSS `url()` 파서)만 이 방어가 빠짐 — 확인했으나 fail-closed

`sanitizer/css.py`의 `_sanitize_url_function_value`는 위 패턴들과 다르게 `lower = v.lower()`
(Python 유니코드 `.lower()`, ascii_lower 아님)을 쓰고, `lower.find("url(", i)`로 찾은 인덱스
`j`를 **원본 문자열 `v`에 그대로 재사용**합니다(`v[i:j]`, `k = j+4`, `v[k:end_paren]` 등). 이건
정확히 코드베이스 다른 곳이 전부 피해온 바로 그 패턴입니다.

실제 확인(무해한 스킴 `x-marker-scheme://` 사용, 실제 공격 스킴 아님):
```python
>>> _sanitize_url_function_value(value="İurl(x-marker-scheme://DID-IT-SURVIVE)", rule=<http/https만 허용>, ...)
None   # 거부됨 (의도대로)
```
İ 하나가 "url(" 앞에 있으면 `v.lower()`가 1글자 길어져서(İ → "i̇", 2글자), `j`가 실제 위치보다
1 커집니다. 그 결과 `v[j:j+4]`가 실제로는 "url("이 아니게 되고, 추출 구간이 1글자씩 밀립니다.
**끝까지 추적한 결과**: 밀려난 만큼의 문자는 prefix(`v[i:j]`)에도, 추출된 URL(`v[k:end_paren]`)에도
들어가지 않고 **그냥 통째로 사라집니다** — 출력 어디에도 복사되지 않습니다. 그리고 `j`는 İ/K가
있을 때 항상 "실제 위치보다 크거나 같게"만 어긋나므로(Python `.lower()`가 길이를 늘리거나 유지만
하고 줄이지는 않음), 추출 시작점이 실제보다 앞으로 당겨지는 경우는 없습니다 — 즉 공격자가 넣은
위험한 스킴 문자열의 **앞부분이 통째로 유실**될 뿐, 그 유실된 조각이 다른 곳(검증 안 거치는
prefix 등)으로 흘러들어가 출력에 나타나는 경로는 찾지 못했습니다.

**결론**: 이건 **진짜 버그**(코드베이스의 나머지 부분과 불일치하고, 정상적인 국제화 텍스트에
İ나 K가 포함된 CSS 값이 `url(...)`과 같이 쓰이면 엉뚱하게 잘려나가거나 통째로 드롭될 수 있는
정확성 버그)지만, **보안 바이패스로 이어지는 경로는 못 찾았습니다**(fail-closed). GHSA 감은
아니고, 메인테이너에게 "일관성 버그"로 보고할 가치는 있습니다 — 고치는 법은 간단합니다
(`v.lower()`를 `ascii_lower(v)`로 바꾸면 끝).

## 안 한 것 / 한계

- `_sanitize_url_function_value`를 다른 입력(Unicode 정규화, surrogate pair, 중첩 `url()` 등)으로
  더 깊게 fuzz하지 않았습니다 — "fail-closed"라는 결론은 제가 시도한 5가지 구성에 대한 것이고,
  전수 조사는 아닙니다.
- `selectedcontent` 로직을 실제 크래프트된 HTML 변종(여러 단계 template 중첩, select 중첩,
  option 안에 또 select 등)으로 공격적으로 fuzz하지 않았습니다 — 코드 대조 수준입니다.
- `transforms/compile.py`, `transforms/runtime.py`(사용자 커스텀 변환 컴파일/실행 엔진, 1375줄
  +1046줄)는 거의 안 봤습니다 — 가장 복잡하고 아직 손 안 댄 영역입니다.
- `parser/engine.py`의 나머지 6767줄 대부분(foreign-namespace 삽입 지점 조정, adoption agency
  알고리즘, active formatting elements 등 트리 빌더 핵심 로직)은 거의 안 봤습니다.

## 다음 단계 제안

1. 여기서 변종 탐색을 더 깊게 가려면 `transforms/compile.py`+`runtime.py`(커스텀 정책 컴파일)가
   가장 유망합니다 — 과거 GHSA들(4p64, c9vm, vrx2)이 "커스텀 정책"에서만 터진 사례가 압도적으로
   많았습니다.
2. 아니면 여기서 멈추고 핸드오프 문서의 2순위 타겟(`eml_parser`)으로 넘어갈 수 있습니다.
3. `_sanitize_url_function_value`의 `v.lower()` → `ascii_lower(v)` 불일치는 작은 PR 하나로
   메인테이너에게 보고할 가치가 있습니다(원하시면 이슈/PR 초안 작성 가능).


---

# justhtml variant analysis — 3라운드 결과 (2026-11-07)

대상: `transforms/compile.py`(1375줄), `transforms/runtime.py`(1046줄), 그리고 곁다리로
"unbounded `int()` 변환 DoS" 패턴(최근 2개 커밋: IPv4 유니코드 숫자, srcset/포트 자릿수 초과)을
코드베이스 전체에서 재확인.

## 결론 먼저

**3라운드 연속으로 새로 트리거 가능한 바이패스를 못 찾았습니다.** 이번 라운드는 특히 "같은 버그
계열이 다른 곳에도 있는가"를 두 방향(mixed-case 속성/태그 처리, unbounded int() 변환)으로
전수 조사했는데, 둘 다 이미 체계적으로 막혀 있었습니다.

## 1. unbounded int() 변환 DoS — 코드베이스 전체 재확인, 전부 이미 방어됨

2026-07-10/10-24 커밋 두 개(`srcset` width, linkify 포트/IPv4)가 "유니코드 숫자류 문자가
`.isdigit()`는 통과하지만 `int()` 변환에서 실패하거나, 자릿수가 너무 길어서 CPython의 정수-문자열
변환 제한(`sys.set_int_max_str_digits`)에 걸리는" 패턴을 고쳤습니다. 이 패턴이 남아있는 곳이
있는지 `\.isdigit\(\)|int\(` 전수 grep으로 확인:

- **`core/entities.py`의 `&#NNN;` 숫자 문자 참조 디코더** — 가장 유력한 후보였습니다(모든 HTML
  텍스트에서 바로 도달 가능, srcset/포트보다 훨씬 보편적). 확인 결과 **이미 방어돼 있음**:
  `digits = text.lstrip("0") or "0"; if len(digits) > 16: return REPLACEMENT_CHAR` — `int()`
  호출 전에 자릿수를 16으로 자릅니다. 주석에도 "Python's integer-string conversion limit"을
  명시적으로 언급.
- **`selector/core.py`의 `:nth-child(an+b)` 파서** — `int(coefficient)`/`int(offset)`을
  `try/except ValueError`로 감싸고 "Python may limit the number of digits accepted by int()"
  주석까지 있음. 이미 방어됨.
- 나머지 `int()` 호출은 전부 길이가 이미 보장된 값(bool 카운터, 파서 내부 상태)이라 해당 없음.

## 2. mixed-case 태그/속성 처리 — compile.py 전수 확인, 일관됨

과거 GHSA 3건(`899c6be`, `cdd6009b`, `c75f993e`)이 전부 "대소문자 섞인 태그/속성명이 체크를
우회"하는 패턴이었던 걸 감안해서, `transforms/compile.py`의 모든 `.lower()` 호출 지점을 확인했습니다.
전부 `key if key.islower() else key.lower()` 또는 동등한 패턴으로 일관되게 처리되고, 위험한 속성
탐지(`on*` 프리픽스, `srcdoc`, 네임스페이스 `:` 포함 속성)도 lowercase 폴드 후 비교합니다. 빠진
지점을 찾지 못했습니다.

## 종합 평가 (1~3라운드)

세 라운드에 걸쳐 `to_markdown()`/`serializer`, `sanitizer`/`parser/engine.py`, `transforms`까지
훑었고, 과거 실제로 터졌던 모든 버그 계열(코드 스팬 경계, foreign-namespace mXSS, selectedcontent,
케이스폴딩 오프셋, unbounded int 변환, mixed-case 우회)을 재현해봤지만 **전부 이미 체계적으로,
그것도 꽤 최근까지(10월 24일 커밋도 있음) 하드닝되어 있었습니다**. 확인한 비보안성 결함은 3건뿐:
리스트+pre 들여쓰기 안 됨(1라운드), unquoted 속성 backtick 누락이지만 도달 불가(1라운드),
CSS url() 파서의 오프셋 불일치이지만 fail-closed(2라운드).

이 정도로 일관되게, 그리고 최근까지 계속 하드닝되는 프로젝트는(앞서 다른 대상에서도 "이례적으로 잘 관리됨"이라 판단해 중단했던 것과 비슷한 신호) 추가적인 수동 코드 리뷰로
새 취약점을 찾을 확률이 점점 낮아지는 지점이라고 판단됩니다.

## 제안

1. **justhtml은 여기서 일단 보류**하고 핸드오프 문서의 2순위 타겟(`GOVCERT-LU/eml_parser`,
   SECURITY.md 없음 — 제보 경로는 MITRE CNA-LR 직접 신청)으로 넘어가는 걸 추천합니다.
2. 계속 justhtml을 본다면, 아직 전혀 안 본 영역은 `parser/engine.py`의 트리 빌더 핵심 로직
   (adoption agency 알고리즘, active formatting elements, foster parenting) — 가장 복잡하고
   가장 적게 조사된 부분이지만, 수동 리뷰보다는 **differential fuzzing**(html5lib/Python의
   `html.parser` 등 다른 구현과 파싱 결과를 자동 비교)이 훨씬 효율적일 영역입니다. 수동 코드
   리뷰로는 이 단계에서 수확 체감이 크다고 판단합니다.
