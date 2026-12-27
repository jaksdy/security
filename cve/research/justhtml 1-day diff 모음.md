# EmilStenstrom/justhtml — 1-day Diff 모음 (`to_markdown()` 출력 컨텍스트 탈출 계열)

수집일: 2026-11-07
대상: [EmilStenstrom/justhtml](https://github.com/EmilStenstrom/justhtml) (PyPI `justhtml`)
스크리닝 근거: `parser.csv`에서 `sec=Y, adv=11, cont=13, stars=1161`. SECURITY.md 있음.
diff 출처: `https://github.com/EmilStenstrom/justhtml/commit/<sha>.patch` 원문을 직접 내려받아
`src/` 파일 hunk만 발췌함(WebFetch 요약을 거치지 않음, 테스트 hunk는 PoC로 쓸 만한 것만 별도 인용).

## 전체 권고 목록 (11건, 2026-11-07 기준)

| GHSA | 심각도 | 패치 | 요약 | 계열 |
|---|---|---|---|---|
| GHSA-gjf2-f4jc-69xf | High | 3.11.0 | 기본 sanitizer 우회: `<selectedcontent>` projection이 sanitize 안 된 SVG/MathML 서브트리를 다시 넣음 (+DoS 2건) | sanitizer |
| GHSA-jf6w-2mvx-633j | Moderate | 1.22.0 | `to_markdown()` 인라인 코드 스팬 빈 줄 탈출 → XSS | **★ markdown** |
| GHSA-r8cj-3554-33mr | Low | 1.18.0 | CSS selector / linkify DoS 하드닝 | DoS |
| GHSA-vrx2-77f2-ww34 | Moderate | 1.17.0 | LLM 발견 묶음 (comment 탈출, 프로그래밍 방식 rawtext 탈출, `<style>` 우회) | serializer/sanitizer |
| GHSA-4p64-v8f5-r2gx | Low | 1.16.0 | LLM 발견 묶음 (대소문자 섞인 태그명, doctype 이름 주입) | serializer/sanitizer |
| GHSA-c9vm-hv86-f23r | Moderate | 1.15.0 | LLM 발견 묶음 (comment `-->`, 위험한 element/attr 이름, **markdown passthrough textarea 탈출**) | serializer + **★ markdown** |
| GHSA-r758-8hxw-4845 | Moderate | 1.14.0 | 커스텀 foreign-namespace 정책에서 mutation XSS | sanitizer |
| GHSA-5vp3-3cg6-2rq3 | High | 1.13.0 | `to_markdown()` `<pre>` 코드 펜스 탈출 → XSS | **★ markdown** |
| GHSA-3rcm-vjrc-p45j | High | 1.12.0 | `to_markdown()`가 텍스트 노드의 `<`를 escape 안 함 → raw HTML | **★ markdown** |
| GHSA-qvc2-mg72-jjhx | Moderate | 1.12.0 | raw text 요소(style/script) 리터럴 직렬화 mutation XSS (커스텀 정책) | serializer |
| GHSA-v7cf-c9rm-wm3j | Low | 1.10.0 | 깊은 중첩 HTML 재귀 DoS | DoS |

## 패턴 계열 선정 이유

11건 중 `to_markdown()` 관련만 **권고 4건 + 권고 없이 들어간 security 커밋 3개**로, 이 레포에서 가장
자주 재발한 계열이다. 공통 근본 원인은 하나다:

> **sanitizer는 HTML DOM을 안전하게 만든다. 그런데 `to_markdown()`은 그 안전한 DOM을 *다른 언어*
> (CommonMark + 그 안에 허용되는 raw HTML)로 다시 직렬화하고, 그 과정에서 "텍스트는 텍스트로
> 남는다"는 보장이 Markdown 렌더러 쪽에서 깨진다.** sanitize된 텍스트 노드 안의 `&lt;img onerror&gt;`
> 문자열이 Markdown 출력에서는 엔티티 디코드된 `<img onerror>`로 나오는데, 이 문자열을 감싸는 Markdown
> 구조(코드 스팬, 코드 펜스, 줄 시작, raw HTML 블록)가 하나라도 깨지면 렌더러가 이를 진짜 HTML로 출력한다.

이 계열은 다시 세 하위 패턴으로 나뉜다:

- **A. 텍스트 escape 누락** — 일반 텍스트 노드가 HTML/Markdown 의미 문자를 escape하지 않음.
  → GHSA-3rcm-vjrc-p45j (`<`, `&`), 7f038d9 (줄 시작 블록 문법 `#`, `>`, `-`, `1.` 등)
- **B. 코드 컨테이너(스팬/펜스) 경계 무결성** — 코드 스팬/펜스 *안쪽*은 escape하지 않고 원문을 넣는다
  (렌더러가 코드로 취급하니까). 대신 안전성이 **구분자(delimiter)가 절대 깨지지 않는다는 가정 하나**에
  전부 걸려 있다. 그 가정이 깨지는 방법이 하나 막힐 때마다 다음 방법이 발견됐다:
  고정 길이 펜스(5vp3) → 빈 줄로 스팬 종료(jf6w) → 블록 요소가 끼어들어 스팬 분할(54cbca9) →
  빈 `<code>`의 ` `` ` 가 인접 스팬과 병합(468a47a) → 인라인 `*`/`**`가 펜스 앞에 붙어 펜스 인식 실패(468a47a).
  → GHSA-5vp3-3cg6-2rq3, GHSA-jf6w-2mvx-633j, 54cbca9, 468a47a
- **C. passthrough의 수제 직렬화** — `html_passthrough=True`일 때 `script/style/textarea`를 정식
  HTML 직렬화기(`to_html()`)가 아니라 문자열 이어붙이기로 출력.
  → GHSA-c9vm-hv86-f23r 중 textarea 항목 (7368b8c)

**B 패턴이 variant analysis 관점에서 가장 중요하다.** xmldom의 B 패턴(노드 타입별 체크가 하나씩
추가됨)과 구조가 같다 — "구분자를 깨는 방법"이 하나씩 발견되고 하나씩 막혔고, 마지막 두 커밋(54cbca9,
468a47a)은 1.22.0 릴리즈 **당일/다음 날** 별도 권고 없이 들어갔다. 즉 유지보수자 스스로도 이 계열이
아직 닫히지 않았다는 걸 보여준 셈이다. 그리고 2026-05-24에 `e4c32db refactor: move markdown rendering
out of nodes`로 Markdown 렌더링 코드가 `node.py` 밖으로 옮겨졌다 — 리팩터링 중 하드닝 하나가 빠졌는지도
확인할 가치가 있다.

---

<vulnerability>
<title>Sanitizer Bypass (in Markdown)</title>
<description>
GHSA-3rcm-vjrc-p45j (High, CWE-79) / 패치: 1.12.0 / CVE 없음

**원인**: `to_markdown()`의 텍스트 escape 함수 `_markdown_escape_text`가 Markdown 문법 문자
(`` \ ` * _ [ ] ``)만 escape하고 HTML 의미 문자는 그대로 뒀다. sanitize된 DOM의 텍스트 노드는
**엔티티가 디코드된 상태**로 저장된다 — 입력 `<p>&lt;img src=x onerror=alert(1)&gt;</p>`는 안전한 텍스트
노드 `<img src=x onerror=alert(1)>`가 된다. 이걸 그대로 Markdown에 쓰면, CommonMark는 인라인 raw HTML을
허용하므로 렌더러가 진짜 `<img>` 태그로 출력한다. `<title>` 같은 RCDATA 요소 안의 `<script>` 텍스트도
마찬가지. sanitizer가 이미 처리했다고 믿고 Markdown 출력을 그대로 렌더링하는 사용 패턴에서 기본 설정
그대로 XSS가 된다.

**수정 전**: `<`와 `&`를 escape하지 않음.
**수정 후**: `&` → `&amp;`, `<` → `&lt;`를 추가로 escape. `>`는 escape하지 않음(여는 `<`가 없으면 태그가
되지 않으므로) — 테스트 기대값이 `&lt;img src=x onerror=alert(1)>`인 것도 그 때문이다.
**주의**: 이 escape는 `_markdown_escape_text`를 거치는 일반 텍스트에만 적용된다. 코드 스팬/펜스 안쪽
내용은 escape하지 않는다(아래 B 패턴의 전제).
</description>
<diff>
commit 23c188284afe261eadd5705fc5408420634ec00f
security: to_markdown() does not HTML-escape text-node content, so text that parses to <...> can become raw HTML in Markdown output.

diff --git a/src/justhtml/node.py b/src/justhtml/node.py
index 0210295e..5e87b79e 100644
--- a/src/justhtml/node.py
+++ b/src/justhtml/node.py
@@ -14,10 +14,16 @@
 def _markdown_escape_text(s: str) -> str:
     if not s:
         return ""
-    # Pragmatic: escape the few characters that commonly change Markdown meaning.
-    # Keep this minimal to preserve readability.
+    # Escape Markdown syntax and HTML-significant characters so text content
+    # cannot turn into raw HTML when rendered from Markdown.
     out: list[str] = []
     for ch in s:
+        if ch == "&":
+            out.append("&amp;")
+            continue
+        if ch == "<":
+            out.append("&lt;")
+            continue
         if ch in "\\`*_[]":
             out.append("\\")
         out.append(ch)

(테스트 hunk 발췌 — PoC)
+    def test_to_markdown_escapes_html_like_text(self):
+        doc = JustHTML("<p>&lt;img src=x onerror=alert(1)&gt;</p>", fragment=True)
+        assert doc.to_markdown() == "&lt;img src=x onerror=alert(1)>"
+
+    def test_to_markdown_escapes_rawtext_content_from_title(self):
+        doc = JustHTML("<title><script>alert(1)</script></title>", fragment=True)
+        assert doc.to_markdown() == "&lt;script>alert(1)&lt;/script>"
</diff>
</vulnerability>
<reference>https://github.com/EmilStenstrom/justhtml/security/advisories/GHSA-3rcm-vjrc-p45j · commit https://github.com/EmilStenstrom/justhtml/commit/23c188284afe261eadd5705fc5408420634ec00f</reference>

---

<vulnerability>
<title>to_markdown() XSS via code fence breakout in &lt;pre&gt; content</title>
<description>
GHSA-5vp3-3cg6-2rq3 (High, CWE-80) / 패치: 1.13.0 / CVE 없음

**원인**: `<pre>`는 fenced code block으로 출력되는데, 펜스가 **항상 고정 길이 ` ``` `**였다. 코드 블록
안쪽은 (렌더러가 코드로 취급하므로) HTML escape 없이 원문 그대로 들어간다. 그런데 `<pre>` 내용에
` ``` `가 한 줄로 들어 있으면 그 줄이 펜스를 **조기에 닫아버리고**, 그 다음 줄부터는 일반 Markdown —
즉 인라인 raw HTML이 허용되는 컨텍스트 — 가 된다. 엔티티로 숨긴 `&#96;&#96;&#96;\n&lt;img ...&gt;`
같은 입력은 sanitizer를 아무 문제 없이 통과하고 Markdown에서 실제 `<img onerror>`가 된다.

인라인 코드 스팬(`_markdown_code_span`)은 이미 "내용 안 최장 backtick 연속 + 1" 길이 구분자를 쓰고
있었다. 같은 파일 안에 올바른 로직이 있었는데 **펜스 쪽에는 적용되지 않았던** 것 — 형제 코드 경로의
불일치라는 전형적인 variant 사례.

**수정**: 최장 backtick 연속 계산을 `_markdown_backtick_fence(s, minimum=...)`로 분리하고, `<pre>`
펜스도 `minimum=3`으로 이 헬퍼를 쓰게 변경.
**남은 가정**: `~~~` 펜스나 들여쓰기 코드 블록은 쓰지 않으므로 이 경로는 닫혔지만, "코드 영역 안쪽은
escape하지 않는다"는 설계는 그대로다 — 이후 GHSA-jf6w, 54cbca9, 468a47a가 모두 이 가정을 다른 방법으로 깼다.
</description>
<diff>
commit f35f8f723c713bd8f912d86e9ec6881275ff5af9
security: Improve markdown code span and backtick fence handling

diff --git a/src/justhtml/node.py b/src/justhtml/node.py
index 5e87b79e..c926d979 100644
--- a/src/justhtml/node.py
+++ b/src/justhtml/node.py
@@ -34,6 +34,17 @@ def _markdown_code_span(s: str | None) -> str:
     if s is None:
         s = ""
     # Use a backtick fence longer than any run of backticks inside.
+    fence = _markdown_backtick_fence(s, minimum=1)
+    # CommonMark requires a space if the content starts/ends with backticks.
+    needs_space = s.startswith("`") or s.endswith("`")
+    if needs_space:
+        return f"{fence} {s} {fence}"
+    return f"{fence}{s}{fence}"
+
+
+def _markdown_backtick_fence(s: str | None, *, minimum: int) -> str:
+    if s is None:
+        s = ""
     longest = 0
     run = 0
     for ch in s:
@@ -43,12 +54,7 @@ def _markdown_code_span(s: str | None) -> str:
                 longest = run
         else:
             run = 0
-    fence = "`" * (longest + 1)
-    # CommonMark requires a space if the content starts/ends with backticks.
-    needs_space = s.startswith("`") or s.endswith("`")
-    if needs_space:
-        return f"{fence} {s} {fence}"
-    return f"{fence}{s}{fence}"
+    return "`" * max(minimum, longest + 1)
 
 
 def _markdown_link_destination(url: str) -> str:
@@ -936,13 +942,14 @@ def _to_markdown_walk(
                 if current_in_link:
                     current_builder.raw(_markdown_code_span(code))
                 else:
+                    fence = _markdown_backtick_fence(code, minimum=3)
                     current_builder.ensure_newlines(2 if current_builder._buf else 0)
-                    current_builder.raw("```")
+                    current_builder.raw(fence)
                     current_builder.newline(1)
                     if code:
                         current_builder.raw(code.rstrip("\n"))
                         current_builder.newline(1)
-                    current_builder.raw("```")
+                    current_builder.raw(fence)
                     current_builder.ensure_newlines(2)
                 continue

(테스트 hunk 발췌 — PoC)
+    def test_to_markdown_pre_uses_longer_fence_than_content(self):
+        doc = JustHTML("<pre>&#96;&#96;&#96;\n&lt;img src=x onerror=alert(1)&gt;</pre>", fragment=True)
+        assert doc.to_markdown() == "````\n```\n<img src=x onerror=alert(1)>\n````"
</diff>
</vulnerability>
<reference>https://github.com/EmilStenstrom/justhtml/security/advisories/GHSA-5vp3-3cg6-2rq3 · commit https://github.com/EmilStenstrom/justhtml/commit/f35f8f723c713bd8f912d86e9ec6881275ff5af9</reference>

---

<vulnerability>
<title>Treat HTML with embedded markdown as text, not markdown (line-start block syntax injection)</title>
<description>
별도 GHSA 없음 — CHANGELOG 1.13.0 Security "(Low) Untrusted text at the start of a rendered Markdown line
is escaped..." 항목. GHSA-5vp3과 같은 날(2026-03-21) 20분 간격으로 커밋됨.

**원인**: 1.12.0 escape(`_markdown_escape_text`)는 **인라인** 의미 문자만 다뤘다. 그런데 Markdown은
**줄 시작 위치**에서만 의미가 생기는 블록 문법이 있다 — `#`(제목), `>`(인용), `-`/`+`/`1.`(목록),
` ``` `/`~~~`(코드 펜스), `---`/`===`(setext 제목·구분선). 텍스트 노드가 이런 문자로 시작하는 줄을 만들면
문서 구조가 바뀐다. 특히 ` ``` `/`~~~`로 시작하는 텍스트는 **펜스를 열어버리므로**, 다른 코드 블록의
펜스와 짝이 맞춰져 경계가 어긋날 수 있다(구조 혼란 → B 패턴과 연결).

**수정**: `_MarkdownBuilder.text()`가 "버퍼가 비었거나 직전이 개행"인 위치에서 `_markdown_escape_line_start`를
호출해 블록 문법 시작 문자를 `\`로 escape. 체크는 위치 의존적이다 — 이 builder의 `text()` 경로를 거치지
않고 `raw()`로 들어가는 문자열(링크 텍스트, 표, 코드 등)에는 적용되지 않는다는 점이 variant 관점의 관전 포인트.
</description>
<diff>
commit 7f038d9f33bae1b39a0d741a91505906813c7d08
security: Treat HTML with embedded markdown as text, not markdown.

diff --git a/src/justhtml/node.py b/src/justhtml/node.py
@@ -57,6 +57,69 @@ def _markdown_backtick_fence(s: str | None, *, minimum: int) -> str:
     return "`" * max(minimum, longest + 1)
 
 
+def _markdown_thematic_or_setext_line(s: str, marker: str, *, minimum_markers: int) -> bool:
+    stripped = s.rstrip(" \t")
+    if not stripped:
+        return False
+
+    count = 0
+    for ch in stripped:
+        if ch in " \t":
+            continue
+        if ch != marker:
+            return False
+        count += 1
+    return count >= minimum_markers
+
+
+def _markdown_escape_line_start(s: str) -> tuple[str, int] | None:
+    if not s:
+        return None
+
+    first = s[0]
+    if first == "#":
+        if len(s) == 1 or s[1] in " \t":
+            return r"\#", 1
+        return None
+
+    if first == ">":
+        return r"\>", 1
+
+    if first == "-":
+        if (len(s) > 1 and s[1] in " \t") or _markdown_thematic_or_setext_line(s, "-", minimum_markers=3):
+            return r"\-", 1
+        return None
+
+    if first == "+":
+        if len(s) > 1 and s[1] in " \t":
+            return r"\+", 1
+        return None
+
+    if first == "=":
+        if _markdown_thematic_or_setext_line(s, "=", minimum_markers=1):
+            return r"\=", 1
+        return None
+
+    if first == "~":
+        if len(s) >= 3 and s.startswith("~~~"):
+            return r"\~", 1
+        return None
+
+    if first == "`":
+        if len(s) >= 3 and s.startswith("```"):
+            return r"\`", 1
+        return None
+
+    if first.isdigit():
+        end = 1
+        while end < len(s) and s[end].isdigit():
+            end += 1
+        if end < len(s) and s[end] in ".)" and end + 1 < len(s) and s[end + 1] in " \t":
+            return f"{s[:end]}\\{s[end]}", end + 1
+
+    return None
+
+
 def _markdown_link_destination(url: str) -> str:
     """Return a Markdown-safe link destination.
 
@@ -148,18 +211,32 @@ def text(self, s: str, preserve_whitespace: bool = False) -> None:
             self.raw(s)
             return
 
-        for ch in s:
+        index = 0
+        length = len(s)
+        while index < length:
+            ch = s[index]
             if ch in " \t\n\r\f":
                 self._pending_space = True
+                index += 1
                 continue
 
             if self._pending_space:
                 if self._buf and self._newline_count == 0:
                     self._buf.append(" ")
                 self._pending_space = False
 
+            if not self._buf or self._newline_count > 0:
+                escaped_prefix = _markdown_escape_line_start(s[index:])
+                if escaped_prefix is not None:
+                    replacement, consumed = escaped_prefix
+                    self._buf.append(replacement)
+                    self._newline_count = 0
+                    index += consumed
+                    continue
+
             self._buf.append(ch)
             self._newline_count = 0
+            index += 1
 
     def finish(self) -> str:
         out = "".join(self._buf)
</diff>
</vulnerability>
<reference>commit https://github.com/EmilStenstrom/justhtml/commit/7f038d9f33bae1b39a0d741a91505906813c7d08 (CHANGELOG 1.13.0)</reference>

---

<vulnerability>
<title>to_markdown(html_passthrough=True) lets sanitized &lt;textarea&gt; content break out as active HTML</title>
<description>
GHSA-c9vm-hv86-f23r ("Multiple security fixes in justhtml 1.14.0 found by LLM", Moderate) 중 한 항목 /
CHANGELOG상 1.15.0 Low로 기재. CVE 없음.

**원인**: `html_passthrough=True`일 때 `script`/`style`/`textarea`를 정식 HTML 직렬화기(`to_html()`)를
거치지 않고 `f"<{tag}>" + to_text() + f"</{tag}>"`로 **손으로 이어붙여** 출력했다. `to_text()`는
디코드된 텍스트를 그대로 돌려주므로, textarea 텍스트 `</textarea><img src=x onerror=alert(1)>`가
(입력에서는 `&lt;/textarea&gt;...`로 안전하게 들어왔어도) 출력에서는 **진짜 종료 태그 + 진짜 img**가 된다.
덤으로 속성도 전부 버려졌다.

**수정**: 수제 분기를 삭제하고 `table`과 같은 `current.to_html(...)` 경로로 통일. 정식 직렬화기가
RCDATA(textarea)는 escape하고 rawtext(script/style)의 종료 태그 시퀀스는 별도 하드닝(1.12.0/1.17.0)을 적용한다.
교훈: **"같은 데이터를 출력하는 두 번째 직렬화 경로"가 존재하면, 첫 번째 경로에 넣은 하드닝이 두 번째에는 없다.**
</description>
<diff>
commit 7368b8ca5cccebf9d8b594f2ac97308bccf28e92
security: Enhance markdown passthrough for textarea and script elements to preserve attributes and prevent XSS

diff --git a/src/justhtml/node.py b/src/justhtml/node.py
index 63c82443..50702171 100644
--- a/src/justhtml/node.py
+++ b/src/justhtml/node.py
@@ -982,14 +982,7 @@ def _to_markdown_walk(
             if tag in {"table", "script", "style", "textarea"}:
                 if not current_in_link:
                     current_builder.ensure_newlines(2 if current_builder._buf else 0)
-                if tag in {"script", "style", "textarea"}:
-                    if html_passthrough:
-                        current_builder.raw(f"<{tag}>")
-                        content = current.to_text(separator="", strip=False)
-                        if content:
-                            current_builder.raw(content)
-                        current_builder.raw(f"</{tag}>")
-                else:
+                if tag == "table" or html_passthrough:
                     current_builder.raw(current.to_html(indent=0, indent_size=2, pretty=False))
                 if not current_in_link:
                     current_builder.ensure_newlines(2)

(테스트 hunk 발췌 — PoC, tests/test_sanitize.py)
+        doc = JustHTML(
+            "<textarea>&lt;/textarea&gt;&lt;img src=x onerror=alert(1)&gt;</textarea>",
+            fragment=True,
+            policy=policy,   # allowed_tags=["textarea", "img"]
+        )
+        markdown = doc.to_markdown(html_passthrough=True)
+        reparsed = JustHTML(markdown, fragment=True, sanitize=False)
+        assert "&lt;/textarea&gt;" in markdown
+        assert reparsed.query("img") == []
</diff>
</vulnerability>
<reference>https://github.com/EmilStenstrom/justhtml/security/advisories/GHSA-c9vm-hv86-f23r · commit https://github.com/EmilStenstrom/justhtml/commit/7368b8ca5cccebf9d8b594f2ac97308bccf28e92</reference>

---

<vulnerability>
<title>justhtml: to_markdown() code-span blank-line breakout enables XSS</title>
<description>
GHSA-jf6w-2mvx-633j (Moderate, CWE-79 + CWE-116) / 패치: 1.22.0 / CVE 없음 / 외부 제보자 2명

**원인**: 인라인 코드 스팬(`<code>`, 링크 안의 `<pre>`)은 5vp3 이후 backtick 길이로는 안전해졌다. 그런데
CommonMark에서 **빈 줄은 문단 자체를 끝내므로 열린 코드 스팬도 강제로 끊긴다** — 구분자 길이와 상관없이.
`<code>q\n\n&lt;img src=x onerror=alert(1)&gt;</code>`는 `` `q `` / 빈 줄 / `<img ...>``` ` ``로 출력되고,
두 번째 문단은 코드가 아니라 raw HTML이 된다. 링크 안의 `<pre>`도 펜스가 아니라 인라인 스팬으로 출력되므로 같은 문제.

**수정**: `_markdown_code_span`에서 `\n`/`\r`가 있으면 `splitlines()` 후 공백으로 합쳐 한 줄로 만든다.
**미묘한 점**: `str.splitlines()`는 `\n`, `\r` 외에 `\v`, `\f`, `\x1c-\x1e`, `\x85`, ` `, ` `로도 쪼갠다.
트리거 조건은 `"\n" in s or "\r" in s`라서, 이 문자들만 있을 때는 아예 실행되지 않는다. CommonMark의
줄 끝은 `\n`, `\r`, `\r\n`뿐이므로 지금은 안전하지만, 렌더러 다양성(일부 렌더러의 ` ` 처리)은 확인해볼 만한 지점.
</description>
<diff>
commit a651773d34d4cb9d36a8708d719864a538b07fe0
security: harden inline code-span generation in `to_markdown()` against blank-line breakout; add related tests

diff --git a/src/justhtml/node.py b/src/justhtml/node.py
@@ -32,6 +32,11 @@ def _markdown_escape_text(s: str) -> str:
 def _markdown_code_span(s: str | None) -> str:
     if s is None:
         s = ""
+    # Inline code spans are inline Markdown constructs; line breaks can create
+    # block boundaries in compliant renderers, so keep this representation
+    # single-line.
+    if "\n" in s or "\r" in s:
+        s = " ".join(s.splitlines())
     # Use a backtick fence longer than any run of backticks inside.
     fence = _markdown_backtick_fence(s, minimum=1)
     # CommonMark requires a space if the content starts/ends with backticks.

(같은 계열 테스트 — 후속 커밋의 test_node.py 컨텍스트에서 확인된 PoC 형태)
     doc = JustHTML("<a href='https://e.com'><pre>q\n\n&lt;img src=x onerror=alert(1)&gt;</pre></a>", ...)
     assert doc.to_markdown() == "[`q  <img src=x onerror=alert(1)>`](https://e.com)"
</diff>
</vulnerability>
<reference>https://github.com/EmilStenstrom/justhtml/security/advisories/GHSA-jf6w-2mvx-633j · commit https://github.com/EmilStenstrom/justhtml/commit/a651773d34d4cb9d36a8708d719864a538b07fe0</reference>

---

<vulnerability>
<title>to_markdown() adjacent code-span delimiter merging / block content inside inline markers (post-1.22.0 hardening)</title>
<description>
**별도 GHSA 확인 안 됨** — CHANGELOG `[Unreleased]` Security에 Moderate 3건으로 기재, 1.22.0 릴리즈 당일·다음 날 커밋.
두 커밋을 하나로 묶었다(같은 근본 원인, 두 번째가 첫 번째의 접근을 갈아엎음).

**원인 (세 갈래, 모두 "코드 구분자가 의도한 대로 짝지어지지 않음")**:
1. (54cbca9) `<code>` 안에 블록 요소(`<div>`)가 들어가면 코드 스팬이 둘로 쪼개지고, 블록 경계에 개행이
   없어서 앞뒤 backtick이 엉뚱하게 짝지어짐. 처음엔 블록 앞 `ensure_newlines(2)`로 막음.
2. (468a47a) 빈 `<code></code>`가 ` `` `를 출력하고, 인접한 `` `<img ...>` ``와 붙어 ` ``` `처럼
   **backtick 연속이 병합**됨 → 구분자 길이 계산(5vp3의 수정)이 무력화. `_markdown_code_span("")`이
   빈 문자열을 돌려주게 하고, `raw()`가 backtick으로 끝난 버퍼 뒤에 backtick으로 시작하는 문자열을 붙일 때
   공백을 끼워 넣게 수정. 1번의 테스트 기대값도 이 수정으로 바뀜.
3. (468a47a) `<em><pre>...</pre>`처럼 인라인 서식 안에 블록 코드가 있으면 `*` + 펜스가 같은 줄에 붙어
   **펜스가 펜스로 인식되지 않음** → 코드 내용이 일반 Markdown이 됨. 인라인 marker 내용에 개행이 있으면
   marker를 생략하고 블록으로 출력하도록 수정.

이 커밋들은 B 패턴이 "구분자 계산"이 아니라 **`_MarkdownBuilder`의 조립 단계(raw 이어붙이기, 인라인/블록
전환)**에서도 깨진다는 걸 보여준다. variant analysis의 1순위 지점.
</description>
<diff>
commit 54cbca9e34d77660c99a1834a2a1275fca52d3c0
security: harden `to_markdown()` block-container spacing to prevent merging of adjacent code spans; add related test

diff --git a/src/justhtml/node.py b/src/justhtml/node.py
index 634030c9..b4ba88a9 100644
--- a/src/justhtml/node.py
+++ b/src/justhtml/node.py
@@ -1157,6 +1157,8 @@ def _to_markdown_walk(
 
             next_preserve = current_preserve or (tag in {"textarea", "script", "style"})
             if tag in _MARKDOWN_BLOCK_ELEMENTS:
+                if not current_in_link:
+                    current_builder.ensure_newlines(2 if current_builder._buf else 0)
                 tasks.append(("after_block_container", current_builder, current_in_link))
             if isinstance(current, Element) and current.template_content:
                 tasks.append(

commit 468a47a38d856e1bbcc0e938cc5e55ef6cacf9e1
security: enhance `to_markdown()` to prevent merging of adjacent code spans and malformed inline formatting; add related tests

diff --git a/src/justhtml/node.py b/src/justhtml/node.py
index b4ba88a9..109c33ca 100644
--- a/src/justhtml/node.py
+++ b/src/justhtml/node.py
@@ -32,6 +32,8 @@ def _markdown_escape_text(s: str) -> str:
 def _markdown_code_span(s: str | None) -> str:
     if s is None:
         s = ""
+    if not s:
+        return ""
     # Inline code spans are inline Markdown constructs; line breaks can create
     # block boundaries in compliant renderers, so keep this representation
     # single-line.
@@ -193,6 +195,11 @@ def raw(self, s: str) -> None:
                 self._buf.append(" ")
             self._pending_space = False
 
+        # Adjacent raw backtick runs can merge into a different Markdown code
+        # span delimiter and expose code text as ordinary Markdown/HTML.
+        if self._buf and self._newline_count == 0 and self._buf[-1].endswith("`") and s.startswith("`"):
+            self._buf.append(" ")
+
         self._buf.append(s)
         if "\n" in s:
             # Count trailing newlines (cap at 2 for blank-line semantics).
@@ -1233,6 +1240,10 @@ def _to_markdown_walk(
             parent_builder, inner_builder, marker = task[1], task[2], task[3]
             content = inner_builder.finish()
             if content:
+                if "\n" in content:
+                    parent_builder.ensure_newlines(2 if parent_builder._buf else 0)
+                    parent_builder.raw(content)
+                    continue
                 parent_builder.raw(marker)
                 parent_builder.raw(content)
                 parent_builder.raw(marker)

(테스트 hunk 발췌 — PoC)
+        before = JustHTML("<code></code><code>&lt;img src=x onerror=alert(1)&gt;</code>", fragment=True)
+        after = JustHTML("<code>&lt;img src=x onerror=alert(1)&gt;</code><code></code>", fragment=True)
+        assert before.to_markdown() == "`<img src=x onerror=alert(1)>`"
+        doc = JustHTML("<em><pre>&lt;img src=x onerror=alert(1)&gt;</pre>", fragment=True)
+        assert doc.to_markdown() == "```\n<img src=x onerror=alert(1)>\n```"
</diff>
</vulnerability>
<reference>commit https://github.com/EmilStenstrom/justhtml/commit/54cbca9e34d77660c99a1834a2a1275fca52d3c0 · commit https://github.com/EmilStenstrom/justhtml/commit/468a47a38d856e1bbcc0e938cc5e55ef6cacf9e1</reference>

---

## 이 CVE들을 고른 이유

1. **재발 빈도가 가장 높다.** 2026-03 → 2026-05 사이에 같은 함수군(`_markdown_escape_text`,
   `_markdown_code_span`, `_markdown_backtick_fence`, `_MarkdownBuilder.text/raw`, `_to_markdown_walk`)이
   7번 security 커밋을 받았다. 다른 계열(sanitizer 정책, DoS)은 커스텀 정책 전용이거나 Low 위주인데,
   이 계열은 **기본 설정(`sanitize=True`)에서도** High/Moderate가 나왔다.
2. **xmldom에서 쓴 기법이 그대로 먹힌다.** "직렬화 시점에 다른 문법으로 다시 쓰는 과정에서 경계가 깨짐" +
   "구멍을 하나씩 막아온 이력"이라는 구조가 같다. 차이는 대상 문법이 XML이 아니라 CommonMark라는 점 —
   CommonMark 스펙 자체가 훨씬 관대하고 문맥 의존적이라 남은 변형이 있을 가능성이 xmldom보다 높다.
3. **제외한 것**: `<selectedcontent>`(gjf2)와 foreign-namespace mXSS(r758)는 sanitizer 계열로, 근본 원인이
   달라 섞으면 variant 질문이 흐려진다. 1.15~1.17의 HTML 직렬화기 하드닝(comment `-->`, doctype 이름,
   rawtext 종료 태그, 위험한 element/attr 이름)은 xmldom 계열과 거의 1:1로 대응하므로 **두 번째 라운드 후보**로 남겨둔다.

## 다음 단계 제안 (variant analysis 프롬프트 예시)

> 아래는 EmilStenstrom/justhtml의 `to_markdown()`에서 실제로 패치된 7개 security 커밋이다(diff 첨부).
> 근본 원인은 "sanitize된 DOM의 디코드된 텍스트가 Markdown 구조(코드 스팬/펜스, 줄 시작, passthrough HTML)
> 밖으로 새어나와 CommonMark 렌더러에서 raw HTML이 되는 것"이고, 하위 패턴은
> (A) 텍스트 escape 누락, (B) 코드 구분자 경계 무결성 붕괴, (C) passthrough의 수제 직렬화다.
> 현재 HEAD(Markdown 렌더링이 `e4c32db`에서 `node.py` 밖으로 이동함 — 새 위치부터 찾을 것)를 읽고:
> 1) **리팩터링 회귀**: 위 7개 하드닝이 새 모듈에 전부 그대로 있는지 하나씩 대조.
> 2) **B 패턴의 남은 변형**: 코드 내용이 `raw()`로 들어가는 모든 경로에서 — 링크 텍스트 `[...]` 안의 코드
>    스팬에 `]`/`](`가 들어간 경우, 표(`<table>` → raw HTML) 안의 `<code>`, 목록 항목 들여쓰기 안의 펜스,
>    blockquote `> ` 접두어가 펜스 줄에 붙는 경우, ` `/`\x85`/`\v`/`\f`가 있는 코드 스팬, 백슬래시로
>    끝나는 코드 스팬 다음 텍스트.
> 3) **A 패턴의 남은 변형**: `_markdown_escape_text`/`_markdown_escape_line_start`를 거치지 않는 텍스트 경로
>    (링크 텍스트, 이미지 alt, 링크 title, `_markdown_link_destination`, 목록 마커 직후 텍스트, `<br>` 직후
>    줄 시작, 엔티티 `&` 디코드 후 `&lt;` 재구성, autolink `<http://...>` 형태)를 전부 나열하고 escape 여부 확인.
> 4) **C 패턴**: `to_html()`을 거치지 않고 문자열 이어붙이기로 HTML을 만드는 남은 지점(`<img>` raw 출력 포함).
> 아직 패치되지 않은 변형이 있다면 `JustHTML(<input>, fragment=True).to_markdown()` 형태의 최소 PoC와,
> 그 출력이 CommonMark 레퍼런스 렌더러(commonmark.js / markdown-it)에서 실제로 실행 가능한 HTML이 되는지까지 보고해줘.

실행 여부는 사용자 판단에 맡김 — 바로 justhtml을 clone해서 variant analysis로 들어갈지, 오늘은 여기까지 할지.
