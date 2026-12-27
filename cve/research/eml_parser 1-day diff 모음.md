# eml_parser (GOVCERT-LU/eml_parser) — 1-day diff collection (2026-11-07)

대상: `GOVCERT-LU/eml_parser`. SECURITY.md 없음 — 공식 제보 경로가 없어, 실제 신규 취약점을 찾을 경우
GitHub Security Advisory 대신 **MITRE CNA-LR(Last Resort) 직접 신청**이 필요한 타겟.

현재 HEAD: `c3c9a0833dc51c72e8cdd561fc219bbd65f2688d` (2026-10-28).

## 왜 "알고리즘 복잡도 DoS" 계열로 모았는가

이 프로젝트의 공식 GHSA 8건 중 6건이 전부 같은 근본 원인 범주, 즉 **"공격자가 입력 크기/구조만으로
파싱 비용을 비선형으로 부풀릴 수 있다"**는 패턴이다: 2차(quadratic) 루프, 파국적 백트래킹(ReDoS),
무한/깊은 재귀. 특히 최근 커밋(`b3c8afaf`, 2026-10-16, MSL-2026-030)까지도 같은 계열의 새 변종이
발견·수정되고 있어, **이 프로젝트가 아직 활발히 이 패턴을 솎아내는 중**이라는 뜻이고, variant
analysis로 "같은 패턴이 남은 다른 루프"를 찾기에 가장 적합한 재료다. 부수적으로 발견된 엔티티
디코딩 순서 버그(URL 추출 우회, GHSA-fxgq 상당)도 같은 PR에 묶여 있어 함께 수록한다.

---

<vulnerability>
<title>MSL-2026-030: Quadratic header-field collection in EmlParser.parse_email (header_fetch_parse)</title>
<description>
`parse_email()`이 모든 헤더 필드를 모으기 위해, 메시지에 존재하는 고유 헤더 이름마다
`self.msg.get_all(name, [])`를 호출했다. `Message.get_all()`은 매번 메시지의 **전체** 헤더 목록을
처음부터 끝까지 스캔해서 해당 이름과 일치하는 것만 추려내는 구현이므로, 헤더 이름 종류 수 × 전체
헤더 필드 수에 비례하는 비용이 든다. 극단적으로, 서로 다른 이름의 작은 헤더 필드를 수만 개
넣은(RFC상 합법적인) 1MiB 메시지는 44초가 걸렸다(필드 하나짜리 1MiB 메시지는 11ms). 즉 입력 크기
대비 파싱 비용이 2차로 증가하는 알고리즘적 복잡도 DoS.

패치는 두 겹으로 막았다:
1. **알고리즘 수정**: `get_all()`을 이름별로 반복 호출하는 대신, `self.msg.raw_items()`로 헤더
   목록을 **단 한 번** 순회하면서 소문자화한 이름별로 그룹핑한 dict를 만든다(O(n)). 출력 순서는
   dict가 삽입 순서를 보존하므로 기존과 동일하게 유지된다.
2. **심층 방어(defense in depth)**: 그룹핑 자체는 선형이 됐지만, 그룹핑된 각 값을 구조화 파싱하는
   `header_fetch_parse()` 자체가 필드당 최대 ~0.6ms가 들 수 있어(특히 주소/Received 필드), 필드
   수가 매우 많으면 여전히 선형이지만 느릴 수 있다. 그래서 메시지 전체(모든 MIME 파트 포함)에서
   순서대로 셌을 때 `MAX_PARSED_HEADER_FIELDS`(10,000개) 또는 `MAX_PARSED_HEADER_BYTES`(2MiB)를
   넘는 지점부터는 해당 헤더 값을 구조화 파싱하지 않고 `UnparsedHeaderValue`(raw 문자열 그대로)로
   표시해 출력에는 남기되 파싱 비용만 건너뛴다. 단, `ALWAYS_PARSED_HEADERS`(from/to/subject/date/
   message-id/Content-* 등 분석에 필수적인 필드들)는 각 파트에서 처음 등장하는 것만은 이 제한과
   무관하게 항상 파싱되어, 공격자가 쓰레기 필드를 앞에 잔뜩 깔아 핵심 필드를 밀어내는 우회를 막는다.
</description>
<diff>
commit b3c8afafda332074325420f8e90ba8c7baef1c85
Author: Georges Toth <georges.toth@govcert.etat.lu>
Date:   Fri Oct 16 17:39:57 2026 +0200

diff --git a/eml_parser/constants.py b/eml_parser/constants.py
index 2843aee..0fe36d6 100644
--- a/eml_parser/constants.py
+++ b/eml_parser/constants.py
@@ -43,3 +43,20 @@ EXECUTABLE_MIME_TYPES = frozenset(
 # Header values longer than this are not run through the structured header parsers of the stdlib (their cost grows with the square of the length).
 # Real headers are far shorter: RFC 5322 recommends lines of 78 and limits them to 998 characters.
 MAX_PARSED_HEADER_SIZE = 8 * 1024
+
+# Defence in depth against messages made of huge numbers of header fields (MSL-2026-030). Structured parsing of a header field costs up to
+# about 0.6 ms (address and Received fields), so even with linear parsing a message of small fields keeps a worker busy in proportion to its
+# size. At most this many header fields and this many bytes of header values, counted over the message and all its MIME parts in order, are
+# run through the structured header parsers. The fields beyond are kept with their raw value, like values longer than MAX_PARSED_HEADER_SIZE,
+# and the message gets a HeaderParsingLimitDefect. Real messages have from a few dozen to a few hundred header fields.
+MAX_PARSED_HEADER_FIELDS = 10_000
+MAX_PARSED_HEADER_BYTES = 2 * 1024 * 1024
+
+# The first occurrence of these fields in the message and in each MIME part is always parsed, whatever the limits above: the analysis relies on
+# them and the MIME structure is built from the Content-* fields, so junk fields in front of them must not push them out of the limits.
+ALWAYS_PARSED_HEADERS = frozenset(
+    """
+    from sender reply-to to cc bcc subject date message-id in-reply-to return-path
+    mime-version content-type content-disposition content-transfer-encoding content-id content-description
+    """.split()
+)
diff --git a/eml_parser/parser.py b/eml_parser/parser.py
index b1981f7..4f77e45 100644
--- a/eml_parser/parser.py
+++ b/eml_parser/parser.py
@@ -6,6 +6,7 @@ import collections
 import collections.abc
 import datetime as dt
 import email
+import email.errors
 import email.headerregistry
 import email.message
 import email.policy
@@ -133,6 +134,16 @@ def find_header_start(data: bytes) -> int:
     return 0
 
 
+class HeaderParsingLimitDefect(email.errors.HeaderDefect):
+    """The message has more header fields or header bytes than are parsed in structured form, see `EmlParser.limit_header_parsing`."""
+
+
+class UnparsedHeaderValue(str):
+    """A raw header value which is kept as it is instead of being run through the structured header parsers of the stdlib."""
+
+    __slots__ = ()
+
+
 class CustomPolicy(email.policy.EmailPolicy):
     """Custom parsing policy based on the default policy but relaxing some checks and early fixing invalid values."""
 
@@ -149,12 +160,23 @@ class CustomPolicy(email.policy.EmailPolicy):
         super().__init__(max_line_length=0, refold_source='none', **custom)
 
     def header_fetch_parse(self, name: str, value: str) -> str:
-        """Pass the name/value to the parent header_fetch_parse method for proper parsing, unless the value is too long to be parsed in reasonable time."""
+        """Pass the name/value to the parent header_fetch_parse method for proper parsing, unless the value is too long to be parsed in reasonable time.
+
+        Values beyond the header parsing limits of the message (`UnparsedHeaderValue`, see `EmlParser.limit_header_parsing`) are not parsed either.
+        """
+        if isinstance(value, UnparsedHeaderValue):
+            return self.unparsed_header_value(name, value)
+
         if len(value) <= eml_parser.constants.MAX_PARSED_HEADER_SIZE:
             return self.fetch_fixed_header(name, value)
 
         # The recursive descent parsers of the stdlib are quadratic in the length of a value, a megabyte of words takes seconds.
         logger.warning('Header field "%s" is %d characters long, it is not parsed.', name.lower(), len(value))
+        return self.unparsed_header_value(name, value)
+
+    @staticmethod
+    def unparsed_header_value(name: str, value: str) -> str:
+        """The raw value of a header field which is not run through the structured header parsers."""
         if name.lower() == 'date':
             return eml_parser.decode.default_date
 
@@ -333,6 +355,7 @@ class EmlParser:
 
         self.msg = email.message_from_bytes(_eml_file, policy=self.policy)
         self.repair_multipart(self.msg)
+        self.limit_header_parsing(self.msg)
 
         return self.parse_email()
 
@@ -384,6 +407,57 @@ class EmlParser:
                 part.set_payload(repaired)
                 parts.append(part)
 
+    @staticmethod
+    def limit_header_parsing(msg: email.message.Message) -> None:
+        """Keep the header fields beyond the parsing limits of a message with their raw value, without structured parsing.
+
+        Defence in depth against messages made of huge numbers of header fields: the header fields of the message and of all its MIME parts are
+        counted in order, and once `constants.MAX_PARSED_HEADER_FIELDS` fields or `constants.MAX_PARSED_HEADER_BYTES` bytes of values are reached,
+        the remaining values are marked as `UnparsedHeaderValue`. They stay in the output as raw text, so no evidence is lost, but they cost no
+        more than copying them. The first occurrence of each field in `constants.ALWAYS_PARSED_HEADERS` is parsed in every part regardless, so that
+        junk fields in front of them cannot hide the sender, the subject or the MIME structure. A `HeaderParsingLimitDefect` is added to the
+        defects of the message, as exceeding the limits is a strong sign of a crafted message.
+
+        Args:
+            msg (email.message.Message): The parsed message, modified in place.
+        """
+        fields = 0
+        size = 0
+        unparsed = 0
+        parts = collections.deque([msg])
+
+        # Iterative breadth first walk (the message's own fields first), Message.walk() recurses and fails on deeply nested parts.
+        while parts:
+            part = parts.popleft()
+
+            if part.is_multipart():
+                parts.extend(typing.cast('list[email.message.Message]', part.get_payload()))
+
+            # Message has no public interface to replace a value in place without reordering or scanning the fields again.
+            headers: list[tuple[str, str]] = part._headers  # type: ignore[attr-defined]  # noqa: SLF001
+            always_parsed = set(eml_parser.constants.ALWAYS_PARSED_HEADERS)
+
+            for i, (name, value) in enumerate(headers):
+                fields += 1
+                if len(value) <= eml_parser.constants.MAX_PARSED_HEADER_SIZE:
+                    size += len(value)
+
+                lower_name = name.lower()
+                if lower_name in always_parsed:
+                    always_parsed.discard(lower_name)
+                elif fields > eml_parser.constants.MAX_PARSED_HEADER_FIELDS or size > eml_parser.constants.MAX_PARSED_HEADER_BYTES:
+                    headers[i] = (name, UnparsedHeaderValue(value))
+                    unparsed += 1
+
+        if unparsed:
+            description = (
+                f'{fields} header fields with {size} bytes of values exceed the parsing limits of '
+                f'{eml_parser.constants.MAX_PARSED_HEADER_FIELDS} fields and {eml_parser.constants.MAX_PARSED_HEADER_BYTES} bytes, '
+                f'{unparsed} values are kept unparsed'
+            )
+            logger.warning('%s.', description)
+            msg.defects.append(HeaderParsingLimitDefect(description))
+
     def parse_email(self) -> dict:
         """Parse an e-mail and return a dictionary containing the various parts of the e-mail broken down into key-value pairs.
 
@@ -766,14 +840,21 @@ class EmlParser:
         # "a","titi"   --->    c: [truc]
         # "c","truc"
         #
-        # Iterate over the unique (case-insensitive) header names in the order of their first occurrence.
-        # A set would make the output order depend on PYTHONHASHSEED and would process names differing only
-        # in case (e.g. "X-Foo" and "x-foo") twice, duplicating their values, as get_all() is case-insensitive.
-        for k in dict.fromkeys(header_field_name.lower() for header_field_name in self.msg.keys()):
+        # Group the raw header fields by lower-cased name in a single pass over the header list, then iterate
+        # over the groups in the order of each name's first occurrence (dicts keep insertion order).
+        # Grouping case-insensitively keeps names differing only in case (e.g. "X-Foo" and "x-foo") in one
+        # entry, and a stable order keeps the output independent of PYTHONHASHSEED.
+        # Do not call get_all() per name here: each call scans the whole header list, which makes collection
+        # quadratic in the number of header fields and lets a message with many small fields stall the parser.
+        raw_fields_by_name: dict[str, list[tuple[str, str]]] = {}
+        for raw_name, raw_value in self.msg.raw_items():
+            raw_fields_by_name.setdefault(raw_name.lower(), []).append((raw_name, raw_value))
+
+        for k, raw_fields in raw_fields_by_name.items():
             decoded_values = []
 
             try:
-                for value in self.msg.get_all(k, []):
+                for value in (self.msg.policy.header_fetch_parse(n, v) for n, v in raw_fields):
                     if value:
                         decoded_values.append(value)
             except (IndexError, AttributeError, TypeError):
</diff>
</vulnerability>

<vulnerability>
<title>GHSA-mx3x-26cx-vw34: Quadratic backtracking in e-mail-address regex scan</title>
<description>
`email_regex`(W3C HTML5 권장 정규식 기반)의 로컬파트(local-part) 캡처 그룹이
`[a-zA-Z0-9.!#$%&'*+\-/=?^_\`{|}~]+` 로 **길이 제한 없이** 탐욕적으로 매칭됐다. 이 문자 클래스에는
`.`과 일반 알파벳이 포함되어 있어서, "허용 문자 + `@`가 없는" 긴 문자열(예: 매우 긴 URL이나 임의
텍스트 블록)을 스캔할 때 정규식 엔진이 각 시작 위치에서 가능한 한 길게 집어삼켰다가 `@`를 못 찾고
실패, 한 글자 물러나서 다시 시도하는 과정을 반복한다. 이는 입력 길이에 대해 2차적으로 느려지는
전형적인 패턴이다(바디 URL/도메인 추출 경로에서 슬라이딩 윈도우로 반복 재스캔하는 방식과 결합되어
`O(n²)` DoS로 이어짐 — 커밋 메시지의 CHANGELOG 항목 참고).

패치는 로컬파트 길이를 RFC 3696 3절이 규정한 최대 64자(세이프티 팩터로 128자까지 허용)로
`{1,128}`로 제한했다. 이렇게 하면 한 시작 위치에서 소모할 수 있는 최대 글자 수가 상수로 고정되어,
전체 스캔 비용이 입력 길이에 선형으로 bound된다.
</description>
<diff>
commit 56cc0f8681aa2ec602e08a86667d7474b9557466
Author: moussetf
Date:   Tue Sep 29 13:35:50 2026 +0200
Subject: Fix/quadratic backtracking in email scan (#91)

diff --git a/eml_parser/regexes.py b/eml_parser/regexes.py
index f7aff05..ded3545 100644
--- a/eml_parser/regexes.py
+++ b/eml_parser/regexes.py
@@ -14,10 +14,13 @@
 
 # regex compilation
 # W3C HTML5 standard recommended regex for e-mail validation
-email_no_force_tld_regex = re.compile(r"""([a-zA-Z0-9.!#$%&'*+\-/=?^_`{|}~]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)""", re.MULTILINE)
-email_force_tld_regex = re.compile(r"""([a-zA-Z0-9.!#$%&'*+\-/=?^_`{|}~]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)""", re.MULTILINE)
+# It also implements the 64 character limit on the local part (RFC3696, section 3), with a safety factor.
+# This mitigates an issue with quadratic complexity when searching for e-mail addresses in very long strings.
+email_no_force_tld_regex = re.compile(r"""([a-zA-Z0-9.!#$%&'*+\-/=?^_`{|}~]{1,128}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)""", re.MULTILINE)
+email_force_tld_regex = re.compile(r"""([a-zA-Z0-9.!#$%&'*+\-/=?^_`{|}~]{1,128}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)""", re.MULTILINE)
 email_regex = email_no_force_tld_regex
 
+
 # regex for detecting RFC2047 encodings - used from https://dmorgan.info/posts/encoded-word-syntax/
 email_regex_rfc2047 = re.compile(r"""=\?{1}([\w\S]+)\?{1}([B|Q|b|q])\?{1}([\w\S]+)\?{1}=""")
</diff>
<!-- 참고: test_pathological_headers.py 신규 테스트(100,000자 로컬파트-후보 문자열을 Received 헤더에 넣고 1초 이내 처리 확인)는 생략, CHANGELOG 항목만 요약에 반영. -->
</vulnerability>

<vulnerability>
<title>GHSA-m4g8 상당: O(n^4) ReDoS in routing.parserouting (Received 헤더 경로 파싱)</title>
<description>
`parserouting()`이 `from`/`by`/`with`/`for` 키워드들의 등장 위치를 바탕으로 **동적으로 하나의 거대한
정규식 문자열을 조립**해서 컴파일한 뒤 원본 라인에 매칭시켰다. 수정 전 핵심 결함은 각 캡처 그룹이
`(?P<name>.*)` 즉 **탐욕적(greedy) `.*`** 로 만들어졌다는 점이다. 키워드가 여러 개 섞인 Received
헤더에서, 탐욕적 `.*` 그룹 여러 개가 연쇄되면 정규식 엔진이 전체 매칭을 찾기 위해 각 그룹의
경계를 모든 조합으로 되돌리며 재시도하게 되어, 키워드 개수와 라인 길이에 따라 최악의 경우 `O(n^4)`
수준까지 치솟는 파국적 백트래킹이 발생한다. 또한 키워드 탐색/정렬 로직 자체도 `O(테두리 단어 수²)`로
비효율적이었다.

패치는 두 가지를 바꿨다:
1. 키워드 탐색을 `for word in borders: for endword in candidate: ...` 이중 루프(각 쌍의 "가장
   가까운 다음 키워드"를 전수 비교)에서, 각 키워드의 첫 등장 위치만 한 번씩 구해 `(pos, word)`
   튜플 리스트로 모으고 **위치 기준으로 한 번 정렬**하는 방식으로 바꿔 탐색 자체를 선형화했다.
2. 결정적으로, 각 캡처 그룹을 탐욕적 `.*` 대신 **비탐욕적(non-greedy) `.*?`** 로 바꾸고, 마지막
   필드만 `(?:;|$)`(세미콜론 또는 문자열 끝)로 명시적으로 종료시켰다. 비탐욕적 양자화는 각 그룹이
   "다음 리터럴 키워드가 나올 때까지만" 최소한으로 소비하므로, 그룹 경계를 되돌리며 재시도하는
   조합 폭발이 사라진다. 기존에 날짜(`npdate`) 부분을 정규식 특수문자 이스케이프 후 패턴에 직접
   끼워 넣던 로직도 제거되고, 날짜는 마지막 필드의 논그리디 캡처 + 종료 앵커로 자연스럽게 분리된다.
</description>
<diff>
commit 54ea6e9f54fecda3059283ccdb6a6fd99e7ce92f
Author: Georges Toth <georges.toth@govcert.etat.lu>
Date:   Mon Sep 7 14:33:51 2026 +0200
Subject: Merge commit from fork — Fix $O(n^4)$ algorithmic complexity DoS in routing.parserouting (thanks @iam-niranjan)

diff --git a/eml_parser/routing.py b/eml_parser/routing.py
index 75d52d4..0042935 100644
--- a/eml_parser/routing.py
+++ b/eml_parser/routing.py
@@ -58,7 +58,7 @@ def get_domain_ip(line: str) -> list[str]:
 
 
 def parserouting(line: str) -> dict[str, typing.Any]:
-    """This method tries to parsed a e-mail header received line and extract machine readable information.
+    """This method tries to parse an e-mail header received line and extract machine-readable information.
 
     Note that there are a large number of formats for these lines
     and a lot of weird ones which are not commonly used.
@@ -100,49 +100,32 @@ def parserouting(line: str) -> dict[str, typing.Any]:
     npline = npline.strip(' ')  # Remove any border WhiteSpace
 
     borders = ['from ', 'by ', 'with ', 'for ']
-    result: list[dict[str, typing.Any]] = []
 
     # Scan the line to determine the order, and presence of each "from/by/with/for" words
+    raw_matches: list[tuple[int, str]] = []
     for word in borders:
-        candidate = list(borders)
-        candidate.remove(word)
-        for endword in candidate:
-            if word in npline:
-                loc = npline.find(word)
-                end = npline.find(endword)
-                if end < loc or end == -1:
-                    end = 0xFFFFFFF  # Kindof MAX 31 bits
-                result.append({'name_in': word, 'pos': loc, 'name_out': endword, 'weight': end + loc})
-                # print({'name_in': word, 'pos': loc, 'name_out': endword, 'weight': end+loc})
-
-    # Create the word list... "from/by/with/for" by sorting the list.
-    if not result:
+        pos = npline.find(word)
+        if pos != -1:
+            raw_matches.append((pos, word))
+
+    if not raw_matches:
         out['warning'] = ['Nothing Parsable']
         return out
 
-    tout = []
-    for word in borders:
-        result_max = 0xFFFFFFFF
-        line_max: dict[str, typing.Any] = {}
-        for eline in result:
-            if eline['name_in'] == word and eline['weight'] <= result_max:
-                result_max = eline['weight']
-                line_max = eline
+    # Sort keywords sequentially by their appearance order in the header
+    tout = sorted(raw_matches, key=lambda match: match[0])
 
-        if line_max:
-            tout.append([line_max.get('pos'), line_max.get('name_in')])
+    reg = ''
+    for i, item in enumerate(tout):
+        field = item[1].strip()
+        kw = item[1]
 
-    # structure is list[list[int, str]]
-    # we sort based on the first element of the sub list, i.e. int
-    tout = sorted(tout, key=lambda x: typing.cast('int', x[0]))
+        # Capture lazily until the next keyword
+        reg += kw + r'(?P<' + field + r'>.*?)'
 
-    # build regex.
-    reg = ''
-    for item in tout:
-        reg += item[1] + '(?P<' + item[1].strip() + '>.*)'  # type: ignore
-    if npdate:
-        # escape special regex chars
-        reg += eml_parser.regexes.escape_special_regex_chars.sub(r"""\\\1""", npdate)
+        if i + 1 >= len(tout):
+            # Last field captures lazily until a date separator ';' or end of string
+            reg += '(?:;|$)'
 
     reparse = re.compile(reg)
     reparseg = reparse.search(line)
</diff>
</vulnerability>

<vulnerability>
<title>GHSA-g47v 상당: 무제한 MIME multipart 재귀 → 처리되지 않은 RecursionError</title>
<description>
`get_raw_body_text()`와 `traverse_multipart()`가 `multipart/*` 메시지를 재귀적으로 내려가며
각 part를 처리하는데, **재귀 깊이에 아무런 상한이 없었다**. 깊게 중첩된 MIME 구조("MIME 폭탄",
multipart 안에 multipart를 계속 반복해서 넣은 이메일)를 넣으면 Python의 기본 재귀 한도에 부딪혀
`RecursionError`가 그대로 상위로 전파되어 파서를 크래시시킬 수 있었다(처리되지 않은 예외로 인한
서비스 거부).

패치는 두 재귀 함수 모두에 `depth: int = 0` 매개변수를 추가하고, 클래스 상수
`EmlParser.MULTIPART_RECURSION_LIMIT = 100`을 넘으면 **명시적으로 `RecursionError`를 발생**시키고
경고 로그를 남기도록 바꿨다. 호출자는 각 재귀 호출에서 `depth=depth + 1`을 넘긴다. 이 자체는
예외를 완전히 "처리"하는 게 아니라 "제어된 지점에서, 제어된 메시지로" 발생시키는 것이지만, 이후
커밋(아래 `746a69f8`)에서 상위 호출부(`header_fetch_parse`)가 이 `RecursionError`를 `except`로
받아 정규식 기반 폴백으로 넘어가도록 보강된다.
</description>
<diff>
commit 98c05a808062f9765a6f0a4cc571357373863c42
Author: Georges Toth <georges@trypill.org>
Date:   Wed May 6 00:36:03 2026 +0200
Subject: Address unlimited recursion issue by raising RecursionError if MULTIPART_RECURSION_LIMIT has been reached (defaults to 100).

diff --git a/eml_parser/parser.py b/eml_parser/parser.py
index 868bf55..9131277 100644
--- a/eml_parser/parser.py
+++ b/eml_parser/parser.py
@@ -111,6 +111,8 @@ def header_fetch_parse(self, name: str, value: str) -> str:
 class EmlParser:
     """eml-parser class."""
 
+    MULTIPART_RECURSION_LIMIT = 100
+
     # pylint: disable=too-many-arguments
     def __init__(
         self,
@@ -858,22 +860,32 @@ def headeremail2list(self, header: str) -> list[str]:
 
         return return_field
 
-    def get_raw_body_text(self, msg: email.message.Message, boundary: str | None = None) -> list[tuple[typing.Any, typing.Any, typing.Any, str | None]]:
+    def get_raw_body_text(
+        self, msg: email.message.Message, boundary: str | None = None, depth: int = 0
+    ) -> list[tuple[typing.Any, typing.Any, typing.Any, str | None]]:
         """This method recursively retrieves all e-mail body parts and returns them as a list.
 
         Args:
             msg (email.message.Message): The actual e-mail message or sub-message.
             boundary: Used for passing the boundary marker of multipart messages, and used to easier distinguish different parts.
+            depth: Parameter used to track the current recursion level.
 
         Returns:
             list: Returns a list of sets which are in the form of "set(encoding, raw_body_string, message field headers, possible boundary marker)"
+
+        Raises:
+            RecursionError: If recursion limit exceeded.
         """
         raw_body: list[tuple[typing.Any, typing.Any, typing.Any, str | None]] = []
 
+        if depth > EmlParser.MULTIPART_RECURSION_LIMIT:
+            logger.warning('multi-part nesting limit (%d) exceeded, aborting', EmlParser.MULTIPART_RECURSION_LIMIT)
+            raise RecursionError('Recursion limit exceeded')
+
         if msg.is_multipart():
             boundary = msg.get_boundary(failobj=None)
             for part in msg.get_payload():
-                raw_body.extend(self.get_raw_body_text(typing.cast('email.message.Message', part), boundary=boundary))
+                raw_body.extend(self.get_raw_body_text(typing.cast('email.message.Message', part), boundary=boundary, depth=depth + 1))
         else:
             # Treat text document attachments as belonging to the body of the mail.
             # Attachments with a file-extension of .htm/.html are implicitly treated
@@ -951,20 +963,28 @@ def get_hash(value: str | bytes, hash_type: str) -> str:
 
         return hash_algo(_value).hexdigest()
 
-    def traverse_multipart(self, msg: email.message.Message, counter: int = 0) -> dict[str, typing.Any]:
+    def traverse_multipart(self, msg: email.message.Message, counter: int = 0, depth: int = 0) -> dict[str, typing.Any]:
         """Recursively traverses all e-mail message multi-part elements and returns in a parsed form as a dict.
 
         Args:
             msg (email.message.Message): An e-mail message object.
             counter (int, optional): A counter which is used for generating attachments
                 file-names in case there are none found in the header. Default = 0.
+            depth: Parameter used to track the current recursion level.
 
         Returns:
             dict: Returns a dict with all original multi-part headers as well as generated hash check-sums,
                 date size, file extension, real mime-type.
+
+        Raises:
+            RecursionError: If recursion limit exceeded.
         """
         attachments = {}
 
+        if depth > EmlParser.MULTIPART_RECURSION_LIMIT:
+            logger.warning('multi-part nesting limit (%d) exceeded, aborting', EmlParser.MULTIPART_RECURSION_LIMIT)
+            raise RecursionError('Recursion limit exceeded')
+
         if msg.is_multipart():
             if 'content-type' in msg:
                 if msg.get_content_type() == 'message/rfc822':
@@ -972,7 +992,7 @@ def traverse_multipart(self, msg: email.message.Message, counter: int = 0) -> di
                     attachments.update(self.prepare_multipart_part_attachment(msg, counter))
 
             for part in msg.get_payload():
-                attachments.update(self.traverse_multipart(typing.cast('email.message.EmailMessage', part), counter))
+                attachments.update(self.traverse_multipart(typing.cast('email.message.EmailMessage', part), counter=counter, depth=depth + 1))
         else:
             return self.prepare_multipart_part_attachment(msg, counter)
 </diff>
</vulnerability>

<vulnerability>
<title>GHSA-g7gc/GHSA-m66c/GHSA-fxgq 번들 (PR #90): 2차 괄호 제거 루프, 주소 파싱 재귀 폭탄 폴백, URL HTML 엔티티 처리 순서</title>
<description>
하나의 PR에 서로 다른 근본 원인을 가진 3가지 수정이 묶여 있다.

**(a) 2차(quadratic) "고정점(fix-point)" 괄호 제거 루프 — `routing.noparenthesis()`.**
수정 전 구현은 `\([^()]*\)`(괄호 안에 또 다른 괄호가 없는, 즉 "가장 안쪽" 괄호 쌍)를 정규식으로
찾아 통째로 제거하는 작업을 **문자열이 더 이상 바뀌지 않을 때까지 반복(`while True` + 비교)**하는
방식이었다. 중첩 괄호가 깊을수록(`(((((...)))))`) 한 바퀴에 가장 안쪽 레이어 하나만 벗겨지므로,
깊이에 비례한 횟수만큼 전체 문자열을 다시 스캔해야 해서 `O(깊이 × 길이)`, 즉 깊이가 길이에 비례할
경우 2차 비용이 든다. Received 헤더에 괄호 5만 개를 열고 닫는 입력을 넣는 식으로 트리거 가능.
패치는 정규식 반복 치환을 버리고, **한 번의 순방향 문자 스캔**으로 괄호 깊이를 스택(`fragments`
리스트)으로 추적하며 깊이 1 이상일 때의 문자를 누적하지 않는 방식으로 바꿔 `O(길이)`로 만들었다.
짝이 맞지 않는 괄호(미스매치)도 안전하게 처리한다.

**(b) 주소 헤더 파싱에서 발생하는 `RecursionError`를 잡아 정규식 폴백으로 전환 — `parser.py`.**
`(1)` 이후 추가된 MULTIPART_RECURSION_LIMIT는 MIME 구조 재귀만 다뤘는데, 이번 수정은 `to`/`cc`/
`from` 등 **주소류 헤더**를 표준 라이브러리의 재귀 하강 파서로 구조화 파싱할 때도 매우 병적인
입력(예: 괄호가 매우 많이 중첩된 주소 주석)에서 `RecursionError`가 날 수 있음을 인지하고,
`header_fetch_parse()`를 오버라이드해 해당 헤더 종류에서 `RecursionError`가 나면 조용히
`email_regex.findall()` 기반의 느슨한 정규식 매칭으로 폴백해 최소한 일부 주소라도 추출한다(완전
실패 대신 열화된 결과).

**(c) URL 추출 시 HTML 엔티티 처리 순서 결함 — `clean_found_uri()`.**
수정 전 코드는 URL 문자열에서 `.`/`[` 포함 여부 등 **여러 구조적 유효성 검사를 먼저 수행한 뒤**,
맨 마지막에 `&`가 있으면 `unescape()`(HTML 엔티티 디코딩, 예: `&#46;` → `.`)를 적용했다. 즉 엔티티로
인코딩된 URL(`https:&#47;&#47;phishing&#46;example&#46;com/...`처럼 `.`이 전부 `&#46;`으로
치환된 피싱 링크)은 디코딩 **전**에 ".이 없다"는 이유로 걸러지거나, 반대로 도메인 추출 정규식이
엔티티가 디코딩되지 않은 원문 문자열에서 도메인을 못 찾아 **악성 도메인이 관측 도메인 목록에서
누락**되는 결과를 낳았다(탐지 우회). 패치는 `unescape()` 호출을 함수 **맨 앞**으로 옮겨, 구조적
검사와 도메인/스킴 판정이 전부 디코딩된 문자열을 대상으로 이뤄지게 했다. 추가로, `parse_email()`의
도메인 수집 루프도 보강되어 바디에서 1차로 찾은 URL 리스트(`list_observed_urls` 등)에 대해 **한 번
더** `dom_regex`를 돌려 도메인을 재추출한다 — 엔티티 디코딩 후의 URL 문자열이 원래 바디 텍스트와
달라졌을 수 있기 때문이다(단, `clean_found_uri`가 이미 디코딩하므로 이중 디코딩 방지를 위해
구버전에 있던 "URL 추출 단계"의 별도 unescape는 제거됨 — 커밋 메시지 "Do not unescape URLs twice").
</description>
<diff>
commit 746a69f86443eb0b6a47f77db3cfe727c21f92b3
Author: moussetf
Date:   Mon Jun 15 05:27:07 2026 +0200
Subject: Address security advisories (#90)

diff --git a/eml_parser/parser.py b/eml_parser/parser.py
index 9131277..5e46eba 100644
--- a/eml_parser/parser.py
+++ b/eml_parser/parser.py
@@ -105,6 +105,15 @@ def header_fetch_parse(self, name: str, value: str) -> str:
 
             return eml_parser.decode.robust_string2date(value).isoformat()
 
+        elif header in ('sender', 'resent-sender', 'to', 'resent-to', 'cc', 'resent-cc', 'bcc', 'resent-bcc', 'from', 'resent-from', 'reply-to'):
+            try:
+                return super().header_fetch_parse(name, value)
+            except RecursionError:
+                # This can happen when the recursion gets too deep in in the stdlib recursive descent parser.
+                # In this case, the header is certainly pathological. We still try to extract some addresses.
+                m = eml_parser.regexes.email_regex.findall(value)
+                return ', '.join(m)
+
         return super().header_fetch_parse(name, value)
 
 
@@ -172,6 +181,8 @@ def __init__(
 
         if self.email_force_tld:
             eml_parser.regexes.email_regex = eml_parser.regexes.email_force_tld_regex
+        else:
+            eml_parser.regexes.email_regex = eml_parser.regexes.email_no_force_tld_regex
 
         # If no whitelisting is required, set to emtpy list
         if 'whiteip' not in self.pconf:
@@ -485,6 +496,14 @@ def parse_email(self) -> dict:
                     if valid_domain:
                         list_observed_dom[match.lower()] = 1
 
+                # URLs do not necessarily appear as-is in the body, as they may contain escaped entities.
+                # For this reason, we have to extract the domains again from each parsed URL.
+                for url in list_observed_urls + list_observed_urls_noscheme:
+                    for match in eml_parser.regexes.dom_regex.findall(url):
+                        valid_domain = self.get_valid_domain_or_ip(match.lower())
+                        if valid_domain:
+                            list_observed_dom[match.lower()] = 1
+
                 for ip_regex in (eml_parser.regexes.ipv4_regex, eml_parser.regexes.ipv6_regex):
                     for match in ip_regex.findall(body_slice):
                         valid_ip = self.get_valid_domain_or_ip(match.lower())
@@ -748,6 +767,9 @@ def clean_found_uri(self, url: str) -> str | None:
         Returns:
             str: Returns a valid URL, if found in the input string.
         """
+        if '&' in url:
+            url = unescape(url)
+
         if '.' not in url and '[' not in url:
             # if we found a URL like e.g. http://afafasasfasfas; that makes no
             # sense, thus skip it, but include http://[2001:db8::1]
@@ -781,9 +803,6 @@ def clean_found_uri(self, url: str) -> str | None:
         if url.endswith('://'):
             return None
 
-        if '&' in url:
-            url = unescape(url)
-
         return url
 
     def get_uri_ondata(self, body: str) -> list[str]:
diff --git a/eml_parser/regexes.py b/eml_parser/regexes.py
index 95ac2ba..bba5dc5 100644
--- a/eml_parser/regexes.py
+++ b/eml_parser/regexes.py
@@ -14,8 +14,9 @@
 
 # regex compilation
 # W3C HTML5 standard recommended regex for e-mail validation
-email_regex = re.compile(r"""([a-zA-Z0-9.!#$%&'*+-/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)""", re.MULTILINE)
+email_no_force_tld_regex = re.compile(r"""([a-zA-Z0-9.!#$%&'*+-/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)""", re.MULTILINE)
 email_force_tld_regex = re.compile(r"""([a-zA-Z0-9.!#$%&'*+-/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)""", re.MULTILINE)
+email_regex = email_no_force_tld_regex
 
 # regex for detecting RFC2047 encodings - used from https://dmorgan.info/posts/encoded-word-syntax/
 email_regex_rfc2047 = re.compile(r"""=\?{1}([\w\S]+)\?{1}([B|Q|b|q])\?{1}([\w\S]+)\?{1}=""")
@@ -96,7 +97,6 @@
 )
 
 date_regex = re.compile(r""";[ \w\s:,+\-()]+$""")
-noparenthesis_regex = re.compile(r"""\([^()]*\)""")
 cleanline_regex = re.compile(r"""(^[;\s]{0,}|[;\s]{0,}$)""")
 
 escape_special_regex_chars = re.compile(r"""([\^$\[\]()+?.])""")
diff --git a/eml_parser/routing.py b/eml_parser/routing.py
index be07b9f..75d52d4 100644
--- a/eml_parser/routing.py
+++ b/eml_parser/routing.py
@@ -8,29 +8,24 @@
 
 
 def noparenthesis(line: str) -> str:
-    """Remove nested parenthesis, until none are present.
-
-    @FIXME rewrite this function.
+    """Remove nested parentheses, until no pairs of matching parentyheses are present.
 
     Args:
-        line (str): Input text to search in for parenthesis.
+        line (str): Input text to search in for parentheses.
 
     Returns:
-        str: Return a string with all parenthesis removed.
+        str: Return a string with all text in matching parentheses removed. For example,
+        noparenthesis('a((b)c(d') == 'a(c(d'
     """
-    # check empty string
-    if not line:
-        return line
-
-    line_ = line
-
-    while True:
-        lline = line_
-        line_ = eml_parser.regexes.noparenthesis_regex.sub('', line_)
-        if lline == line_:
-            break
-
-    return line_
+    fragments: list[list[str]] = [[]]
+    for ch in line:
+        if ch == '(':
+            fragments.append([ch])
+        else:
+            fragments[-1].append(ch)
+        if ch == ')' and len(fragments) > 1:
+            fragments.pop()
+    return ''.join(ch for w in fragments for ch in w)
 
 
 def cleanline(line: str) -> str:
</diff>
</vulnerability>

---

## 이 1-day diff들을 고른 이유

8건의 공식 GHSA 중 이 5개 커밋(실질적으로 6개의 개별 근본 원인 — MSL-2026-030, GHSA-mx3x, GHSA-m4g8,
GHSA-g47v, GHSA-g7gc, GHSA-fxgq)을 고른 이유는 전부 **"입력 크기/구조로 파싱 비용을 비선형으로
키운다"**는 하나의 상위 패턴 아래 분류되는 서로 다른 하위 변종이기 때문이다:

- **반복 전체 스캔형 2차 루프** (MSL-2026-030의 `get_all()` 반복 호출, GHSA-g7gc의 `noparenthesis`
  고정점 재치환) — "매번 전체를 다시 훑는" 스타일.
- **탐욕적 정규식 캡처가 유발하는 백트래킹** (GHSA-mx3x의 무제한 로컬파트, GHSA-m4g8의 동적 조립
  `(?P<x>.*)` 다중 그룹) — 정규식 엔진 내부의 조합 폭발.
- **무제한 재귀** (GHSA-g47v의 MIME 중첩, GHSA-g7gc/`746a69f8`의 표준 라이브러리 주소 파서 재귀) —
  스택 소진형 크래시.
- **검증 순서 결함으로 인한 탐지 우회** (GHSA-fxgq, HTML 엔티티 디코딩을 구조 검사 *이후*에 수행) —
  DoS는 아니지만 같은 PR에 묶여 있고, "입력을 정규화(디코딩/소문자화 등)하기 **전에** 판단 로직을
  태운다"는 오프셋/순서 버그 계열과 맥이 닿아 있어서 함께 수록.

최근까지(10월 16일) 같은 계열의 새 변종이 계속 나오고 있다는 것은, **아직 전수 조사되지 않은
유사 루프가 남아 있을 가능성**을 시사한다.

## 다음 단계 제안 (variant analysis 프롬프트 예시)

> 위 1-day diff들을 참고해서, `eml_parser` 현재 HEAD(`c3c9a083`)의 소스 전체에서 다음을 찾아라:
> 1. **반복 전체 스캔형 2차 루프**: 리스트/문자열에 대해 매 반복마다 `.find()`, `in`, 또는 정규식
>    `.sub()`/`.search()`를 호출하면서 "더 이상 안 바뀔 때까지" 또는 "이름/키 목록을 순회하며 매번
>    전체 컬렉션에서 재탐색"하는 패턴 — 특히 `headers.py`, `parser.py`의 헤더/주소/첨부파일 처리
>    경로, `decode.py`의 문자열 정규화 함수들을 중심으로.
> 2. **탐욕적 정규식 캡처 그룹이 여러 개 연쇄된 패턴**: `regexes.py`에 정의된 나머지 정규식들
>    (`url_regex`, `dom_regex`, `ipv4_regex`/`ipv6_regex`, `escape_special_regex_chars` 등)이
>    `.*`/`.+` 를 캡처 그룹 안에서 탐욕적으로 쓰면서 뒤에 또 다른 가변 길이 그룹이나 선택적 리터럴이
>    이어지는 경우가 있는지, 그리고 그런 정규식이 공격자가 통제 가능한 바디/헤더 텍스트에 직접
>    돌아가는지(`re.DOTALL`/`re.MULTILINE` 플래그 조합도 함께) 확인.
> 3. **아직 깊이 제한이 없는 재귀 또는 반복 확장**: `MULTIPART_RECURSION_LIMIT`가 걸린 두 함수
>    (`get_raw_body_text`, `traverse_multipart`) 외에, RFC822 임베디드 메시지(`message/rfc822`)나
>    첨부파일 트리를 재귀적으로 내려가는 다른 함수가 있는지, 있다면 동일한 depth 가드가 적용됐는지.
> 4. **정규화(디코딩/소문자화/공백 제거) 이전에 판단 로직이 먼저 도는 지점**: `clean_found_uri`
>    패턴처럼, 유효성 검사·화이트리스트 비교·길이 체크가 `unescape`/`.lower()`/trim보다 먼저 실행돼서
>    인코딩된 악성 입력이 검사를 우회하거나 반대로 정상 입력이 걸러지는 다른 위치가 있는지 —
>    특히 IP/도메인 화이트리스트 비교(`whiteip`/`get_valid_domain_or_ip`) 경로.
>
> 각 후보는 반드시 (a) 실제 eml_parser를 로컬에서 돌려 처리 시간/재귀 깊이/출력 차이를 측정하거나,
> (b) 무해한 마커 문자열로 구조적 영향만 확인하는 방식으로 **검증 후** 보고할 것 — 추측만으로 결론
> 내리지 말 것.
