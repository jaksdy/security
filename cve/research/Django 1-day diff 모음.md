# Django 1-day Diff 모음 — variant analysis 연습용 (2026-08-13)

수집 목적: 아래 5개는 모두 "공격자가 제어하는 입력값이 길이 제한 없이 비싼 파싱/정규화 로직(hot path)으로 그대로 들어가서 DoS를 유발"하는 동일 계열 패턴이다. 이 diff들을 LLM에게 few-shot 예시로 주고 Django 소스코드 안의 다른 지점이나 Starlette/FastAPI 같은 유사 프레임워크에서 같은 패턴이 아직 남아있는 곳을 찾게 하는 것이 다음 단계다.

각 항목은 .HACK 2026 발표자료(슬라이드 11)에서 쓴 것과 동일하게 `<vulnerability><title>/<description>/<diff>` 로 분리된 XML 블록으로 정리했다. 그대로 복사해서 LLM 프롬프트에 넣으면 된다.

관련: CVE 프로젝트, 코드 분석 워크플로우

---

## 1. CVE-2023-23969 — Accept-Language 헤더 DoS

```xml
<vulnerability>
<title>Potential denial-of-service via Accept-Language headers</title>
<description>
Accept-Language 헤더의 파싱 결과는 functools.lru_cache로 캐싱된다. 헤더 원본 값의 길이 제한이 없어서,
공격자가 아주 긴 Accept-Language 값을 반복적으로 보내면 캐시에 쌓이는 파싱 결과로 인해 메모리가 고갈될 수 있다.
수정 전: parse_accept_lang_header()가 길이와 무관하게 모든 입력을 그대로 lru_cache에 태움.
수정 후: ACCEPT_LANGUAGE_HEADER_MAX_LENGTH(500자) 이상이면 콤마 기준으로 잘라내거나 아예 파싱을 포기.
</description>
<diff>
diff --git a/django/utils/translation/trans_real.py b/django/utils/translation/trans_real.py
index c1e64d4ebd4a..46a94b99ffba 100644
--- a/django/utils/translation/trans_real.py
+++ b/django/utils/translation/trans_real.py
@@ -30,6 +30,11 @@
 # magic gettext number to separate context from message
 CONTEXT_SEPARATOR = "\x04"
 
+# Maximum number of characters that will be parsed from the Accept-Language
+# header to prevent possible denial of service or memory exhaustion attacks.
+# About 10x longer than the longest value shown on MDN's Accept-Language page.
+ACCEPT_LANGUAGE_HEADER_MAX_LENGTH = 500
+
 # Format of Accept-Language header values. From RFC 9110 Sections 12.4.2 and
 # 12.5.4, and RFC 5646 Section 2.1.
 accept_language_re = _lazy_re_compile(
@@ -582,7 +587,7 @@ def get_language_from_request(request, check_path=False):
 
 
 @functools.lru_cache(maxsize=1000)
-def parse_accept_lang_header(lang_string):
+def _parse_accept_lang_header(lang_string):
     """
     Parse the lang_string, which is the body of an HTTP Accept-Language
     header, and return a tuple of (lang, q-value), ordered by 'q' values.
@@ -604,3 +609,27 @@ def parse_accept_lang_header(lang_string):
         result.append((lang, priority))
     result.sort(key=lambda k: k[1], reverse=True)
     return tuple(result)
+
+
+def parse_accept_lang_header(lang_string):
+    """
+    Parse the value of the Accept-Language header up to a maximum length.
+
+    The value of the header is truncated to a maximum length to avoid potential
+    denial of service and memory exhaustion attacks. Excessive memory could be
+    used if the raw value is very large as it would be cached due to the use of
+    functools.lru_cache() to avoid repetitive parsing of common header values.
+    """
+    # If the header value doesn't exceed the maximum allowed length, parse it.
+    if len(lang_string) <= ACCEPT_LANGUAGE_HEADER_MAX_LENGTH:
+        return _parse_accept_lang_header(lang_string)
+
+    # If there is at least one comma in the value, parse up to the last comma
+    # before the max length, skipping any truncated parts at the end of the
+    # header value.
+    if (index := lang_string.rfind(",", 0, ACCEPT_LANGUAGE_HEADER_MAX_LENGTH)) > 0:
+        return _parse_accept_lang_header(lang_string[:index])
+
+    # Don't attempt to parse if there is only one language-range value which is
+    # longer than the maximum allowed length and so truncated.
+    return ()
</diff>
</vulnerability>
```

- 커밋: https://github.com/django/django/commit/8c660fb59239828583f17cdede3b64f208b8752c (main)
- 공식 권고: https://github.com/advisories/GHSA-q2jf-h9jm-m7p4

---

## 2. CVE-2024-56374 — IPv6 주소 검증 DoS

```xml
<vulnerability>
<title>Potential denial-of-service vulnerability in IPv6 validation</title>
<description>
clean_ipv6_address() / is_valid_ipv6_address()가 ipaddress.IPv6Address(ip_str)에 넘기는 문자열 길이에
상한이 없었다. 매우 긴 문자열을 넣으면 파싱 비용이 커져 DoS로 이어질 수 있다.
수정 후: MAX_IPV6_ADDRESS_LENGTH(39자) 상수를 두고, _ipv6_address_from_str() 헬퍼에서 길이 검사를
먼저 수행한 뒤에만 실제 파싱(ipaddress.IPv6Address)으로 넘어가도록 함.
</description>
<diff>
diff --git a/django/utils/ipv6.py b/django/utils/ipv6.py
index 8b691b5e6633..1b79d5222646 100644
--- a/django/utils/ipv6.py
+++ b/django/utils/ipv6.py
@@ -3,9 +3,22 @@
 from django.core.exceptions import ValidationError
 from django.utils.translation import gettext_lazy as _
 
+MAX_IPV6_ADDRESS_LENGTH = 39
+
+
+def _ipv6_address_from_str(ip_str, max_length=MAX_IPV6_ADDRESS_LENGTH):
+    if len(ip_str) > max_length:
+        raise ValueError(
+            f"Unable to convert {ip_str} to an IPv6 address (value too long)."
+        )
+    return ipaddress.IPv6Address(int(ipaddress.IPv6Address(ip_str)))
+
 
 def clean_ipv6_address(
-    ip_str, unpack_ipv4=False, error_message=_("This is not a valid IPv6 address.")
+    ip_str,
+    unpack_ipv4=False,
+    error_message=_("This is not a valid IPv6 address."),
+    max_length=MAX_IPV6_ADDRESS_LENGTH,
 ):
     """
     Clean an IPv6 address string.
@@ -24,7 +37,7 @@ def clean_ipv6_address(
     Return a compressed IPv6 address or the same value.
     """
     try:
-        addr = ipaddress.IPv6Address(int(ipaddress.IPv6Address(ip_str)))
+        addr = _ipv6_address_from_str(ip_str, max_length)
     except ValueError:
         raise ValidationError(
             error_message, code="invalid", params={"protocol": _("IPv6")}
@@ -43,7 +56,7 @@ def is_valid_ipv6_address(ip_str):
     Return whether or not the `ip_str` string is a valid IPv6 address.
     """
     try:
-        ipaddress.IPv6Address(ip_str)
+        _ipv6_address_from_str(ip_str)
     except ValueError:
         return False
     return True
</diff>
</vulnerability>
```

- 커밋: https://github.com/django/django/commit/ca2be7724e1244a4cb723de40a070f873c6e94bf (main)
- 공식 권고: https://github.com/advisories/GHSA-qcgg-j2x8-h9g8

---

## 3. CVE-2025-27556 — LoginView/LogoutView/set_language() DoS (Windows, NFKC normalization)

```xml
<vulnerability>
<title>Potential denial-of-service in LoginView, LogoutView, and set_language() on Windows</title>
<description>
url_has_allowed_host_and_scheme() 내부에서 urlsplit()으로 넘기기 전에 URL 문자열 길이 제한이 없었다.
Windows에서는 Python의 유니코드 NFKC 정규화가 느려서, 아주 긴 유니코드 문자열을 담은 redirect URL(next 파라미터 등)을
LoginView/LogoutView/set_language()에 넣으면 DoS로 이어질 수 있었다.
수정 후: MAX_URL_LENGTH(2048) 상수를 두고, "///"로 시작하는 경우와 마찬가지로 길이 초과 시에도 바로 안전하지 않음으로 처리.
</description>
<diff>
diff --git a/django/utils/http.py b/django/utils/http.py
index 2098cbc36dfa..65b8eb7990e2 100644
--- a/django/utils/http.py
+++ b/django/utils/http.py
@@ -37,6 +37,7 @@
 
 RFC3986_GENDELIMS = ":/?#[]@"
 RFC3986_SUBDELIMS = "!$&'()*+,;="
+MAX_URL_LENGTH = 2048
 
 
 def urlencode(query, doseq=False):
@@ -272,7 +273,10 @@ def url_has_allowed_host_and_scheme(url, allowed_hosts, require_https=False):
 def _url_has_allowed_host_and_scheme(url, allowed_hosts, require_https=False):
     # Chrome considers any URL with more than two slashes to be absolute, but
     # urlsplit is not so flexible. Treat any url with three slashes as unsafe.
-    if url.startswith("///"):
+    if url.startswith("///") or len(url) > MAX_URL_LENGTH:
+        # urlsplit does not perform validation of inputs. Unicode normalization
+        # is very slow on Windows and can be a DoS attack vector.
+        # https://docs.python.org/3/library/urllib.parse.html#url-parsing-security
         return False
     try:
         url_info = urlsplit(url)
</diff>
</vulnerability>
```

- 커밋: https://github.com/django/django/commit/2cb311f7b069723027fb5def4044d1816d7d2afd (5.2.x 백포트, main과 동일 로직)
- 공식 권고: https://github.com/advisories/GHSA-wqfg-m96j-85vm

---

## 4. CVE-2025-64458 — HttpResponseRedirect / HttpResponsePermanentRedirect DoS (같은 패턴이 sibling 코드에 남아있던 케이스)

```xml
<vulnerability>
<title>Denial-of-service in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows</title>
<description>
CVE-2025-27556과 정확히 같은 근본 원인(Windows에서 느린 NFKC 정규화 + 길이 제한 없는 urlsplit 호출)이
HttpResponseRedirectBase.__init__() 안에는 그대로 남아 있었다. url_has_allowed_host_and_scheme()만 고치고
redirect response 생성자 쪽의 동일한 urlsplit(str(redirect_to)) 호출은 놓쳤던 것 — 즉 "이미 패치된 패턴이
같은 코드베이스의 다른 지점에 여전히 남아있는" 대표적인 variant 사례.
수정 후: 기존에 만든 MAX_URL_LENGTH를 재사용해서 redirect_to 문자열 길이를 먼저 검사하고 초과 시 DisallowedRedirect를 발생.
</description>
<diff>
diff --git a/django/http/response.py b/django/http/response.py
index 40b2d7089d55..020b2fcf3ab8 100644
--- a/django/http/response.py
+++ b/django/http/response.py
@@ -22,7 +22,7 @@
 from django.utils.datastructures import CaseInsensitiveMapping
 from django.utils.encoding import iri_to_uri
 from django.utils.functional import cached_property
-from django.utils.http import content_disposition_header, http_date
+from django.utils.http import MAX_URL_LENGTH, content_disposition_header, http_date
 from django.utils.regex_helper import _lazy_re_compile
 
 _charset_from_content_type_re = _lazy_re_compile(
@@ -631,7 +631,12 @@ class HttpResponseRedirectBase(HttpResponse):
     def __init__(self, redirect_to, preserve_request=False, *args, **kwargs):
         super().__init__(*args, **kwargs)
         self["Location"] = iri_to_uri(redirect_to)
-        parsed = urlsplit(str(redirect_to))
+        redirect_to_str = str(redirect_to)
+        if len(redirect_to_str) > MAX_URL_LENGTH:
+            raise DisallowedRedirect(
+                f"Unsafe redirect exceeding {MAX_URL_LENGTH} characters"
+            )
+        parsed = urlsplit(redirect_to_str)
         if preserve_request:
             self.status_code = self.status_code_preserve_request
         if parsed.scheme and parsed.scheme not in self.allowed_schemes:
</diff>
</vulnerability>
```

- 커밋: https://github.com/django/django/commit/c880530ddd4fabd5939bab0e148bebe36699432a (main)
- 공식 권고: https://github.com/advisories/GHSA-qw25-v68c-qjf3
- 참고: 발표자료에서도 이 케이스를 "CVE-2025-27556의 후속(follow-up)"이라고 명시함 — 정확히 같은 취약점 클래스를 sibling 함수에서 다시 찾은 실전 성공 사례.

---

## 5. CVE-2025-64460 — XML deserializer 텍스트 누적 알고리즘 DoS (O(n²))

```xml
<vulnerability>
<title>Django is vulnerable to DoS via XML serializer text extraction</title>
<description>
XML deserializer의 getInnerText()가 재귀적으로 list.extend(child_text_list)를 호출하면서 텍스트를 문자 단위로
계속 이어붙이는 구조라, 깊게 중첩된 XML을 넣으면 시간 복잡도가 O(n²)로 커진다. 공격자가 만든 XML fixture를
loaddata 등으로 역직렬화시키면 CPU를 고갈시킬 수 있다.
수정 후: 텍스트 조각을 모으기만 하는 getInnerTextList()와, 마지막에 한 번만 join하는 getInnerText()로 분리해서
선형 시간으로 복잡도를 낮춤. 부가적으로 minidom의 expandNode() 반복 호출 성능 문제를 우회하는
fast_cache_clearing() 컨텍스트 매니저도 추가.
</description>
<diff>
diff --git a/django/core/serializers/xml_serializer.py b/django/core/serializers/xml_serializer.py
index 0557af395498..f8ec0865a76b 100644
--- a/django/core/serializers/xml_serializer.py
+++ b/django/core/serializers/xml_serializer.py
@@ -3,7 +3,8 @@
 """
 
 import json
-from xml.dom import pulldom
+from contextlib import contextmanager
+from xml.dom import minidom, pulldom
 from xml.sax import handler
 from xml.sax.expatreader import ExpatParser as _ExpatParser
 
@@ -15,6 +16,25 @@
 from django.utils.xmlutils import SimplerXMLGenerator, UnserializableContentError
 
 
+@contextmanager
+def fast_cache_clearing():
+    """Workaround for performance issues in minidom document checks.
+
+    Speeds up repeated DOM operations by skipping unnecessary full traversal
+    of the DOM tree.
+    """
+    module_helper_was_lambda = False
+    if original_fn := getattr(minidom, "_in_document", None):
+        module_helper_was_lambda = original_fn.__name__ == "<lambda>"
+        if not module_helper_was_lambda:
+            minidom._in_document = lambda node: bool(node.ownerDocument)
+    try:
+        yield
+    finally:
+        if original_fn and not module_helper_was_lambda:
+            minidom._in_document = original_fn
+
+
 class Serializer(base.Serializer):
     """Serialize a QuerySet to XML."""
 
@@ -210,7 +230,8 @@ def _make_parser(self):
     def __next__(self):
         for event, node in self.event_stream:
             if event == "START_ELEMENT" and node.nodeName == "object":
-                self.event_stream.expandNode(node)
+                with fast_cache_clearing():
+                    self.event_stream.expandNode(node)
                 return self._handle_object(node)
         raise StopIteration
 
@@ -397,20 +418,26 @@ def _get_model_from_node(self, node, attr):
 
 def getInnerText(node):
     """Get all the inner text of a DOM node (recursively)."""
+    inner_text_list = getInnerTextList(node)
+    return "".join(inner_text_list)
+
+
+def getInnerTextList(node):
+    """Return a list of the inner texts of a DOM node (recursively)."""
     # inspired by
     # https://mail.python.org/pipermail/xml-sig/2005-March/011022.html
-    inner_text = []
+    result = []
     for child in node.childNodes:
         if (
             child.nodeType == child.TEXT_NODE
             or child.nodeType == child.CDATA_SECTION_NODE
         ):
-            inner_text.append(child.data)
+            result.append(child.data)
         elif child.nodeType == child.ELEMENT_NODE:
-            inner_text.extend(getInnerText(child))
+            result.extend(getInnerTextList(child))
         else:
             pass
-    return "".join(inner_text)
+    return result
</diff>
</vulnerability>
```

- 커밋: https://github.com/django/django/commit/50efb718b31333051bc2dcb06911b8fa1358c98c (main)
- 공식 권고: https://github.com/advisories/GHSA-vrcr-9hj9-jcg6

---

## 이 5개를 고른 이유 (variant analysis 관점)

같은 "패턴 계열"이지만 서로 다른 하위 유형을 보여주도록 골랐다:

1. **#1, #2, #3** — 전형적인 "길이 제한 없는 입력 → 캐싱/파싱 hot path" 패턴 (가장 흔함)
2. **#4** — #3과 **완전히 같은 근본 원인**이 같은 코드베이스의 다른 함수(sibling)에 남아있던 케이스. Django 보안팀도 처음엔 놓쳤던 지점. → "이미 고친 패턴이 형제 함수에도 있는지" 찾는 훈련에 가장 좋은 예시.
3. **#5** — 길이 제한이 아니라 **알고리즘 복잡도(O(n²))** 자체가 문제인 다른 하위 유형. "입력 길이 제한"만 찾는 게 아니라 "재귀/누적 연산이 있는 파싱 코드"도 봐야 한다는 걸 보여줌.

## 다음 단계 제안

1. 이 파일의 XML 블록들을 그대로 LLM 프롬프트에 few-shot 예시로 붙여넣기
2. "CVE-2025-64458이 CVE-2025-27556의 sibling 패턴이었던 것처럼, 이 5개 diff와 같은 패턴(공격자 제어 헤더/문자열이 길이 검사 없이 파싱·정규화·재귀 로직으로 들어가는 곳)이 Django 소스코드의 다른 지점에도 남아있는지 찾아라"는 프롬프트로 variant analysis 1라운드 진행
3. 오탐 줄이려면 발표자료에서 강조한 정책 범위 명시도 같이 넣기 (예: "Request headers and URLs must be under 8K bytes" 같은 Django 자체 정책 범위)

## 어떻게 수집했나 (재사용 가능한 절차 메모)

1. `docs.djangoproject.com/en/{version}/releases/security/` 에서 CVE 목록·연도별 요약 확보
2. 각 CVE에 대해 `"GHSA django CVE-XXXX-XXXXX <키워드> fix commit github.com/django/django"` 로 웹서치 → 공식 커밋 해시 확보
3. `https://github.com/django/django/commit/<sha>.patch` 를 WebFetch로 가져오되, 전체 patch를 한번에 요청하면 큰 커밋은 모델이 요약해버리는 문제가 있었음 → **핵심 소스 파일 하나만 지정해서 "그 파일의 diff hunk만 verbatim으로 달라"고 요청하면 원문 그대로 나옴** (테스트 파일/릴리즈노트 txt는 제외 요청)
4. 이 방식으로 5개 CVE 모두 실제 diff 원문 확보 → XML 블록으로 정리
