# FastAPI/Starlette 1-day Diff 모음 (few-shot 자료) — 2026-08-13

> 대상: FastAPI (`fastapi/fastapi`) + Starlette (`Kludex/starlette`, FastAPI가 HTTP
> 요청/응답/라우팅/파일업로드 처리를 직접 재사용(re-export)하는 핵심 의존성).
> FastAPI 자체 리포지토리에 등록된 CVE가 매우 적어(핵심 프레임워크 코드 대상으로는 사실상
> CVE-2021-32677 하나), 4개를 채우기 위해 Starlette CVE 3개를 포함했다. 근거는 아래
> "이 CVE들을 고른 이유" 섹션 참고.

이 노트는 Django 1-day diff 모음과 같은 방식으로, 새로 만든 `1day-diff-collector` 스킬을
FastAPI 대상으로 가볍게 테스트해본 결과물이다. 스킬 제작 배경은 CVE 프로젝트의
"1day-diff-collector 스킬 제작" 섹션 참고.

관련: CVE 프로젝트, Django 1-day diff 모음

---

<vulnerability>
<title>Cross-Site Request Forgery (CSRF) in FastAPI</title>
<description>
**수정 전:** FastAPI의 요청 핸들러(`fastapi/routing.py`의 `get_request_handler`)는 요청 바디가
존재하기만 하면(`body_bytes`가 truthy) `Content-Type` 헤더를 확인하지 않고 무조건
`await request.json()`으로 JSON 파싱을 시도했다. 그런데 브라우저 CORS 스펙에서 "simple request"로
분류되는 `Content-Type: text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data` 요청은
프리플라이트(OPTIONS) 없이 크로스 오리진에서 곧바로 전송될 수 있다. 공격자는 악성 페이지에서
`Content-Type: text/plain`으로 JSON 형태의 바디를 담아 쿠키 인증 기반 FastAPI 엔드포인트에 요청을
보낼 수 있었고 FastAPI는 Content-Type과 무관하게 이를 JSON으로 파싱해버렸다. 즉 CORS 프리플라이트가
막아주던 "임의 크로스 오리진 상태변경 요청 차단"이라는 보호막이, FastAPI가 Content-Type을 무시하는
바람에 사실상 무력화되어 CSRF로 이어졌다.

**수정 후:** `email.message.Message`를 이용해 `Content-Type` 헤더를 정식으로 파싱하고
main type이 `application`이면서 subtype이 `json`이거나 `+json`으로 끝나는 경우에만 바디를
JSON으로 해석하도록 바꿨다. 그 외 Content-Type(`text/plain` 등)이면 바디를 원본 바이트 그대로
취급해 JSON으로 파싱하지 않는다 — 즉 "simple request"로 위장한 JSON 페이로드가 더 이상
JSON body로 인식되지 않는다.
</description>
<diff>
diff --git a/fastapi/routing.py b/fastapi/routing.py
index ac5e19d99835a..9b51f03cac562 100644
--- a/fastapi/routing.py
+++ b/fastapi/routing.py
@@ -1,4 +1,5 @@
 import asyncio
+import email.message
 import enum
 import inspect
 import json
@@ -36,7 +37,7 @@
 )
 from pydantic import BaseModel
 from pydantic.error_wrappers import ErrorWrapper, ValidationError
-from pydantic.fields import ModelField
+from pydantic.fields import ModelField, Undefined
 from starlette import routing
 from starlette.concurrency import run_in_threadpool
 from starlette.exceptions import HTTPException
@@ -174,14 +175,26 @@ def get_request_handler(
 
     async def app(request: Request) -> Response:
         try:
-            body = None
+            body: Any = None
             if body_field:
                 if is_body_form:
                     body = await request.form()
                 else:
                     body_bytes = await request.body()
                     if body_bytes:
-                        body = await request.json()
+                        json_body: Any = Undefined
+                        content_type_value = request.headers.get("content-type")
+                        if content_type_value:
+                            message = email.message.Message()
+                            message["content-type"] = content_type_value
+                            if message.get_content_maintype() == "application":
+                                subtype = message.get_content_subtype()
+                                if subtype == "json" or subtype.endswith("+json"):
+                                    json_body = await request.json()
+                        if json_body != Undefined:
+                            body = json_body
+                        else:
+                            body = body_bytes
         except json.JSONDecodeError as e:
             raise RequestValidationError([ErrorWrapper(e, ("body", e.pos))], body=e.doc)
         except Exception as e:
</diff>
</vulnerability>

**출처:**
- CVE: CVE-2021-32677
- GHSA: https://github.com/fastapi/fastapi/security/advisories/GHSA-8h2j-cgx8-6xv7
- 패치 커밋: https://github.com/tiangolo/fastapi/commit/fa7e3c9 (PR https://github.com/tiangolo/fastapi/pull/2118, fastapi 0.65.2에서 수정)

---

<vulnerability>
<title>Starlette has Path Traversal vulnerability in StaticFiles</title>
<description>
**수정 전:** `StaticFiles.lookup_path`에서 요청된 파일 경로가 정적 파일 디렉터리 내부에 있는지
검사할 때 `os.path.commonprefix([full_path, directory])`를 사용했다. 그런데 `commonprefix`는
경로를 컴포넌트 단위가 아니라 **문자열 문자 단위**로 비교한다. 예를 들어 정적 디렉터리가
`/app/static`일 때, `/app/static_secret` 같은 형제 디렉터리/파일은 문자열상 `/app/static`이라는
접두사를 공유하므로 `commonprefix(...) == directory` 검사를 그대로 통과해버린다. 즉 이름이
`static`으로 시작하기만 하면 의도하지 않은 형제 경로까지 "디렉터리 내부"로 잘못 판정되어,
공격자가 정적 디렉터리 바깥의 파일(예: 다른 형제 디렉터리에 있는 민감 파일)에 접근할 수 있었다.

**수정 후:** `os.path.commonprefix`를 경로 컴포넌트 단위로 비교하는 `os.path.commonpath`로
교체했다. `commonpath`는 경로를 세그먼트 단위로 취급하므로, 이름이 비슷하지만 실제로는 다른
디렉터리인 경로를 더 이상 "내부 경로"로 오판하지 않는다.
</description>
<diff>
diff --git a/starlette/staticfiles.py b/starlette/staticfiles.py
index 4d075b3ed..4c856063c 100644
--- a/starlette/staticfiles.py
+++ b/starlette/staticfiles.py
@@ -169,7 +169,7 @@ def lookup_path(
             else:
                 full_path = os.path.realpath(joined_path)
             directory = os.path.realpath(directory)
-            if os.path.commonprefix([full_path, directory]) != directory:
+            if os.path.commonpath([full_path, directory]) != directory:
                 # Don't allow misbehaving clients to break out of the static files
                 # directory.
                 continue
</diff>
</vulnerability>

**출처:**
- CVE: CVE-2023-29159
- GHSA: https://github.com/advisories/GHSA-v5gw-mw7f-84px
- 패치 커밋: https://github.com/Kludex/starlette/commit/1797de4 (starlette 0.27.0에서 수정)

---

<vulnerability>
<title>Starlette has possible denial-of-service vector when parsing large files in multipart forms</title>
<description>
**수정 전:** `UploadFile.write()`는 데이터를 디스크로 스풀링(rollover)할지 여부를 판단할 때
`self._in_memory` — 즉 **이미 디스크로 넘어간 상태인지**만 확인했다. 그런데 실제 rollover는
`SpooledTemporaryFile`이 내부적으로, 메모리 임계값(`max_size`)을 넘기는 그 순간의 `write()` 호출
안에서 동기적으로 일어난다. 즉 "이번 write가 임계값을 넘겨서 rollover를 유발하는 바로 그 write
호출" 시점에는 아직 `_in_memory`가 `True`이므로, Starlette는 이 호출을 스레드풀로 보내지 않고
이벤트 루프 스레드에서 직접 실행했다. 결과적으로 대용량 파일을 업로드하면 rollover가 발생하는
그 순간 이벤트 루프가 디스크 I/O로 블로킹되어, 같은 프로세스가 처리하던 다른 모든 연결이 응답
불가 상태가 되는 DoS(서비스 거부)로 이어졌다.

**수정 후:** 실제 write를 실행하기 *전에* 이번에 쓸 데이터 크기(`size_to_add`)를 더했을 때
`max_mem_size`를 넘어 rollover가 일어날지 미리 예측하는 `_will_roll()`을 추가했다. rollover가
예상되면 그 write 호출 자체를 `run_in_threadpool`로 실행해 이벤트 루프를 블로킹하지 않도록
선제적으로 처리한다 — "이미 디스크에 있는지"가 아니라 "이번 write로 디스크로 넘어갈지"를
기준으로 스레드풀 사용 여부를 결정하도록 바뀐 것이 핵심이다.
</description>
<diff>
diff --git a/starlette/datastructures.py b/starlette/datastructures.py
index 70dacd024..38eabec52 100644
--- a/starlette/datastructures.py
+++ b/starlette/datastructures.py
@@ -428,6 +428,10 @@ def __init__(
         self.size = size
         self.headers = headers or Headers()
 
+        # Capture max size from SpooledTemporaryFile if one is provided. This slightly speeds up future checks.
+        # Note 0 means unlimited mirroring SpooledTemporaryFile's __init__
+        self._max_mem_size = getattr(self.file, "_max_size", 0)
+
     @property
     def content_type(self) -> str | None:
         return self.headers.get("content-type", None)
@@ -438,14 +442,24 @@ def _in_memory(self) -> bool:
         rolled_to_disk = getattr(self.file, "_rolled", True)
         return not rolled_to_disk
 
+    def _will_roll(self, size_to_add: int) -> bool:
+        # If we're not in_memory then we will always roll
+        if not self._in_memory:
+            return True
+
+        # Check for SpooledTemporaryFile._max_size
+        future_size = self.file.tell() + size_to_add
+        return bool(future_size > self._max_mem_size) if self._max_mem_size else False
+
     async def write(self, data: bytes) -> None:
+        new_data_len = len(data)
         if self.size is not None:
-            self.size += len(data)
+            self.size += new_data_len
 
-        if self._in_memory:
-            self.file.write(data)
-        else:
+        if self._will_roll(new_data_len):
             await run_in_threadpool(self.file.write, data)
+        else:
+            self.file.write(data)
 
     async def read(self, size: int = -1) -> bytes:
         if self._in_memory:
</diff>
</vulnerability>

**출처:**
- CVE: CVE-2025-54121
- GHSA: https://github.com/advisories/GHSA-2c2j-9gv5-cj73
- 패치 커밋: https://github.com/Kludex/starlette/commit/9f7ec2e (PR https://github.com/Kludex/starlette/pull/2962, starlette 0.47.2에서 수정)

---

<vulnerability>
<title>Starlette has missing Host header validation that poisons request.url.path, bypassing path-based security checks (BadHost)</title>
<description>
**수정 전:** Starlette가 `request.url`을 만들 때, 클라이언트가 보낸 `Host` 헤더 값을 검증 없이
그대로 가져와 `url = f"{scheme}://{host_header}{path}"` 형태로 문자열을 조립한 뒤 `urlsplit`으로
파싱했다. `Host` 헤더는 원래 도메인/포트만 담아야 하지만 이를 강제하지 않았기 때문에 공격자가
`/`, `?`, `#`, `@` 같은 URL 구분자를 `Host` 헤더에 끼워 넣으면 `urlsplit`이 예상과 다르게
스킴/호스트/경로를 나눠 파싱할 수 있었다. 그 결과 `request.url.path`가 실제로 라우팅된 경로와
달라지는("poisoning") 상황이 발생했고 미들웨어나 애플리케이션 코드가 `request.url.path`를
근거로 수행하는 경로 기반 보안 검사(예: 특정 prefix만 허용, 리버스 프록시 신뢰 경계 등)를
우회할 수 있었다 — FastAPI를 포함해 Starlette 위에서 이런 패턴을 쓰는 모든 프레임워크에
영향을 준 인증/인가 우회 취약점이다.

**수정 후:** 안전한 호스트명/IP/포트 문자만 허용하는 정규식(`_HOST_RE`)을 추가하고 `Host` 헤더
값이 이 정규식과 완전히 일치할 때만 URL 조립에 사용하도록 바꿨다. 일치하지 않으면(즉 헤더가
변조되었을 가능성이 있으면) 헤더 대신 ASGI `scope`의 `server` 튜플(신뢰 가능한 값)로 폴백한다.
</description>
<diff>
diff --git a/starlette/datastructures.py b/starlette/datastructures.py
index 615874c9c..9e58e9a48 100644
--- a/starlette/datastructures.py
+++ b/starlette/datastructures.py
@@ -1,14 +1,9 @@
 from __future__ import annotations
 
+import re
 from collections.abc import ItemsView, Iterable, Iterator, KeysView, Mapping, MutableMapping, Sequence, ValuesView
 from shlex import shlex
-from typing import (
-    Any,
-    BinaryIO,
-    NamedTuple,
-    TypeVar,
-    cast,
-)
+from typing import Any, BinaryIO, NamedTuple, TypeVar, cast
 from urllib.parse import SplitResult, parse_qsl, urlencode, urlsplit
 
 from starlette.concurrency import run_in_threadpool
@@ -26,6 +21,9 @@ class Address(NamedTuple):
 # that is, you can't do `Mapping[str, Animal]()["fido"] = Dog()`
 _CovariantValueType = TypeVar("_CovariantValueType", covariant=True)
 
+# Rejects Host header chars (/, ?, #, @, ...) that would let urlsplit produce a path differing from scope["path"].
+_HOST_RE = re.compile(r"^([a-z0-9.-]+|\[[a-f0-9]*:[a-f0-9.:]+\])(?::[0-9]+)?$", re.IGNORECASE)
+
 
 class URL:
     def __init__(
@@ -48,7 +46,7 @@ def __init__(
                     host_header = value.decode("latin-1")
                     break
 
-            if host_header is not None:
+            if host_header is not None and _HOST_RE.fullmatch(host_header):
                 url = f"{scheme}://{host_header}{path}"
             elif server is None:
                 url = path
</diff>
</vulnerability>

**출처:**
- CVE: CVE-2026-48710
- GHSA: https://github.com/Kludex/starlette/security/advisories/GHSA-86qp-5c8j-p5mr
- 패치 커밋: https://github.com/Kludex/starlette/commit/764dab0 (PR https://github.com/Kludex/starlette/pull/3279, starlette 1.0.1에서 수정)
- 공개 리포트: https://ostif.org/disclosing-the-badhost-vulnerability-in-starlette/ , https://badhost.org/

---

## 이 CVE들을 고른 이유

FastAPI 자체 리포지토리(`fastapi/fastapi`)에 등록된, 프레임워크 핵심 코드에 대한 CVE는 사실상
CVE-2021-32677(CSRF) 하나뿐이었다. ("FastAPI Admin", "FastAPI Guard", "FastAPI Users",
"FastAPI SSO" 같은 이름의 GHSA도 나왔지만 이들은 FastAPI를 이름에 포함한 별개의 서드파티
패키지이지 `fastapi/fastapi` 코어가 아니어서 제외.) 3~4개를 채우기 위해 Starlette
(`Kludex/starlette`, 옛 `encode/starlette`)의 CVE 3개를 함께 넣었는데, FastAPI는 `Request`/
`Response`/라우팅/`StaticFiles`/`UploadFile`/미들웨어 등 HTTP 처리의 상당 부분을 자체 구현하지
않고 Starlette를 그대로 재노출하기 때문에 Starlette의 취약점은 코드 변경 없이 그대로 모든
FastAPI 앱에 전달된다 — "FastAPI 프로젝트의 취약점"으로 봐도 무리가 없다고 판단.

유형은 일부러 다양하게 섞었다(CSRF / Path Traversal / DoS / Host-header 기반 인증 우회) — FastAPI는
Django처럼 특정 취약점 "패밀리"가 반복적으로 나타나는 프로젝트는 아니어서 "이 생태계에서 실수가
나올 수 있는 지점의 폭"을 보여주는 쪽이 더 유용하다고 판단.

## 다음 단계 제안 (variant analysis 프롬프트 예시)

이 4개 블록을 few-shot으로 붙인 뒤, 다음과 같은 프롬프트로 이어갈 수 있다:

```
아래는 FastAPI/Starlette에서 과거 실제로 발생했던 CVE 패치 diff 4개다. 각각 "수정 전에 어떤
잘못된 가정을 하고 있었는지"를 먼저 파악해라. 그런 다음 <대상 프로젝트/버전>의 소스코드에서
같은 잘못된 가정이 아직 남아있는 다른 지점(sibling)이 있는지 찾아라. 특히:
- CVE-2021-32677 패턴: Content-Type/미디어 타입을 확인하지 않고 바디를 특정 포맷으로 단정하는
  다른 파싱 경로가 있는가?
- CVE-2023-29159 패턴: 경로/파일명 비교에 문자열 접두사 비교(commonprefix류)를 쓰는 다른 곳이
  있는가?
- CVE-2025-54121 패턴: "이미 상태가 바뀌었는지"가 아니라 "이번 동작으로 상태가 바뀔지"를
  미리 예측했어야 하는데 안 한 다른 동기/블로킹 지점이 있는가?
- CVE-2026-48710 패턴: 신뢰할 수 없는 헤더/입력 값을 검증 없이 URL이나 경로 문자열 조립에
  바로 사용하는 다른 곳이 있는가?
```
