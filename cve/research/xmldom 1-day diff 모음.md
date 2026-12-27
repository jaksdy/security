> [!note] variant analysis 결과: 0.9.12에는 같은 패턴이 남아 있지 않음 (negative). 근거는 CVE 세션 핸드오프 2026-11-07.

# xmldom/xmldom — 1-day Diff 모음 (requireWellFormed 검증 공백 계열)

수집일: 2026-11-07
대상: [xmldom/xmldom](https://github.com/xmldom/xmldom) (npm `@xmldom/xmldom`)
스크리닝 근거: `js-html.csv`에서 과거 GHSA 24건 중 최고 건수, 기여자 55명으로 적당히 소규모.

## 패턴 계열 선정 이유

2026-08-21(및 08-17)에 한 유지보수자(karfau)가 **동일한 근본 원인 계열**의 취약점 6건을
한꺼번에 공개/패치했다. 모두 `XMLSerializer.serializeToString(doc, { requireWellFormed: true })`
옵션 하에서 특정 노드 타입의 특정 필드(이름/타겟/퍼블릭ID 등)가 **검증되지 않거나,
검증 로직 자체에 구멍이 있어서** 직렬화 결과에 임의 마크업이 주입되는 패턴이다.

이 6건은 다시 두 하위 패턴으로 나뉜다:

- **A. 정규식 앵커 버그 (`m` 플래그)** — `lib/grammar.js`의 공용 정규식 빌더 `reg()`가
  모든 생성 규칙을 `m`(multiline) 플래그로 컴파일해서, `^...$`로 "전체 문자열 일치"를
  의도한 검증기가 실제로는 "아무 한 줄만 일치해도 통과"로 동작했다. 개행 문자
  (U+000A, U+000D, U+2028, U+2029)만 있으면 뒤에 어떤 마크업이든 그대로 직렬화됐다.
  → GHSA-jxjr-3g7g-3944, GHSA-vr34-hp96-76pp, GHSA-3px3-54cx-rmw9 (+ 부수적으로
  GHSA-6h8r-xr42-gp59, 파서 측 end-tag 처리)
- **B. 노드 타입별 체크 누락** — `requireWellFormed` 검증이 노드 타입마다 "하나씩 추가되는"
  방식으로 구현되어 있어서, 아직 체크가 추가되지 않은 노드 타입/필드는 그대로 뚫려 있었다.
  → GHSA-27p8-2357-5qqv (DocumentType.name), GHSA-6gmq-8vp8-gcm6 (EntityReference.nodeName),
  GHSA-c7q8-3ch8-vqpv (ProcessingInstruction.target)

**B 패턴이 variant analysis 관점에서 특히 중요하다.** "노드 타입별로 하나씩 구멍을 막아온"
이력 자체가, 아직 안 막힌 노드 타입/필드가 현재 HEAD에도 남아있을 수 있다는 강한 신호다.
실제로 현재 HEAD(`lib/dom.js` serializeToString)를 확인한 결과:

```js
//case ENTITY_NODE:
//case NOTATION_NODE:
default:
    buf.push('??', n.nodeName);
    return null;
```

`ENTITY_NODE`/`NOTATION_NODE`의 `nodeName`은 `requireWellFormed`가 켜져 있어도 전혀 검증되지
않고 `'??' + n.nodeName`로 그대로 직렬화된다. 다만 이 두 노드 타입은 공개 API로 생성할 방법이
없어 보이므로(생성자 `createEntity`/`createNotation`이 export되어 있지 않음), 다음 라운드에서
**(1) 이 두 노드가 정말 사용자 입력으로 도달 불가능한지 재확인**하고, **(2) `Attr`/`Text`/
`CDATASection`/`Comment` 쪽에 아직 다루지 않은 하위 케이스(예: 네임스페이스 선언 속성,
혼합 개행 조합, 서로게이트 페어 등)가 남아있는지**를 집중적으로 봐야 한다.

---

<vulnerability>
<title>requireWellFormed element/attribute name validation is bypassable via an embedded line terminator</title>
<description>
GHSA-jxjr-3g7g-3944 / CVE-2026-83617 (High, CVSS v4 8.7, CWE-91 XML Injection + CWE-625 Permissive Regular Expression)
영향 버전: `@xmldom/xmldom` >= 0.9.0, <= 0.9.11 / 패치: ~0.9.12

**원인**: `lib/grammar.js`의 `reg()` 헬퍼가 모든 정규식을 `UNICODE_SUPPORT ? 'mu' : 'm'` 플래그로
컴파일한다. `QName_exact` 같은 "전체 문자열이 QName 생산규칙과 일치해야 함"을 의도한 `^...$`
정규식이 `m` 플래그 때문에 각 줄 단위로 앵커링된다. 따라서 이름의 첫 줄만 유효한 QName이면
`.test()`를 통과하고, 개행 이후의 내용(임의 마크업 포함)은 검증을 거치지 않은 채 직렬화기가
그대로 출력에 써버린다.

**수정 전**: `reg()`가 `'mu'`(유니코드 지원 시) 또는 `'m'`(미지원 시) 플래그를 사용 — `^`/`$`가
줄 경계에서 매치.

**수정 후**: `reg()`가 `'u'` 또는 `''`(빈 플래그) 사용 — `^`/`$`가 문자열 경계에서만 매치하도록
변경. 이 한 줄 수정으로 `QName_exact`, `Name_exact`, `NCName_exact`, `PubidLiteral_match`,
`SystemLiteral_match` 등 `reg()`로 만들어진 모든 앵커 정규식이 한꺼번에 올바르게 동작하게 됨
(아래 GHSA-vr34-hp96-76pp, GHSA-3px3-54cx-rmw9도 같은 커밋으로 해결).
</description>
<diff>
commit 7b2ec67e1750daadd0bb06c92e875e726544a362
fix: prevent multiline-anchor bypass of name/id validation by dropping the reg() m flag
(GHSA-jxjr-3g7g-3944, GHSA-vr34-hp96-76pp, GHSA-3px3-54cx-rmw9, GHSA-6h8r-xr42-gp59)

diff --git a/lib/grammar.js b/lib/grammar.js
index f26f6f3..01bf0a3 100644
--- a/lib/grammar.js
+++ b/lib/grammar.js
@@ -77,11 +77,11 @@ function reg(args) {
 					throw new Error('use regg instead of reg to wrap expressions with `|`!');
 				}
 				return isStr ? part : part.source;
 			})
 			.join(''),
-		UNICODE_SUPPORT ? 'mu' : 'm'
+		UNICODE_SUPPORT ? 'u' : ''
 	);
 }
</diff>
</vulnerability>
<reference>https://github.com/xmldom/xmldom/security/advisories/GHSA-jxjr-3g7g-3944 · commit https://github.com/xmldom/xmldom/commit/7b2ec67e1750daadd0bb06c92e875e726544a362</reference>

---

<vulnerability>
<title>requireWellFormed DocType publicId/systemId validation is bypassable via an embedded line terminator</title>
<description>
GHSA-vr34-hp96-76pp / CVE-2026-83618 (High, CVSS v4 8.7, CWE-91 + CWE-625)
영향 버전: `@xmldom/xmldom` >= 0.9.10, <= 0.9.11 / 패치: ~0.9.12

위와 완전히 같은 근본 원인(`reg()`의 `m` 플래그)이 `DocumentType.publicId`/`systemId` 검증에도
그대로 적용되는 사례. `PubidLiteral_match`/`SystemLiteral_match`도 `reg()`로 만들어진 앵커
정규식이라, 첫 줄만 유효한 리터럴이면 통과하고 개행 이후 임의 마크업(`<!ENTITY ...>` 선언 등)이
`<!DOCTYPE ...>` 선언 안에 그대로 주입된다. 이 우회는 과거 GHSA-f6ww-3ggp-fr8h에서 추가했던
DocType injection 방어를 무력화시키는 회귀이기도 했다 — "한 번 고친 취약점 클래스가 같은 근본
원인(공용 정규식 빌더)에 의해 다시 뚫리는" 전형적인 사례.
</description>
<diff>
(수정 커밋은 위 GHSA-jxjr-3g7g-3944와 동일한 7b2ec67e1750daadd0bb06c92e875e726544a362.
lib/grammar.js의 reg() 플래그 수정 한 줄이 PubidLiteral_match/SystemLiteral_match도 함께 고침.
diff 본문은 위 블록 참고.)
</diff>
</vulnerability>
<reference>https://github.com/xmldom/xmldom/security/advisories/GHSA-vr34-hp96-76pp · commit https://github.com/xmldom/xmldom/commit/7b2ec67e1750daadd0bb06c92e875e726544a362</reference>

---

<vulnerability>
<title>Creation-time XML Name/QName validation is bypassable via an embedded line terminator (default serialization path injection)</title>
<description>
GHSA-3px3-54cx-rmw9 (No known CVE at time of collection) (High, CVSS v4 8.7, CWE-91 + CWE-625)
영향 버전: `@xmldom/xmldom` >= 0.9.0, <= 0.9.11 / 패치: ~0.9.12

앞의 두 건은 "직렬화 시점에 `requireWellFormed: true`를 켠 경우"에만 방어되는 opt-in 체크였다.
이 건은 더 심각한데, **생성 시점(creation-time)** 검증 — `createElementNS`, `createAttributeNS`,
`createDocumentType`, `createAttribute` — 도 같은 `reg()` 기반 정규식(`QName_exact` 등)을 쓰기
때문에 동일하게 뚫려 있었다는 점이다. 즉 호출자가 `requireWellFormed` 옵션을 켜지 않은
**기본 직렬화 경로(default serialization path)** 에서도 개행 문자가 포함된 이름을 생성 단계에서
거부하지 못하고 그대로 저장했다가, 직렬화 시 verbatim으로 출력해버려 주입이 가능했다.
"opt-in 방어만 믿고 생성 단계 검증은 안전하다고 가정하면 안 된다"는 교훈을 주는 사례.
</description>
<diff>
(수정 커밋 동일: 7b2ec67e1750daadd0bb06c92e875e726544a362, lib/grammar.js reg() 플래그 수정.
createElementNS/createAttributeNS/createDocumentType/createAttribute는 모두 내부적으로
QName_exact/Name_exact를 호출하므로 같은 한 줄 수정으로 구제됨.)
</diff>
</vulnerability>
<reference>https://github.com/xmldom/xmldom/security/advisories/GHSA-3px3-54cx-rmw9 · commit https://github.com/xmldom/xmldom/commit/7b2ec67e1750daadd0bb06c92e875e726544a362</reference>

---

<vulnerability>
<title>DocType `name` Injection Bypasses requireWellFormed (missing per-field check)</title>
<description>
GHSA-27p8-2357-5qqv (No known CVE; GHSA-f6ww-3ggp-fr8h / CVE-2026-41674의 후속·연관 이슈로 교차 참조됨)
영향 버전: `@xmldom/xmldom` >= 0.7.0 <= 0.8.14, >= 0.9.0 <= 0.9.11 / unscoped `xmldom` <= 0.6.0(패치 없음)
패치: ~0.8.15, ~0.9.12 (스코프 패키지만)

**원인**: `m` 플래그 버그와는 별개로, `requireWellFormed` 직렬화 경로가 `DocumentType`의
`publicId`/`systemId`/`internalSubset`은 검증하면서 **`name` 필드는 아예 검증 목록에서
빠져 있었다**. `name`은 쓰기 가능한(writable) 프로퍼티라서, 공격자가 생성 후 직접
`docType.name = '...'`으로 덮어써서 생성 시점 체크도 우회할 수 있었다. `>` 나 공백이 포함된
이름을 넣으면 `<!DOCTYPE ...>` 선언이 조기 종료되고 그 뒤 문자열이 형제 마크업으로 해석된다
(XHTML 출력 시 스크립트 주입까지 이어질 수 있다고 권고문에 명시).

**수정**: `serializeToString`의 `DOCUMENT_TYPE_NODE` 분기에서, 기존 publicId/systemId 체크보다
먼저 `g.Name_exact.test(n.name)`로 `name`을 검증하고, 실패 시 `InvalidStateError`를 던지도록
추가. (opt-in: 여전히 `requireWellFormed`를 켰을 때만 동작하고, 생성 시점 검증은 추가되지 않음 —
"opt-in 체크라도 각 필드마다 빠짐없이 커버되어야 한다"는 B 패턴의 전형.)
</description>
<diff>
commit 57aec90ac57b4408ae7c5d1746bf2a693b5ed90e
fix: prevent XML injection via unsafe DocumentType name serialization (GHSA-27p8-2357-5qqv)

diff --git a/lib/dom.js b/lib/dom.js
index 614fb63..c7b28a7 100644
--- a/lib/dom.js
+++ b/lib/dom.js
@@ -2844,6 +2844,12 @@ _extends(CDATASection, Text);
 /**
  * @class DocumentType
  * @augments Node
+ * @property {string} name
+ * The doctype name, stored verbatim. Declared `readonly` by the WHATWG DOM spec; xmldom does
+ * not enforce this constraint — direct property writes succeed and the written value is
+ * serialized verbatim. When serialized with `requireWellFormed: true`, the serializer
+ * validates the value against the XML `Name` production and throws `InvalidStateError` if it
+ * does not match.
  * @property {string} publicId
  * The external subset public identifier, stored verbatim (including surrounding quotes).
  * Declared `readonly` by the WHATWG DOM spec; xmldom does not enforce this constraint —
@@ -3276,6 +3283,12 @@ function serializeToString(node, buf, visibleNamespaces, opts) {
 						var pubid = n.publicId;
 						var sysid = n.systemId;
 						if (requireWellFormed) {
+							if (!g.Name_exact.test(n.name)) {
+								throw new DOMException(
+									'The doctype name "' + n.name + '" is not a valid XML Name',
+									DOMExceptionName.InvalidStateError
+								);
+							}
 							if (pubid && !g.PubidLiteral_match.test(pubid)) {
 								throw new DOMException('DocumentType publicId is not a valid PubidLiteral', DOMExceptionName.InvalidStateError);
 							}
</diff>
</vulnerability>
<reference>https://github.com/xmldom/xmldom/security/advisories/GHSA-27p8-2357-5qqv · commit https://github.com/xmldom/xmldom/commit/57aec90ac57b4408ae7c5d1746bf2a693b5ed90e</reference>

---

<vulnerability>
<title>XML fragment injection via invalid EntityReference.nodeName during requireWellFormed serialization</title>
<description>
GHSA-6gmq-8vp8-gcm6 / CVE-2026-83610 (Moderate, CVSS v4 6.3, CWE-116 Improper Encoding/Escaping of Output)
영향 버전: `@xmldom/xmldom` >= 0.7.0 <= 0.8.14, >= 0.9.0 <= 0.9.11 / unscoped `xmldom` <= 0.6.0(패치 없음)
패치: ~0.8.15, ~0.9.12

**원인 (두 갈래)**: 
1. `Document.createEntityReference(name)`는 이름을 `g.Name.test(name)`(앵커 안 된 버전,
   `^`/`$` 없이 부분 일치만 확인하는 느슨한 정규식)로만 검사해서, "유효한 prefix + 임의의
   쓰레기 문자열" 형태의 이름이 생성 단계를 통과했다.
2. 직렬화기는 `EntityReference` 노드를 `buf.push('&', n.nodeName, ';')`로 그냥 `&name;`
   형태로 꽂아 넣을 뿐, `requireWellFormed`가 켜져 있어도 `nodeName`을 전혀 재검증하지
   않았다. 이름에 `;`, `<`, 공백 같은 문자가 있으면 `&...;` 구조를 깨고 나와서 재파싱 시
   실제 `<injected/>` 엘리먼트가 생기는 것을 PoC로 증명함.

실무 영향은 제한적(파서가 일반 XML 입력으로부터 `EntityReference` 노드를 만들지 않고,
엘리먼트 자식으로 붙이면 `HierarchyRequestError`가 남) — 신뢰할 수 없는 입력으로
`createEntityReference()`를 직접 호출해서 직렬화하는 애플리케이션에만 해당.

**수정 (두 갈래, non-breaking)**:
1. `createEntityReference`의 체크를 `g.Name_exact`(앵커됨)로 교체 — 생성 시점에 기본으로
   막힘.
2. 직렬화기의 `ENTITY_REFERENCE_NODE` 분기에 `requireWellFormed && !g.Name_exact.test(n.nodeName)`
   체크를 추가 — 생성 후 `nodeName`이 변조되는 경우까지 방어 (생성 시점 체크만으로는 막을 수
   없는 공격면이라는 점이 중요한 포인트: "입력 검증은 생성 시점 한 곳이 아니라 출력 시점에도
   다시 해야 한다"는 defense-in-depth 교훈).
</description>
<diff>
commit 4664386e4f4d99d17b416a151dbe8323e245284b
fix: prevent XML injection via unsafe EntityReference name (GHSA-6gmq-8vp8-gcm6)

diff --git a/lib/dom.js b/lib/dom.js
index 3d6097d..967409d 100644
--- a/lib/dom.js
+++ b/lib/dom.js
@@ -2456,19 +2456,29 @@ Document.prototype = {
 	 * The current implementation does not fill the `childNodes` with those of the corresponding
 	 * `Entity`
 	 *
+	 * The `name` is validated against the XML `Name` production at creation time; an invalid name
+	 * throws `InvalidCharacterError`. When the resulting node is serialized with
+	 * `requireWellFormed: true`, the serializer re-validates `nodeName` against the XML `Name`
+	 * production and throws `InvalidStateError` if a later `nodeName` mutation made it invalid;
+	 * without that option the name is emitted verbatim.
+	 *
 	 * @deprecated
 	 * In DOM Level 4.
 	 * @param {string} name
 	 * @returns {EntityReference}
 	 * @throws {DOMException}
-	 * With code `INVALID_CHARACTER_ERR` when `name` is not valid.
+	 * With code `INVALID_CHARACTER_ERR` when `name` is not a valid XML `Name`.
 	 */
 	createEntityReference: function (name) {
-		if (!g.Name.test(name)) {
+		if (!g.Name_exact.test(name)) {
 			throw new DOMException(DOMException.INVALID_CHARACTER_ERR, 'not a valid xml name "' + name + '"');
 		}
 		if (this.type === 'html') {
@@ -3335,6 +3361,12 @@ function serializeToString(node, buf, visibleNamespaces, opts) {
 						buf.push('<?', n.target, ' ', n.data, '?>');
 						return null;
 					case ENTITY_REFERENCE_NODE:
+						if (requireWellFormed && !g.Name_exact.test(n.nodeName)) {
+							throw new DOMException(
+								'The entity reference name "' + n.nodeName + '" is not a valid XML Name',
+								DOMExceptionName.InvalidStateError
+							);
+						}
 						buf.push('&', n.nodeName, ';');
 						return null;
</diff>
</vulnerability>
<reference>https://github.com/xmldom/xmldom/security/advisories/GHSA-6gmq-8vp8-gcm6 · commit https://github.com/xmldom/xmldom/commit/4664386e4f4d99d17b416a151dbe8323e245284b</reference>

---

<vulnerability>
<title>XML injection via unsafe processing instruction target serialization</title>
<description>
GHSA-c7q8-3ch8-vqpv (No known CVE at time of collection)
영향: xmldom (버전 범위는 다른 2026-08-17 커밋 묶음과 동일한 >=0.7.0<=0.8.14, >=0.9.0<=0.9.11로 추정)

**원인**: `ProcessingInstruction` 직렬화 시 기존 체크는 `n.target.indexOf(':') !== -1 ||
n.target.toLowerCase() === 'xml'` 두 가지만 거부했다. 이는 콜론과 "xml" 예약어만 막을 뿐,
`>`, `?`, 공백처럼 `<?...?>` 경계를 깨고 나올 수 있는 문자는 전혀 걸러내지 못했다 — "일부만
막고 전체 생산규칙(production)으로 검증하지 않은" 전형적인 불완전 블랙리스트 사례.

**수정**: 블랙리스트 방식(`:` 체크)을 화이트리스트 방식(`g.NCName_exact.test(n.target)`,
새로 export된 정확 생산규칙)으로 교체 — "콜론 없는 완전한 XML NCName인가"를 통째로
검증하도록 변경. `xml` 예약어 체크는 유지.
</description>
<diff>
commit 1cde3e31a07c41c87cfd368d6946aa477f16b4f9
fix: prevent XML injection via unsafe processing instruction target serialization (GHSA-c7q8-3ch8-vqpv)

diff --git a/lib/dom.js b/lib/dom.js
index c7b28a7..3d6097d 100644
--- a/lib/dom.js
+++ b/lib/dom.js
@@ -3314,10 +3315,13 @@ function serializeToString(node, buf, visibleNamespaces, opts) {
 						buf.push('>');
 						return null;
 					case PROCESSING_INSTRUCTION_NODE:
 						if (requireWellFormed) {
-							if (n.target.indexOf(':') !== -1 || n.target.toLowerCase() === 'xml') {
-								throw new DOMException('The ProcessingInstruction target is not well-formed', DOMExceptionName.InvalidStateError);
+							if (!g.NCName_exact.test(n.target) || n.target.toLowerCase() === 'xml') {
+								throw new DOMException(
+									'The processing instruction target "' + n.target + '" is not a valid XML NCName or is reserved',
+									DOMExceptionName.InvalidStateError
+								);
 							}
 							if (g.InvalidChar.test(n.data)) {
 								throw new DOMException(
 									'The ProcessingInstruction data contains characters outside the XML Char production',
</diff>
</vulnerability>
<reference>https://github.com/xmldom/xmldom/security/advisories/GHSA-c7q8-3ch8-vqpv · commit https://github.com/xmldom/xmldom/commit/1cde3e31a07c41c87cfd368d6946aa477f16b4f9</reference>

---

## 이 CVE들을 고른 이유

6건 모두 **같은 날짜(2026-08-17~21)에 같은 작성자(karfau)가 발견·패치한, 같은 근본 범주
("`requireWellFormed` 직렬화 검증의 구멍")** 에 속한다. 일부러 다양한 유형(ReDoS, 메모리
DoS 등)을 섞지 않고 이 범주 하나에 집중한 이유:

1. **A 패턴(정규식 `m` 플래그)** 과 **B 패턴(노드 타입별 체크 누락)** 이라는 뚜렷한 두 개의
   하위 서브패턴으로 나뉘어서, variant analysis 프롬프트에 "이 두 서브패턴 중 하나로 아직
   안 걸린 코드 경로가 있는가"라는 날카로운 질문을 던질 수 있다.
2. B 패턴은 "기능이 노드 타입마다 점진적으로 추가되는 방식"이라는 구조적 특징이 있어서,
   미래/현재에도 똑같은 실수가 반복될 가능성이 매우 높은 유형이다 (방금 확인한
   `ENTITY_NODE`/`NOTATION_NODE`의 미검증 `nodeName`이 그 증거).
3. 전부 같은 파일(`lib/dom.js`의 `serializeToString`, `lib/grammar.js`의 `reg()`)에
   몰려 있어서, 다음 단계에서 그 파일 하나만 집중적으로 읽으면 된다 — 범위가 좁고 명확하다.

## 다음 단계 제안 (variant analysis 프롬프트 예시)

> 아래는 xmldom/xmldom 프로젝트에서 실제로 패치된 6건의 `requireWellFormed` 직렬화 검증
> 공백 취약점이다 (diff 첨부). 공통 패턴은 두 가지다:
> (A) `reg()`로 만든 정규식이 전체 문자열이 아니라 일부(한 줄)만 매치해서 생기는 우회,
> (B) 특정 노드 타입/필드에 대한 `requireWellFormed` 체크 자체가 아직 추가되지 않아서
> 생기는 누락.
> 현재 HEAD의 `lib/dom.js`, `lib/grammar.js`, `lib/dom-parser.js`를 다시 읽고,
> 1) A/B 패턴에 해당하는 코드 경로가 아직 남아있는지(특히 `Attr.value`, `Text.data`의
>    엣지케이스, 네임스페이스 선언 속성 `xmlns:*` 이름 검증, 서로게이트 페어/비정상
>    유니코드 조합),
> 2) `ENTITY_NODE`/`NOTATION_NODE`가 정말 사용자 입력으로 생성 불가능한지,
> 3) HTML 파싱 모드(`isHTML`)에서는 이 체크들이 아예 다른 경로를 타는지
> 를 확인해서, 아직 패치되지 않은 변형이 있다면 구체적인 PoC와 함께 보고해줘.

실행 여부는 사용자 판단에 맡김 — 바로 variant analysis(코드 분석 단계)로 들어갈지,
오늘은 여기까지 할지 결정 필요.
