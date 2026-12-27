<?php // SSRF 연습 페이지 목록 (webscanner SF 점검 실측용). 외부에 절대 노출하지 말 것 ?>
<h1>SSRF lab</h1>
<ul>
  <li><a href="fetch.php?url=http://lab.local/img.png">fetch</a> — 받아온 내용을 그대로 보여 줌 (취약)</li>
  <li><a href="preview.php?url=http://lab.local/img.png">preview</a> — 받아오지만 결과는 안 보여 줌 (취약, 블라인드)</li>
  <li><a href="filtered.php?url=http://lab.local/img.png">filtered</a> — 허용 호스트로 "시작"하는지만 봄 (@ 우회로 취약)</li>
  <li><a href="safe.php?url=http://lab.local/img.png">safe</a> — 호스트를 파싱해 허용 목록과 비교 (안전)</li>
</ul>
