<?php require '_fetch.inc.php';
$url = $_GET['url'] ?? '';
// 잘못된 방어: 문자열이 허용 호스트로 "시작"하는지만 본다 → http://lab.local@다른호스트/ 로 우회됨
if (strpos($url, 'http://lab.local') !== 0) { exit('<p>허용되지 않은 주소</p>'); }
$body = lab_fetch($url);
echo '<pre>' . htmlspecialchars($body === false ? '가져오기 실패' : $body) . '</pre>';
