<?php require '_fetch.inc.php';
$url = $_GET['url'] ?? '';
// 올바른 방어: 주소를 파싱해서 호스트가 허용 목록에 정확히 있는지 본다 (userinfo 무시)
$p = parse_url($url);
if (($p['scheme'] ?? '') !== 'http' || ($p['host'] ?? '') !== 'lab.local' || isset($p['user'])) {
    exit('<p>허용되지 않은 주소</p>');
}
$body = lab_fetch($url);
echo '<pre>' . htmlspecialchars($body === false ? '가져오기 실패' : $body) . '</pre>';
