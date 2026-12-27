<?php require '_fetch.inc.php';
$body = lab_fetch($_GET['url'] ?? '');
echo '<pre>' . htmlspecialchars($body === false ? '가져오기 실패' : $body) . '</pre>';
