<?php
// 공용: 주소로 요청을 보내 내용을 받아온다 (3초 제한). 실패하면 false
function lab_fetch($url) {
    $ctx = stream_context_create(['http' => ['timeout' => 3, 'ignore_errors' => true]]);
    return @file_get_contents($url, false, $ctx);
}
