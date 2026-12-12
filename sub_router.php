<?php
// Публичный сервер подписок: отдаёт только /sub/<токен>
$D = getenv('XS_HOME');
$p = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (preg_match('#^/sub/([A-Za-z0-9]{24})$#', $p, $m)) {
    $f = "$D/sub/{$m[1]}.json";
    if (!is_file($f)) { http_response_code(404); exit; }
    $j = json_decode(file_get_contents($f), true);
    header('Content-Type: text/plain; charset=utf-8');
    header('Subscription-Userinfo: upload=0; download=0; total=0; expire=' . (int)$j['expire']);
    header('Profile-Update-Interval: 6');
    header('Profile-Title: base64:' . base64_encode($j['title']));
    echo base64_encode(implode("\n", $j['links']));
    exit;
}
http_response_code(404);
