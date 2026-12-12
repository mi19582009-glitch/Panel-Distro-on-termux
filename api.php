<?php
// Админ-API (слушает только 127.0.0.1 по умолчанию), доступ по ключу
$D = getenv('XS_HOME'); $PY = getenv('PYB') ?: 'python3';
$key = trim(@file_get_contents("$D/admin_key"));
$k = $_SERVER['HTTP_X_KEY'] ?? ($_GET['k'] ?? '');
header('Content-Type: application/json; charset=utf-8');
if (!$key || !hash_equals($key, $k)) { http_response_code(403); echo '{"error":"key"}'; exit; }
$in = json_decode(file_get_contents('php://input'), true) ?: [];
$a = $_GET['a'] ?? '';
function g(...$args) {
    global $D, $PY;
    $c = 'XS_HOME=' . escapeshellarg($D) . ' ' . escapeshellarg($PY) . ' ' . escapeshellarg("$D/gen.py");
    foreach ($args as $x) $c .= ' ' . escapeshellarg((string)$x);
    return trim((string)shell_exec($c . ' 2>&1'));
}
function xs($cmd) {
    global $D;
    shell_exec('XS_HOME=' . escapeshellarg($D) . ' nohup bash ' . escapeshellarg("$D/xs2.sh") . ' ' . $cmd . ' >/dev/null 2>&1 &');
}
function name($in) {
    $n = $in['name'] ?? '';
    if (!preg_match('/^[A-Za-z0-9_-]{1,32}$/', $n)) { echo json_encode(['error' => 'bad name']); exit; }
    return $n;
}
switch ($a) {
    case 'state': echo g('json'); break;
    case 'add':   $r = g('add', name($in), (int)($in['days'] ?? 30)); xs('reload'); echo json_encode(['out' => $r]); break;
    case 'del':   $r = g('del', name($in)); xs('reload'); echo json_encode(['out' => $r]); break;
    case 'user':  $r = g(!empty($in['on']) ? 'user_on' : 'user_off', name($in)); xs('reload'); echo json_encode(['out' => $r]); break;
    case 'proto': $r = g('proto', name($in), $in['proto'] ?? '', !empty($in['on']) ? '1' : '0'); xs('reload'); echo json_encode(['out' => $r]); break;
    case 'extend':$r = g('extend', name($in), (int)($in['days'] ?? 30)); xs('reload'); echo json_encode(['out' => $r]); break;
    case 'links': echo g('linksjson', name($in)); break;
    case 'setup':
        $h = preg_replace('/[^A-Za-z0-9\.\-:]/', '', $in['host'] ?? ''); $b = (int)($in['base'] ?? 20000);
        if ($b < 1024 || $b > 65000 || !$h) { echo json_encode(['error' => 'bad params']); break; }
        echo json_encode(['out' => g('setup', $h, $b, 'chacha20-ietf-poly1305')]); xs('reload'); break;
    case 'port':
        $b = (int)($in['base'] ?? 0);
        if ($b < 1024 || $b > 65000) { echo json_encode(['error' => 'bad port']); break; }
        echo json_encode(['out' => g('port', $b)]); xs('restart'); break;
    case 'xray':
        $c = $in['act'] ?? '';
        if (in_array($c, ['start', 'stop', 'restart'], true)) { xs($c); echo '{"out":"ok"}'; } else echo '{"error":"bad act"}';
        break;
    default: http_response_code(404); echo '{"error":"unknown"}';
}
