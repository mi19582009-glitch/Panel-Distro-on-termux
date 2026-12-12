#!/usr/bin/env bash
# =====================================================================
#  xs2.sh — XS: подписки и конфиги Xray без 3x-ui (веб-интерфейс)
#  Bash + Python + PHP + HTML + CSS + JavaScript, один файл.
#  Termux без root / VPS, без systemd.
#  Протоколы: VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP
#  Запуск:  bash xs2.sh install | setup | start | stop | restart | status | menu
# =====================================================================
set -u
D="${XS_HOME:-$HOME/xraysub}"
mkdir -p "$D"/{bin,sub,log,web}
PYB="$(command -v python3 || command -v python)"
SELF="$(readlink -f "$0")"

write_files() {
# ---------------------------- Python -----------------------------------
cat > "$D/gen.py" <<'PY'
import json, sys, os, uuid, time, base64, secrets, string, urllib.parse, re, hashlib
D = os.environ['XS_HOME']; ST = D + '/state.json'
PROTOS = ['vless', 'vmess', 'trojan', 'ss', 'socks', 'http']
def load():
    return json.load(open(ST)) if os.path.exists(ST) else {'server': {}, 'users': {}}
def save(s): json.dump(s, open(ST, 'w'), indent=1, ensure_ascii=False)
def rnd(n=12): return ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))
def b64(x): return base64.b64encode(x.encode()).decode()
def b64u(x): return base64.urlsafe_b64encode(x.encode()).decode().rstrip('=')
def q(x): return urllib.parse.quote(x, safe='')
def fdate(ts): return time.strftime('%Y-%m-%d', time.localtime(ts)) if ts else 'unlimited'
def status(u):
    if not u.get('enabled', True): return 'off'
    if u['expires'] and u['expires'] <= time.time(): return 'expired'
    return 'active'
def okname(n): return bool(re.fullmatch(r'[A-Za-z0-9_-]{1,32}', n))
def running():
    try: os.kill(int(open(D + '/xray.pid').read()), 0); return True
    except Exception: return False

def build(s):
    sv = s['server']; P = sv['ports']
    act = {n: u for n, u in s['users'].items() if status(u) == 'active'}
    def on(p): return {n: u for n, u in act.items() if p not in u.get('off', [])}
    ib = []
    ib.append({'tag': 'vless', 'listen': '0.0.0.0', 'port': P['vless'], 'protocol': 'vless',
               'settings': {'clients': [{'id': u['uuid'], 'email': n} for n, u in on('vless').items()], 'decryption': 'none'},
               'streamSettings': {'network': 'tcp', 'security': 'none'}})
    ib.append({'tag': 'vmess', 'listen': '0.0.0.0', 'port': P['vmess'], 'protocol': 'vmess',
               'settings': {'clients': [{'id': u['uuid'], 'email': n} for n, u in on('vmess').items()]},
               'streamSettings': {'network': 'tcp', 'security': 'none'}})
    ib.append({'tag': 'trojan', 'listen': '0.0.0.0', 'port': P['trojan'], 'protocol': 'trojan',
               'settings': {'clients': [{'password': u['trojan'], 'email': n} for n, u in on('trojan').items()]},
               'streamSettings': {'network': 'tcp', 'security': 'tls',
                                  'tlsSettings': {'certificates': [{'certificateFile': D + '/cert.pem', 'keyFile': D + '/key.pem'}]}}})
    for n, u in on('ss').items():
        ib.append({'tag': 'ss-' + n, 'listen': '0.0.0.0', 'port': u['ss_port'], 'protocol': 'shadowsocks',
                   'settings': {'method': sv['ss_method'], 'password': u['ss_pass'], 'network': 'tcp,udp'}})
    ib.append({'tag': 'http', 'listen': '0.0.0.0', 'port': P['http'], 'protocol': 'http',
               'settings': {'accounts': [{'user': u['acc_user'], 'pass': u['acc_pass']} for u in on('http').values()], 'allowTransparent': False}})
    ib.append({'tag': 'socks', 'listen': '0.0.0.0', 'port': P['socks'], 'protocol': 'socks',
               'settings': {'auth': 'password', 'accounts': [{'user': u['acc_user'], 'pass': u['acc_pass']} for u in on('socks').values()],
                            'udp': True, 'ip': sv['host']}})
    cfg = {'log': {'loglevel': 'warning', 'error': D + '/log/xray.log'}, 'inbounds': ib,
           'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}, {'protocol': 'blackhole', 'tag': 'block'}]}
    txt = json.dumps(cfg, indent=1)
    old = open(D + '/config.json').read() if os.path.exists(D + '/config.json') else ''
    open(D + '/config.json', 'w').write(txt)
    return old != txt

def links(s, n):
    sv = s['server']; P = sv['ports']; h = sv['host']; u = s['users'][n]; off = u.get('off', []); d = fdate(u['expires'])
    L = []
    if 'vless' not in off:
        L.append(('VLESS', f"vless://{u['uuid']}@{h}:{P['vless']}?encryption=none&type=tcp&security=none#{q(f'{n}-vless exp {d}')}"))
    if 'vmess' not in off:
        vm = {'v': '2', 'ps': f'{n}-vmess exp {d}', 'add': h, 'port': str(P['vmess']), 'id': u['uuid'], 'aid': '0', 'scy': 'auto',
              'net': 'tcp', 'type': 'none', 'host': '', 'path': '', 'tls': ''}
        L.append(('VMess', 'vmess://' + b64(json.dumps(vm))))
    if 'trojan' not in off:
        L.append(('Trojan', f"trojan://{q(u['trojan'])}@{h}:{P['trojan']}?security=tls&sni={h}&allowInsecure=1&type=tcp#{q(f'{n}-trojan exp {d}')}"))
    if 'ss' not in off:
        L.append(('Shadowsocks', f"ss://{b64u(sv['ss_method'] + ':' + u['ss_pass'])}@{h}:{u['ss_port']}#{q(f'{n}-ss exp {d}')}"))
    if 'socks' not in off:
        L.append(('SOCKS', f"socks://{b64u(u['acc_user'] + ':' + u['acc_pass'])}@{h}:{P['socks']}#{q(f'{n}-socks exp {d}')}"))
    if 'http' not in off:
        L.append(('HTTP', f"http://{u['acc_user']}:{u['acc_pass']}@{h}:{P['http']}"))
    return L

def write_subs(s):
    for f in os.listdir(D + '/sub'):
        if f.endswith('.json'): os.remove(D + '/sub/' + f)
    for n, u in s['users'].items():
        st = status(u)
        if st == 'active':
            lk = [l for k, l in links(s, n) if k != 'HTTP']
        else:
            word = 'expired' if st == 'expired' else 'disabled'
            lk = ['vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&type=tcp&security=none#' + q(f'{word} {fdate(u["expires"])}')]
        json.dump({'expire': u['expires'], 'title': 'XS ' + n, 'links': lk}, open(f"{D}/sub/{u['token']}.json", 'w'))

def apply(s): save(s); ch = build(s); write_subs(s); return ch
def sub_url(s, u): return f"http://{s['server']['host']}:{s['server']['sub_port']}/sub/{u['token']}"

def ports(base):
    return {'vless': base, 'vmess': base + 1, 'trojan': base + 2, 'http': base + 3, 'socks': base + 4}

cmd = sys.argv[1]; s = load()
if cmd == 'setup':
    host, base, ssm = sys.argv[2], int(sys.argv[3]), sys.argv[4]
    s['server'] = {'host': host, 'ss_method': ssm, 'sub_port': base + 9, 'ports': ports(base)}
    for i, u in enumerate(s['users'].values()): u['ss_port'] = base + 10 + i
    s['server']['ss_next'] = base + 10 + len(s['users'])
    apply(s); print('OK')
elif cmd == 'port':
    base = int(sys.argv[2]); sv = s['server']; sv['ports'] = ports(base); sv['sub_port'] = base + 9
    for i, u in enumerate(s['users'].values()): u['ss_port'] = base + 10 + i
    sv['ss_next'] = base + 10 + len(s['users']); apply(s); print('OK')
elif cmd == 'add':
    n, days = sys.argv[2], int(sys.argv[3])
    if not okname(n): sys.exit('Имя: латиница, цифры, _ и -')
    if n in s['users']: sys.exit('Такой пользователь уже есть')
    if not s['server']: sys.exit('Сначала setup')
    sv = s['server']
    s['users'][n] = {'uuid': str(uuid.uuid4()), 'trojan': rnd(16), 'ss_pass': rnd(16), 'ss_port': sv['ss_next'], 'acc_user': n,
                     'acc_pass': rnd(12), 'token': rnd(24), 'enabled': True, 'off': [], 'created': int(time.time()),
                     'expires': int(time.time() + days * 86400) if days > 0 else 0}
    sv['ss_next'] += 1; apply(s); print('Создан', n, fdate(s['users'][n]['expires']))
elif cmd == 'del':
    s['users'].pop(sys.argv[2], None); apply(s); print('Удалён')
elif cmd in ('user_on', 'user_off'):
    s['users'][sys.argv[2]]['enabled'] = (cmd == 'user_on'); apply(s); print('OK')
elif cmd == 'proto':
    n, p, on = sys.argv[2], sys.argv[3], sys.argv[4] == '1'
    if p not in PROTOS: sys.exit('Неизвестный протокол')
    off = set(s['users'][n].get('off', []))
    (off.discard if on else off.add)(p); s['users'][n]['off'] = sorted(off); apply(s); print('OK')
elif cmd == 'extend':
    n, days = sys.argv[2], int(sys.argv[3]); u = s['users'][n]
    if days == 0: u['expires'] = 0
    else: u['expires'] = int(max(time.time(), u['expires'] or 0) + days * 86400)
    apply(s); print('До', fdate(u['expires']))
elif cmd == 'prune':
    print('CHANGED' if apply(s) else 'SAME')
elif cmd == 'regen': apply(s); print('OK')
elif cmd == 'list':
    for n, u in s['users'].items(): print(f"{n}\t{status(u)}\t{fdate(u['expires'])}")
elif cmd == 'links':
    n = sys.argv[2]; u = s['users'][n]
    for k, l in links(s, n): print(f'[{k}]\n{l}\n')
    print('[Подписка]\n' + sub_url(s, u))
elif cmd == 'linksjson':
    n = sys.argv[2]; u = s['users'][n]
    print(json.dumps({'links': [{'name': k, 'link': l} for k, l in links(s, n)], 'sub': sub_url(s, u), 'status': status(u), 'expires': fdate(u['expires'])}, ensure_ascii=False))
elif cmd == 'json':
    out = {'server': s['server'], 'running': running(), 'now': int(time.time()), 'users': []}
    for n, u in s['users'].items():
        out['users'].append({'name': n, 'status': status(u), 'enabled': u.get('enabled', True), 'expires': u['expires'],
                             'expires_text': fdate(u['expires']), 'off': u.get('off', []),
                             'sub': sub_url(s, u) if s['server'] else ''})
    print(json.dumps(out, ensure_ascii=False))
elif cmd == 'subport': print(s['server']['sub_port'])
PY

# ----------------------------- PHP ------------------------------------
cat > "$D/sub_router.php" <<'PHP'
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
PHP

cat > "$D/web/api.php" <<'PHP'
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
PHP

# --------------------------- HTML/CSS/JS --------------------------------
cat > "$D/web/index.html" <<'HTML'
<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>XS — подписки Xray</title><link rel="stylesheet" href="style.css"></head><body>
<header><b>XS</b> — подписки и конфиги Xray <span id="xs" class="badge"></span>
<span class="sp"></span><button onclick="X('start')">Старт</button><button onclick="X('restart')">Рестарт</button><button class="r" onclick="X('stop')">Стоп</button></header>
<main>
<section><h3>Сервер</h3><div class="row"><input id="host" placeholder="адрес (IP/домен)"><input id="base" placeholder="базовый порт" value="20000"></div>
<div class="row"><button onclick="setup()">Применить сервер</button><button onclick="port()">Сменить только порты</button></div>
<small id="info"></small></section>
<section><h3>Новый пользователь</h3><div class="row"><input id="nn" placeholder="имя (латиница)"><input id="nd" value="30" placeholder="дней, 0 = бессрочно"></div>
<button onclick="add()">Создать подписку и конфиги</button></section>
<section class="wide"><h3>Подписки</h3><div class="tw"><table><thead><tr><th>Имя</th><th>Статус</th><th>Действует до</th><th>Протоколы</th><th>Действия</th></tr></thead><tbody id="rows"></tbody></table></div></section>
</main>
<div id="modal" class="modal" onclick="if(event.target===this)this.style.display='none'"><div class="box"><h3 id="mt"></h3><pre id="mb"></pre><button onclick="cp()">Копировать всё</button><button class="r" onclick="document.getElementById('modal').style.display='none'">Закрыть</button></div></div>
<script src="app.js"></script></body></html>
HTML

cat > "$D/web/style.css" <<'CSS'
*{box-sizing:border-box}body{margin:0;font:14px system-ui,sans-serif;background:#0f141b;color:#dfe6ee}
header{display:flex;gap:8px;align-items:center;padding:10px 14px;background:#1a2330;flex-wrap:wrap}.sp{flex:1}
main{display:grid;gap:12px;padding:12px;grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}.wide{grid-column:1/-1}
section{background:#1a2330;border-radius:10px;padding:12px}h3{margin:0 0 8px;color:#7cc4ff}
input,button{background:#0c1117;color:#dfe6ee;border:1px solid #2f4258;border-radius:6px;padding:7px;margin:2px 0}
button{background:#2b6cb8;border:0;cursor:pointer}button.r{background:#b33a3a}button.g{background:#2f8a4f}button.s{padding:4px 7px;font-size:12px}
.row{display:flex;gap:6px}.row>*{flex:1;min-width:0}.badge{padding:2px 8px;border-radius:10px;background:#444;font-size:12px}
.badge.ok{background:#2f8a4f}.badge.bad{background:#b33a3a}.badge.warn{background:#a8741a}
.tw{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{padding:6px;border-bottom:1px solid #263447;text-align:left;white-space:nowrap}
label.p{margin-right:6px;font-size:12px}.modal{display:none;position:fixed;inset:0;background:#000a;align-items:center;justify-content:center}
.modal .box{background:#1a2330;padding:14px;border-radius:10px;max-width:92vw;width:640px}
pre{background:#05080c;padding:8px;border-radius:6px;max-height:55vh;overflow:auto;white-space:pre-wrap;word-break:break-all}
CSS

cat > "$D/web/app.js" <<'JS'
const qs = new URLSearchParams(location.search);
if (qs.get('k')) { localStorage.k = qs.get('k'); history.replaceState(null, '', location.pathname); }
const K = localStorage.k || '';
const P = ['vless', 'vmess', 'trojan', 'ss', 'socks', 'http'];
const PN = {vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', ss: 'SS', socks: 'SOCKS', http: 'HTTP'};
const $ = i => document.getElementById(i);
async function api(a, d) {
  const r = await fetch('api.php?a=' + a, {method: 'POST', headers: {'X-Key': K}, body: JSON.stringify(d || {})});
  if (r.status === 403) { document.body.innerHTML = '<p style="padding:20px">Нужен ключ: откройте ссылку с ?k=КЛЮЧ</p>'; throw 0; }
  return r.json();
}
const ST = {active: ['активна', 'ok'], expired: ['истекла', 'warn'], off: ['выключена', 'bad']};
async function load() {
  const s = await api('state');
  const x = $('xs'); x.textContent = s.running ? 'Xray работает' : 'Xray остановлен'; x.className = 'badge ' + (s.running ? 'ok' : 'bad');
  if (s.server && s.server.host) {
    if (!$('host').value) $('host').value = s.server.host;
    $('base').value = s.server.ports.vless;
    const p = s.server.ports;
    $('info').textContent = `VLESS ${p.vless}, VMess ${p.vmess}, Trojan ${p.trojan}, HTTP ${p.http}, SOCKS ${p.socks}, подписки ${s.server.sub_port}`;
  }
  $('rows').innerHTML = s.users.map(u => {
    const [t, c] = ST[u.status];
    const pr = P.map(p => `<label class="p"><input type="checkbox" ${u.off.includes(p) ? '' : 'checked'} onchange="proto('${u.name}','${p}',this.checked)">${PN[p]}</label>`).join('');
    return `<tr><td><b>${u.name}</b></td><td><span class="badge ${c}">${t}</span></td><td>${u.expires_text}</td><td>${pr}</td><td>
<button class="s ${u.enabled ? 'r' : 'g'}" onclick="user('${u.name}',${!u.enabled})">${u.enabled ? 'Выключить' : 'Включить'}</button>
<button class="s" onclick="ext('${u.name}')">Продлить</button>
<button class="s" onclick="links('${u.name}')">Ссылки</button>
<button class="s r" onclick="del('${u.name}')">Удалить</button></td></tr>`;
  }).join('');
}
async function X(a) { await api('xray', {act: a}); setTimeout(load, 1500); }
async function setup() { const r = await api('setup', {host: $('host').value, base: +$('base').value}); alert(r.out || r.error); load(); }
async function port() { const r = await api('port', {base: +$('base').value}); alert(r.out || r.error); setTimeout(load, 1500); }
async function add() { const r = await api('add', {name: $('nn').value, days: +$('nd').value}); alert(r.out || r.error); $('nn').value = ''; load(); }
async function del(n) { if (confirm('Удалить ' + n + '?')) { await api('del', {name: n}); load(); } }
async function user(n, on) { await api('user', {name: n, on}); setTimeout(load, 500); }
async function proto(n, p, on) { await api('proto', {name: n, proto: p, on}); setTimeout(load, 500); }
async function ext(n) { const d = prompt('Продлить на сколько дней? (0 = бессрочно)', '30'); if (d === null) return; const r = await api('extend', {name: n, days: +d}); alert(r.out || r.error); load(); }
async function links(n) {
  const r = await api('links', {name: n});
  $('mt').textContent = n + ' — ' + r.status + ', до ' + r.expires;
  $('mb').textContent = r.links.map(l => '[' + l.name + ']\n' + l.link).join('\n\n') + '\n\n[Подписка]\n' + r.sub;
  $('modal').style.display = 'flex';
}
function cp() { navigator.clipboard && navigator.clipboard.writeText($('mb').textContent); }
load(); setInterval(load, 15000);
JS
cp "$SELF" "$D/xs2.sh" 2>/dev/null
[ -f "$D/admin_key" ] || head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24 > "$D/admin_key"
[ -f "$D/admin_port" ] || echo 8787 > "$D/admin_port"
}

# --------------------------- Bash-логика --------------------------------
G(){ XS_HOME="$D" "$PYB" "$D/gen.py" "$@"; }
okp(){ [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1024 ] && [ "$1" -le 65000 ]; }
running(){ [ -f "$D/xray.pid" ] && kill -0 "$(cat "$D/xray.pid")" 2>/dev/null; }

do_install() {
  write_files
  if command -v pkg >/dev/null 2>&1; then pkg install -y python php curl unzip openssl-tool >/dev/null 2>&1
  elif command -v apt-get >/dev/null 2>&1; then (apt-get install -y python3 php-cli curl unzip openssl >/dev/null 2>&1 || sudo apt-get install -y python3 php-cli curl unzip openssl); fi
  case "$(uname -m)" in aarch64|arm64) A=arm64-v8a;; armv7l|armv8l) A=arm32-v7a;; x86_64|amd64) A=64;;
    *) echo "Архитектура не поддерживается"; return 1;; esac
  OS=linux; [ "$(uname -o 2>/dev/null)" = "Android" ] && OS=android
  U="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-$OS-$A.zip"
  curl -fL "$U" -o "$D/x.zip" || { U="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-$A.zip"; curl -fL "$U" -o "$D/x.zip" || return 1; }
  unzip -oq "$D/x.zip" -d "$D/bin" && rm -f "$D/x.zip"; chmod +x "$D/bin/xray"
  "$D/bin/xray" version | head -1; php -v | head -1
  echo "Дальше: bash xs2.sh setup && bash xs2.sh start"
}

do_setup() {
  write_files
  ip="$(curl -fsS https://api.ipify.org 2>/dev/null)"
  read -rp "Адрес сервера (IP/домен) [${ip:-введите}]: " h; h=${h:-$ip}
  read -rp "Базовый порт (1024-65000) [20000]: " b; b=${b:-20000}; okp "$b" || { echo "Порт 1024-65000"; return 1; }
  G setup "$h" "$b" chacha20-ietf-poly1305
  [ -f "$D/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$D/key.pem" -out "$D/cert.pem" -days 3650 -subj "/CN=$h" >/dev/null 2>&1 \
    || echo "Нет openssl: положите cert.pem и key.pem в $D"
}

do_start() {
  [ -f "$D/web/api.php" ] || write_files
  [ -f "$D/config.json" ] || { echo "Сначала: bash xs2.sh setup"; return 1; }
  running || { nohup "$D/bin/xray" run -c "$D/config.json" > "$D/log/out.log" 2>&1 & echo $! > "$D/xray.pid"; }
  sp=$(G subport); ap=$(cat "$D/admin_port"); bind="${XS_ADMIN_BIND:-127.0.0.1}"
  pkill -f "php -S .*:$sp " 2>/dev/null; pkill -f "php -S $bind:$ap " 2>/dev/null
  XS_HOME="$D" PYB="$PYB" nohup php -S "0.0.0.0:$sp" "$D/sub_router.php" >"$D/log/sub.log" 2>&1 &
  XS_HOME="$D" PYB="$PYB" nohup php -S "$bind:$ap" -t "$D/web" >"$D/log/admin.log" 2>&1 &
  pkill -f "$D/watch.sh" 2>/dev/null
  printf '#!/usr/bin/env bash\nwhile sleep 300; do XS_HOME="%s" bash "%s" prune >/dev/null 2>&1; done\n' "$D" "$D/xs2.sh" > "$D/watch.sh"
  nohup bash "$D/watch.sh" >/dev/null 2>&1 &
  command -v termux-wake-lock >/dev/null && termux-wake-lock
  sleep 1
  running && echo "Xray запущен" || { echo "Xray не стартовал:"; tail -5 "$D/log/out.log"; }
  echo "Админка: http://$bind:$ap/?k=$(cat "$D/admin_key")"
  echo "Подписки: порт $sp (публичный), админка доступна только на $bind"
}
do_stop() {
  running && kill "$(cat "$D/xray.pid")"; rm -f "$D/xray.pid"
  pkill -f "$D/watch.sh"; pkill -f "php -S .*:$(G subport 2>/dev/null) " 2>/dev/null; pkill -f "php -S .*:$(cat "$D/admin_port") " 2>/dev/null
  echo "Остановлено"
}
do_restart() { do_stop; sleep 1; do_start; }
do_reload() { if running; then kill "$(cat "$D/xray.pid")"; sleep 1; nohup "$D/bin/xray" run -c "$D/config.json" > "$D/log/out.log" 2>&1 & echo $! > "$D/xray.pid"; fi; }
do_prune() { out=$(G prune); [ "$out" = "CHANGED" ] && do_reload; echo "$out"; }

menu() {
  while :; do clear; running && st="работает" || st="остановлен"
  cat <<E
==== XS ($st) ====
1) Установить Xray и PHP     6) Список пользователей
2) Настроить сервер/порты    7) Добавить пользователя
3) Запустить                 8) Показать ссылки
4) Остановить                9) Админка: адрес и ключ
5) Перезапустить             0) Выход
E
  read -rp "> " c; case $c in
   1) do_install ;; 2) do_setup ;; 3) do_start ;; 4) do_stop ;; 5) do_restart ;; 6) G list ;;
   7) read -rp "Имя: " n; read -rp "Дней (0 — бессрочно): " d; G add "$n" "${d:-30}"; do_reload ;;
   8) read -rp "Имя: " n; G links "$n" ;;
   9) echo "http://127.0.0.1:$(cat "$D/admin_port")/?k=$(cat "$D/admin_key")" ;;
   0) exit 0 ;; esac; echo; read -rp "Enter..." _; done
}

case "${1:-menu}" in
  install) do_install ;; setup) do_setup ;; start) do_start ;; stop) do_stop ;; restart) do_restart ;;
  reload) do_reload ;; prune) do_prune ;; status) running && echo "работает" || echo "остановлен" ;;
  files) write_files ;; menu) [ -f "$D/gen.py" ] || write_files; menu ;;
  *) echo "bash xs2.sh install|setup|start|stop|restart|status|menu" ;;
esac
