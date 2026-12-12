#!/usr/bin/env bash
# =====================================================================
#  xs3.sh — XS: подписки и конфиги Xray без 3x-ui
#  Только Bash + Python + HTML + CSS + JavaScript (без PHP и без systemd).
#  Termux без root или обычный VPS.
#  VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP.
#
#  bash xs3.sh install [путь-или-URL-к-Xray.zip]
#  bash xs3.sh setup [адрес] [базовый_порт]
#  bash xs3.sh start | stop | restart | status | doctor | menu
#  bash xs3.sh sub [имя]     — ссылка(и) на подписку
#  bash xs3.sh ips           — IP-адреса интерфейсов (wlan0, rmnet0 ...)
# =====================================================================
set -u
D="${XS_HOME:-$HOME/xraysub}"
mkdir -p "$D"/{bin,sub,log,web}
PYB="$(command -v python3 || command -v python || true)"
SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"

write_files() {
cat > "$D/xs.py" <<'PY'
import json, sys, os, uuid, time, base64, secrets, string, urllib.parse, urllib.request, re, hashlib, subprocess, shutil, threading, signal, socket, http.server
D = os.environ.get('XS_HOME') or os.path.expanduser('~/xraysub')
ST = D + '/state.json'; CFG = D + '/config.json'; LOCK = threading.Lock()
PROTOS = ['vless', 'vmess', 'trojan', 'ss', 'socks', 'http']
PNAMES = ['vless', 'vmess', 'trojan', 'http', 'socks', 'sub']

def load():
    return json.load(open(ST)) if os.path.exists(ST) else {'server': {}, 'users': {}}
def save(s):
    json.dump(s, open(ST + '.tmp', 'w'), indent=1, ensure_ascii=False); os.replace(ST + '.tmp', ST)
def rnd(n=12): return ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))
def b64(x): return base64.b64encode(x.encode()).decode()
def b64u(x): return base64.urlsafe_b64encode(x.encode()).decode().rstrip('=')
def q(x): return urllib.parse.quote(x, safe='')
def fdate(ts): return time.strftime('%Y-%m-%d', time.localtime(ts)) if ts else 'unlimited'
def okname(n): return bool(re.fullmatch(r'[A-Za-z0-9_-]{1,32}', n or ''))
def status(u):
    if not u.get('enabled', True): return 'off'
    if u['expires'] and u['expires'] <= time.time(): return 'expired'
    return 'active'

# --------------------------- сеть: IP-адреса ---------------------------
def local_ips():
    out = []; seen = set()
    def add(i, ip):
        if ip and not ip.startswith('127.') and not ip.startswith('169.254.') and ip not in seen:
            seen.add(ip); out.append({'iface': i, 'ip': ip})
    try:
        t = subprocess.run(['ip', '-4', '-o', 'addr', 'show'], capture_output=True, text=True, timeout=5).stdout
        for l in t.splitlines():
            p = l.split()
            if len(p) > 3: add(p[1], p[3].split('/')[0])
    except Exception: pass
    if not out:
        try:
            t = subprocess.run(['ifconfig'], capture_output=True, text=True, timeout=5).stdout; cur = ''
            for l in t.splitlines():
                if l and not l[0].isspace(): cur = l.split(':')[0].split()[0]
                m = re.search(r'inet (?:addr:)?(\d+\.\d+\.\d+\.\d+)', l)
                if m: add(cur, m.group(1))
        except Exception: pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('8.8.8.8', 80)); add('default', s.getsockname()[0]); s.close()
    except Exception: pass
    return out
def public_ip():
    for u in ('https://api.ipify.org', 'https://ifconfig.me/ip'):
        try: return urllib.request.urlopen(u, timeout=4).read().decode().strip()
        except Exception: pass
    return ''

# ------------------------------ Xray ----------------------------------
def xbin():
    p = D + '/bin/xray'
    return p if os.path.isfile(p) else shutil.which('xray')
def xpid():
    try:
        p = int(open(D + '/xray.pid').read()); os.kill(p, 0); return p
    except Exception: return 0
def running(): return bool(xpid())
def xtest():
    b = xbin()
    if not b: return False, 'Xray не найден: bash xs3.sh install'
    if not os.path.exists(CFG): return False, 'Нет config.json: выполните setup'
    try:
        r = subprocess.run([b, 'run', '-test', '-c', CFG], capture_output=True, text=True, timeout=20)
        return r.returncode == 0, (r.stdout + r.stderr).strip()[-600:]
    except Exception as e: return False, str(e)
def xstop():
    p = xpid()
    if p:
        try: os.kill(p, signal.SIGTERM)
        except Exception: pass
    try: os.remove(D + '/xray.pid')
    except Exception: pass
def xstart():
    if running(): return 'уже запущен'
    ok, msg = xtest()
    open(D + '/log/last_error.txt', 'w').write('' if ok else msg)
    if not ok: return 'Ошибка конфига: ' + msg
    p = subprocess.Popen([xbin(), 'run', '-c', CFG], stdout=open(D + '/log/xray.out', 'a'), stderr=subprocess.STDOUT, start_new_session=True)
    open(D + '/xray.pid', 'w').write(str(p.pid)); time.sleep(0.8)
    if p.poll() is not None:
        try: os.remove(D + '/xray.pid')
        except Exception: pass
        return 'Xray завершился сразу: ' + open(D + '/log/xray.out').read()[-400:]
    return 'запущен'
def xreload():
    if running(): xstop(); time.sleep(0.5); return xstart()
    return 'остановлен'

# ----------------------------- конфиг ---------------------------------
def listen_addr(sv):
    if sv.get('bind_only') and any(i['ip'] == sv['host'] for i in local_ips()): return sv['host']
    return '0.0.0.0'

def build(s):
    sv = s['server']; P = sv['ports']; L = listen_addr(sv)
    have_cert = os.path.exists(D + '/cert.pem') and os.path.exists(D + '/key.pem')
    act = {n: u for n, u in s['users'].items() if status(u) == 'active'}
    def on(p): return {n: u for n, u in act.items() if p not in u.get('off', [])}
    ib = [
     {'tag': 'vless', 'listen': L, 'port': P['vless'], 'protocol': 'vless',
      'settings': {'clients': [{'id': u['uuid'], 'email': n} for n, u in on('vless').items()], 'decryption': 'none'},
      'streamSettings': {'network': 'tcp', 'security': 'none'}},
     {'tag': 'vmess', 'listen': L, 'port': P['vmess'], 'protocol': 'vmess',
      'settings': {'clients': [{'id': u['uuid'], 'email': n} for n, u in on('vmess').items()]},
      'streamSettings': {'network': 'tcp', 'security': 'none'}}]
    if have_cert:
        ib.append({'tag': 'trojan', 'listen': L, 'port': P['trojan'], 'protocol': 'trojan',
                   'settings': {'clients': [{'password': u['trojan'], 'email': n} for n, u in on('trojan').items()]},
                   'streamSettings': {'network': 'tcp', 'security': 'tls',
                       'tlsSettings': {'certificates': [{'certificateFile': D + '/cert.pem', 'keyFile': D + '/key.pem'}]}}})
    for n, u in on('ss').items():
        ib.append({'tag': 'ss-' + n, 'listen': L, 'port': u['ss_port'], 'protocol': 'shadowsocks',
                   'settings': {'method': sv['ss_method'], 'password': u['ss_pass'], 'network': 'tcp,udp'}})
    ib.append({'tag': 'http', 'listen': L, 'port': P['http'], 'protocol': 'http',
               'settings': {'accounts': [{'user': u['acc_user'], 'pass': u['acc_pass']} for u in on('http').values()], 'allowTransparent': False}})
    ib.append({'tag': 'socks', 'listen': L, 'port': P['socks'], 'protocol': 'socks',
               'settings': {'auth': 'password', 'accounts': [{'user': u['acc_user'], 'pass': u['acc_pass']} for u in on('socks').values()],
                            'udp': True, 'ip': sv['host'] if L != '0.0.0.0' else '127.0.0.1'}})
    cfg = {'log': {'loglevel': 'warning'}, 'inbounds': ib,
           'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}, {'protocol': 'blackhole', 'tag': 'block'}]}
    txt = json.dumps(cfg, indent=1)
    old = open(CFG).read() if os.path.exists(CFG) else ''
    open(CFG, 'w').write(txt)
    return old != txt

def links(s, n):
    sv = s['server']; P = sv['ports']; h = sv['host']; u = s['users'][n]; off = u.get('off', []); d = fdate(u['expires']); L = []
    if 'vless' not in off: L.append(('VLESS', f"vless://{u['uuid']}@{h}:{P['vless']}?encryption=none&type=tcp&security=none#{q(f'{n}-vless exp {d}')}"))
    if 'vmess' not in off:
        vm = {'v': '2', 'ps': f'{n}-vmess exp {d}', 'add': h, 'port': str(P['vmess']), 'id': u['uuid'], 'aid': '0', 'scy': 'auto', 'net': 'tcp', 'type': 'none', 'host': '', 'path': '', 'tls': ''}
        L.append(('VMess', 'vmess://' + b64(json.dumps(vm))))
    if 'trojan' not in off and os.path.exists(D + '/cert.pem'):
        L.append(('Trojan', f"trojan://{q(u['trojan'])}@{h}:{P['trojan']}?security=tls&sni={h}&allowInsecure=1&type=tcp#{q(f'{n}-trojan exp {d}')}"))
    if 'ss' not in off: L.append(('Shadowsocks', f"ss://{b64u(sv['ss_method'] + ':' + u['ss_pass'])}@{h}:{u['ss_port']}#{q(f'{n}-ss exp {d}')}"))
    if 'socks' not in off: L.append(('SOCKS', f"socks://{b64u(u['acc_user'] + ':' + u['acc_pass'])}@{h}:{P['socks']}#{q(f'{n}-socks exp {d}')}"))
    if 'http' not in off: L.append(('HTTP', f"http://{u['acc_user']}:{u['acc_pass']}@{h}:{P['http']}"))
    return L

def write_subs(s):
    for f in os.listdir(D + '/sub'):
        if f.endswith('.json'): os.remove(D + '/sub/' + f)
    for n, u in s['users'].items():
        st = status(u)
        if st == 'active': lk = [l for k, l in links(s, n) if k != 'HTTP']
        else:
            lk = ['vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&type=tcp&security=none#'
                  + q(('expired ' if st == 'expired' else 'disabled ') + fdate(u['expires']))]
        json.dump({'expire': u['expires'], 'title': 'XS ' + n, 'links': lk}, open(f"{D}/sub/{u['token']}.json", 'w'))

def apply(s):
    save(s); ch = build(s); write_subs(s); return ch
def sub_url(s, u):
    sv = s['server']; h = sv['host']
    if ':' in h and not h.startswith('['): h = '[' + h + ']'
    return f"http://{h}:{sv['ports']['sub']}/sub/{u['token']}"

def mkports(b): return {'vless': b, 'vmess': b + 1, 'trojan': b + 2, 'http': b + 3, 'socks': b + 4, 'sub': b + 9}
def check_ports(d):
    P = {}
    for k in PNAMES:
        try: v = int(d[k])
        except Exception: raise ValueError(f'Порт «{k}» не число')
        if not 1 <= v <= 65535: raise ValueError(f'Порт «{k}» = {v}: допустимо 1–65535 (порты 16-битные, 100000 не существует)')
        P[k] = v
    if len(set(P.values())) < len(P): raise ValueError('Порты протоколов не должны совпадать')
    return P
def assign_ss(s):
    sv = s['server']; used = set(sv['ports'].values()); p = sv['ss_base']
    for u in s['users'].values():
        while p in used: p += 1
        if p > 65535: raise ValueError('Не хватает портов для Shadowsocks: уменьшите ss_base')
        u['ss_port'] = p; used.add(p); p += 1
def free_ss(s):
    sv = s['server']; used = set(sv['ports'].values()) | {u['ss_port'] for u in s['users'].values()}; p = sv['ss_base']
    while p in used: p += 1
    if p > 65535: raise ValueError('Нет свободных портов для Shadowsocks')
    return p
def low_warn(P, ss):
    return ' Внимание: порты ниже 1024 в Termux без root не откроются.' if any(v < 1024 for v in list(P.values()) + [ss]) else ''

# ------------------------------ действия -------------------------------
def do(a, d):
    if a == 'ips': return {'ips': local_ips()}
    if a == 'publicip': return {'ip': public_ip()}
    with LOCK:
        s = load()
        if a in ('setup', 'port'):
            base = int(d.get('base', 0))
            if not 1 <= base <= 65525: raise ValueError('Базовый порт 1–65525')
            host = re.sub(r'[^A-Za-z0-9.\-:]', '', d.get('host', '') or s['server'].get('host', ''))
            if not host: raise ValueError('Нужен адрес сервера')
            sv = s['server'] = {**s['server'], 'host': host, 'ss_method': 'chacha20-ietf-poly1305', 'ports': mkports(base), 'ss_base': base + 10}
            assign_ss(s); apply(s); return 'Сервер сохранён.' + low_warn(sv['ports'], sv['ss_base'])
        if a == 'server':
            host = re.sub(r'[^A-Za-z0-9.\-:]', '', d.get('host', ''))
            if not host: raise ValueError('Выберите или введите IP/домен')
            P = check_ports(d.get('ports', {})); ssb = int(d.get('ss_base', 0))
            if not 1 <= ssb <= 65535: raise ValueError('Порт Shadowsocks: 1–65535')
            sv = s['server'] = {**s['server'], 'host': host, 'ss_method': 'chacha20-ietf-poly1305', 'ports': P, 'ss_base': ssb, 'bind_only': bool(d.get('bind_only'))}
            assign_ss(s); apply(s)
            return 'Сохранено. Все ссылки и подписки пересобраны с адресом ' + host + '. Порт подписок меняется после перезапуска сервера (bash xs3.sh restart).' + low_warn(P, ssb)
        if a == 'add':
            n = d.get('name', ''); days = int(d.get('days', 30))
            if not okname(n): raise ValueError('Имя: латиница, цифры, _ и -')
            if n in s['users']: raise ValueError('Такой пользователь уже есть')
            if not s['server']: raise ValueError('Сначала настройте сервер')
            s['users'][n] = {'uuid': str(uuid.uuid4()), 'trojan': rnd(16), 'ss_pass': rnd(16), 'ss_port': free_ss(s), 'acc_user': n,
                             'acc_pass': rnd(12), 'token': rnd(24), 'enabled': True, 'off': [], 'created': int(time.time()),
                             'expires': int(time.time() + days * 86400) if days > 0 else 0}
            apply(s); u = s['users'][n]
            return f"Создан {n}, действует до {fdate(u['expires'])}\nСсылка на подписку:\n{sub_url(s, u)}"
        n = d.get('name', '')
        if a not in ('state', 'doctor', 'xray') and n not in s['users']: raise ValueError('Нет такого пользователя')
        if a == 'del': s['users'].pop(n); apply(s); return 'Удалён'
        if a == 'user': s['users'][n]['enabled'] = bool(d.get('on')); apply(s); return 'OK'
        if a == 'proto':
            p = d.get('proto')
            if p not in PROTOS: raise ValueError('Неизвестный протокол')
            off = set(s['users'][n].get('off', [])); (off.discard if d.get('on') else off.add)(p)
            s['users'][n]['off'] = sorted(off); apply(s); return 'OK'
        if a == 'extend':
            days = int(d.get('days', 30)); u = s['users'][n]
            u['expires'] = 0 if days == 0 else int(max(time.time(), u['expires'] or 0) + days * 86400); apply(s)
            return 'Действует до ' + fdate(u['expires'])
        if a == 'links':
            u = s['users'][n]
            return {'links': [{'name': k, 'link': l} for k, l in links(s, n)], 'sub': sub_url(s, u), 'status': status(u), 'expires': fdate(u['expires'])}
        if a == 'state':
            out = {'server': s['server'], 'running': running(), 'xray': bool(xbin()), 'error': (open(D + '/log/last_error.txt').read() if os.path.exists(D + '/log/last_error.txt') else ''), 'users': []}
            for k, u in s['users'].items():
                out['users'].append({'name': k, 'status': status(u), 'enabled': u.get('enabled', True), 'expires_text': fdate(u['expires']),
                                     'off': u.get('off', []), 'sub': sub_url(s, u) if s['server'] else ''})
            return out
        if a == 'xray':
            c = d.get('act')
            if c == 'start': return xstart()
            if c == 'stop': xstop(); return 'остановлен'
            if c == 'restart': xstop(); time.sleep(0.5); return xstart()
            raise ValueError('bad act')
        if a == 'doctor': return doctor(s)
    raise ValueError('unknown action')

def doctor(s):
    o = []; b = xbin()
    o.append('Xray: ' + (b or 'НЕ НАЙДЕН (bash xs3.sh install)'))
    if b:
        try: o.append('Версия: ' + subprocess.run([b, 'version'], capture_output=True, text=True, timeout=10).stdout.split('\n')[0])
        except Exception as e: o.append('Xray не запускается: ' + str(e))
    if s['server']:
        sv = s['server']; o.append('Адрес в ссылках: ' + sv['host'] + ('  (слушает только его)' if sv.get('bind_only') else '  (слушает на всех интерфейсах)'))
        o.append('Порты: ' + json.dumps(sv['ports']) + ', SS с ' + str(sv['ss_base']))
        ips = [i['ip'] for i in local_ips()]
        o.append('IP интерфейсов: ' + (', '.join(ips) or 'не определены'))
        if sv['host'] not in ips: o.append('Адрес не принадлежит этому устройству — подключаться можно только если он проброшен сюда (публичный IP/NAT/домен).')
        if sv['host'].startswith(('192.168.', '10.', '172.')): o.append('Это локальный адрес: ссылки работают только в этой сети (Wi-Fi).')
    else: o.append('Сервер не настроен (setup)')
    o.append('Сертификат Trojan: ' + ('есть' if os.path.exists(D + '/cert.pem') else 'НЕТ (Trojan отключён; нужен openssl)'))
    if s['server']:
        ok, msg = xtest(); o.append('Проверка конфига: ' + ('OK' if ok else 'ОШИБКА ' + msg))
    o.append('Xray ' + ('работает' if running() else 'остановлен'))
    return '\n'.join(o)

# -------------------------------- HTTP ---------------------------------
KEY = lambda: open(D + '/admin_key').read().strip()
class Admin(http.server.BaseHTTPRequestHandler):
    def _s(self, code, body, ct='application/json; charset=utf-8'):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        f = {'/': 'index.html', '/index.html': 'index.html', '/style.css': 'style.css', '/app.js': 'app.js'}.get(p)
        if not f: return self._s(404, '{}')
        ct = {'html': 'text/html', 'css': 'text/css', 'js': 'application/javascript'}[f.split('.')[-1]] + '; charset=utf-8'
        self._s(200, open(D + '/web/' + f, 'rb').read(), ct)
    def do_POST(self):
        u = urllib.parse.urlparse(self.path); k = self.headers.get('X-Key', '')
        if not secrets.compare_digest(k, KEY()): return self._s(403, '{"error":"key"}')
        if not u.path.startswith('/api/'): return self._s(404, '{}')
        try:
            d = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))) or '{}')
            r = do(u.path[5:], d)
            self._s(200, json.dumps(r if isinstance(r, dict) else {'out': r}, ensure_ascii=False))
        except Exception as e:
            self._s(200, json.dumps({'error': str(e)}, ensure_ascii=False))
    def log_message(self, *a): pass

class Sub(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        m = re.fullmatch(r'/sub/([A-Za-z0-9]{24})', p)
        f = D + '/sub/' + m.group(1) + '.json' if m else ''
        if not m or not os.path.isfile(f):
            self.send_response(404); self.end_headers(); return
        j = json.load(open(f)); b = base64.b64encode('\n'.join(j['links']).encode())
        self.send_response(200); self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Subscription-Userinfo', 'upload=0; download=0; total=0; expire=%d' % int(j['expire']))
        self.send_header('Profile-Update-Interval', '6'); self.send_header('Profile-Title', 'base64:' + base64.b64encode(j['title'].encode()).decode())
        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass

def serve():
    s = load()
    if not s['server']: sys.exit('Сначала: bash xs3.sh setup')
    bind = os.environ.get('XS_ADMIN_BIND', '127.0.0.1'); ap = int(open(D + '/admin_port').read())
    open(D + '/server.pid', 'w').write(str(os.getpid()))
    for host, port, h in ((bind, ap, Admin), (listen_addr(s['server']), s['server']['ports']['sub'], Sub)):
        srv = http.server.ThreadingHTTPServer((host, port), h); threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(xstart(), flush=True)
    def bye(*a): xstop(); os._exit(0)
    signal.signal(signal.SIGTERM, bye); signal.signal(signal.SIGINT, bye)
    last = hashlib.md5(open(CFG, 'rb').read()).hexdigest(); t = 0
    tick = int(os.environ.get('XS_TICK', '60'))
    while True:
        time.sleep(3); t += 3
        with LOCK:
            if t >= tick: t = 0; apply(load())
            h = hashlib.md5(open(CFG, 'rb').read()).hexdigest()
        if h != last:
            last = h
            if running(): xreload()

def print_subs(only=None):
    s = load()
    if not s['server']: print('Сервер не настроен (setup)'); return
    for n, u in s['users'].items():
        if only and n != only: continue
        print(f"{n}\t{status(u)}\tдо {fdate(u['expires'])}\n  {sub_url(s, u)}")

if __name__ == '__main__':
    c = sys.argv[1] if len(sys.argv) > 1 else ''
    if c == 'serve': serve()
    elif c == 'setup':
        try: print(do('setup', {'host': sys.argv[2], 'base': int(sys.argv[3])}))
        except ValueError as e: sys.exit(str(e))
    elif c == 'add':
        try: print(do('add', {'name': sys.argv[2], 'days': int(sys.argv[3])}))
        except ValueError as e: sys.exit(str(e))
    elif c == 'doctor': print(doctor(load()))
    elif c == 'ips':
        for i in local_ips(): print(f"{i['iface']}\t{i['ip']}")
    elif c == 'publicip': print(public_ip())
    elif c in ('list', 'sub'): print_subs(sys.argv[2] if len(sys.argv) > 2 else None)
    elif c == 'links':
        s = load()
        for k, l in links(s, sys.argv[2]): print(f'[{k}]\n{l}\n')
        print('[Подписка]\n' + sub_url(s, s['users'][sys.argv[2]]))
PY

cat > "$D/web/index.html" <<'HTML'
<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>XS — подписки Xray</title><link rel="stylesheet" href="style.css"></head><body>
<header><b>XS</b> подписки и конфиги Xray <span id="xs" class="badge"></span><span class="sp"></span>
<button onclick="X('start')">Старт</button><button onclick="X('restart')">Рестарт</button><button class="r" onclick="X('stop')">Стоп</button><button onclick="doctor()">Диагностика</button></header>
<div id="err" class="err"></div>
<main>
<section class="wide"><h3>Сервер: IP и порты</h3>
<div class="row"><select id="ipsel" onchange="pickip()"><option value="">— интерфейсы —</option></select>
<button onclick="detect()">Найти IP (wlan0…)</button><button onclick="pub()">Публичный IP</button></div>
<div class="row"><input id="host" placeholder="адрес в ссылках: IP или домен (не localhost)"></div>
<div class="ports" id="ports"></div>
<label><input type="checkbox" id="bo"> слушать только на этом IP (иначе на всех интерфейсах)</label>
<div class="row"><button onclick="saveServer()">Применить и пересобрать ссылки</button></div>
<small id="info">Порты: 1–65535 (больше невозможно — порт 16-битный). Порты ниже 1024 в Termux без root не откроются.</small></section>
<section><h3>Новый пользователь</h3><div class="row"><input id="nn" placeholder="имя (латиница)"><input id="nd" value="30" placeholder="дней, 0 = бессрочно"></div>
<button onclick="add()">Создать подписку и конфиги</button></section>
<section class="wide"><h3>Подписки</h3><div class="tw"><table><thead><tr><th>Имя</th><th>Статус</th><th>До</th><th>Ссылка на подписку</th><th>Протоколы</th><th>Действия</th></tr></thead><tbody id="rows"></tbody></table></div></section>
</main>
<div id="modal" class="modal" onclick="if(event.target===this)this.style.display='none'"><div class="box"><h3 id="mt"></h3><pre id="mb"></pre><button onclick="cp($('mb').textContent)">Копировать</button><button class="r" onclick="document.getElementById('modal').style.display='none'">Закрыть</button></div></div>
<script src="app.js"></script></body></html>
HTML

cat > "$D/web/style.css" <<'CSS'
*{box-sizing:border-box}body{margin:0;font:14px system-ui,sans-serif;background:#0f141b;color:#dfe6ee}
header{display:flex;gap:8px;align-items:center;padding:10px 14px;background:#1a2330;flex-wrap:wrap}.sp{flex:1}
main{display:grid;gap:12px;padding:12px;grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}.wide{grid-column:1/-1}
section{background:#1a2330;border-radius:10px;padding:12px}h3{margin:0 0 8px;color:#7cc4ff}
input,button,select{background:#0c1117;color:#dfe6ee;border:1px solid #2f4258;border-radius:6px;padding:7px;margin:2px 0}
button{background:#2b6cb8;border:0;cursor:pointer}button.r{background:#b33a3a}button.g{background:#2f8a4f}button.s{padding:4px 7px;font-size:12px}
.row{display:flex;gap:6px;flex-wrap:wrap}.row>*{flex:1;min-width:140px}.badge{padding:2px 8px;border-radius:10px;background:#444;font-size:12px}
.ports{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:6px;margin:6px 0}.ports label{font-size:12px;display:block}.ports input{width:100%}
.badge.ok{background:#2f8a4f}.badge.bad{background:#b33a3a}.badge.warn{background:#a8741a}
.err{background:#5a1f1f;color:#ffd7d7;padding:8px 14px;display:none;white-space:pre-wrap}
.tw{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{padding:6px;border-bottom:1px solid #263447;text-align:left;white-space:nowrap}
input.su{width:230px;font-size:12px}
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
const PORTS = [['vless', 'VLESS'], ['vmess', 'VMess'], ['trojan', 'Trojan'], ['http', 'HTTP'], ['socks', 'SOCKS'], ['sub', 'Подписки'], ['ss_base', 'SS с порта']];
const $ = i => document.getElementById(i);
let filled = false;
async function api(a, d) {
  const r = await fetch('/api/' + a, {method: 'POST', headers: {'X-Key': K}, body: JSON.stringify(d || {})});
  if (r.status === 403) { document.body.innerHTML = '<p style="padding:20px">Нужен ключ: откройте ссылку вида /?k=КЛЮЧ (её печатает bash xs3.sh start)</p>'; throw 0; }
  return r.json();
}
const ST = {active: ['активна', 'ok'], expired: ['истекла', 'warn'], off: ['выключена', 'bad']};
function msg(r) { if (r.error) alert(r.error); else if (r.out) alert(r.out); }
function cp(t) {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(t);
  const a = document.createElement('textarea'); a.value = t; document.body.appendChild(a); a.select();
  try { document.execCommand('copy'); } catch (e) {} a.remove();
}
function copySub(n) { const v = document.getElementById('su_' + n).value; cp(v); alert('Ссылка на подписку скопирована:\n' + v); }
$('ports').innerHTML = PORTS.map(([k, t]) => `<div><label>${t}</label><input type="number" min="1" max="65535" id="p_${k}"></div>`).join('');
async function detect() {
  const r = await api('ips'); const sel = $('ipsel');
  sel.innerHTML = '<option value="">— интерфейсы —</option>' + r.ips.map(i => `<option value="${i.ip}">${i.iface} — ${i.ip}</option>`).join('');
  if (!r.ips.length) alert('IP интерфейсов определить не удалось. Введите адрес вручную.');
  else if (!$('host').value) { $('host').value = r.ips[0].ip; sel.value = r.ips[0].ip; }
}
function pickip() { if ($('ipsel').value) $('host').value = $('ipsel').value; }
async function pub() { const r = await api('publicip'); if (r.ip) $('host').value = r.ip; else alert('Публичный IP получить не удалось (нет интернета?)'); }
async function saveServer() {
  const ports = {}; PORTS.slice(0, 6).forEach(([k]) => ports[k] = +$('p_' + k).value);
  msg(await api('server', {host: $('host').value.trim(), ports, ss_base: +$('p_ss_base').value, bind_only: $('bo').checked}));
  filled = false; load();
}
async function load() {
  const s = await api('state');
  const x = $('xs'); x.textContent = !s.xray ? 'Xray не установлен' : s.running ? 'Xray работает' : 'Xray остановлен'; x.className = 'badge ' + (s.running ? 'ok' : 'bad');
  const e = $('err'); e.style.display = s.error ? 'block' : 'none'; e.textContent = s.error;
  if (!filled) {
    filled = true; const sv = s.server || {};
    if (sv.host) { $('host').value = sv.host; $('bo').checked = !!sv.bind_only; PORTS.slice(0, 6).forEach(([k]) => $('p_' + k).value = sv.ports[k]); $('p_ss_base').value = sv.ss_base; }
    else { const b = 20000; ['vless', 'vmess', 'trojan', 'http', 'socks'].forEach((k, i) => $('p_' + k).value = b + i); $('p_sub').value = b + 9; $('p_ss_base').value = b + 10; }
    detect();
  }
  $('rows').innerHTML = s.users.map(u => {
    const [t, c] = ST[u.status];
    const pr = P.map(p => `<label class="p"><input type="checkbox" ${u.off.includes(p) ? '' : 'checked'} onchange="proto('${u.name}','${p}',this.checked)">${PN[p]}</label>`).join('');
    return `<tr><td><b>${u.name}</b></td><td><span class="badge ${c}">${t}</span></td><td>${u.expires_text}</td>
<td><input class="su" id="su_${u.name}" readonly value="${u.sub}" onclick="this.select()"> <button class="s" onclick="copySub('${u.name}')">Копировать</button></td>
<td>${pr}</td><td>
<button class="s ${u.enabled ? 'r' : 'g'}" onclick="user('${u.name}',${!u.enabled})">${u.enabled ? 'Выключить' : 'Включить'}</button>
<button class="s" onclick="ext('${u.name}')">Продлить</button><button class="s" onclick="links('${u.name}')">Конфиги</button>
<button class="s r" onclick="del('${u.name}')">Удалить</button></td></tr>`;
  }).join('');
}
async function X(a) { msg(await api('xray', {act: a})); setTimeout(load, 1500); }
async function add() { const r = await api('add', {name: $('nn').value, days: +$('nd').value}); msg(r); if (r.out) cp(r.out.split('\n').pop()); $('nn').value = ''; load(); }
async function del(n) { if (confirm('Удалить ' + n + '?')) { await api('del', {name: n}); load(); } }
async function user(n, on) { await api('user', {name: n, on}); load(); }
async function proto(n, p, on) { await api('proto', {name: n, proto: p, on}); load(); }
async function ext(n) { const d = prompt('Продлить на сколько дней? (0 = бессрочно)', '30'); if (d === null) return; msg(await api('extend', {name: n, days: +d})); load(); }
async function doctor() { const r = await api('doctor'); $('mt').textContent = 'Диагностика'; $('mb').textContent = r.out; $('modal').style.display = 'flex'; }
async function links(n) {
  const r = await api('links', {name: n}); if (r.error) return alert(r.error);
  $('mt').textContent = n + ' — ' + r.status + ', до ' + r.expires;
  $('mb').textContent = '[Подписка]\n' + r.sub + '\n\n' + r.links.map(l => '[' + l.name + ']\n' + l.link).join('\n\n');
  $('modal').style.display = 'flex';
}
load(); setInterval(load, 15000);
JS
cp "$SELF" "$D/xs3.sh" 2>/dev/null
[ -f "$D/admin_key" ] || head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24 > "$D/admin_key"
[ -f "$D/admin_port" ] || echo 8787 > "$D/admin_port"
}

# --------------------------- Bash-логика -------------------------------
X(){ XS_HOME="$D" "$PYB" "$D/xs.py" "$@"; }
spid(){ [ -f "$D/server.pid" ] && kill -0 "$(cat "$D/server.pid")" 2>/dev/null && cat "$D/server.pid"; }

do_install() {
  write_files
  if command -v pkg >/dev/null 2>&1; then pkg install -y python curl unzip openssl-tool iproute2 >/dev/null 2>&1 || pkg install -y python curl unzip
  elif command -v apt-get >/dev/null 2>&1; then apt-get install -y python3 curl unzip openssl >/dev/null 2>&1 || sudo apt-get install -y python3 curl unzip openssl; fi
  PYB="$(command -v python3 || command -v python)"; [ -z "$PYB" ] && { echo "Python не установлен"; return 1; }
  src="${1:-${XRAY_ZIP:-}}"
  if [ -z "$src" ]; then
    case "$(uname -m)" in aarch64|arm64) A=arm64-v8a;; armv7l|armv8l) A=arm32-v7a;; x86_64|amd64) A=64;; *) echo "Архитектура $(uname -m) не поддерживается"; return 1;; esac
    OS=linux; [ "$(uname -o 2>/dev/null)" = "Android" ] && OS=android
    for o in $OS linux; do
      u="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-$o-$A.zip"
      echo "Скачиваю $u"; curl -fL --connect-timeout 15 "$u" -o "$D/x.zip" && { src="$D/x.zip"; break; }
    done
  fi
  [ -z "$src" ] && { echo; echo "Не удалось скачать Xray (GitHub может быть недоступен)."
    echo "Скачайте Xray-android-arm64-v8a.zip (или linux-64) другим способом и выполните:"
    echo "  bash xs3.sh install /путь/к/Xray-....zip"; return 1; }
  case "$src" in http*) curl -fL "$src" -o "$D/x.zip" && src="$D/x.zip" || return 1;; esac
  unzip -oq "$src" -d "$D/bin" && chmod +x "$D/bin/xray" && echo "Xray: $("$D/bin/xray" version | head -1)" || { echo "Распаковка не удалась"; return 1; }
  echo "Дальше: bash xs3.sh setup && bash xs3.sh start"
}

pick_host() {
  mapfile -t L < <(X ips); i=0
  echo "IP-адреса этого устройства:"
  for l in "${L[@]}"; do i=$((i+1)); echo "  $i) ${l//$'\t'/  }"; done
  echo "  p) публичный IP (через интернет)"
  read -rp "Выберите номер, p, или введите IP/домен: " c
  if [[ "$c" =~ ^[0-9]+$ ]] && [ "$c" -ge 1 ] && [ "$c" -le "${#L[@]}" ]; then echo "${L[$((c-1))]##*$'\t'}"
  elif [ "$c" = p ]; then X publicip
  else echo "$c"; fi
}

do_setup() {
  [ -f "$D/xs.py" ] || write_files
  h="${1:-}"; b="${2:-}"
  [ -z "$h" ] && h="$(pick_host)"
  [ -z "$h" ] && { echo "Адрес не выбран"; return 1; }
  [ -z "$b" ] && { read -rp "Базовый порт (1-65525) [20000]: " b; b=${b:-20000}; }
  X setup "$h" "$b" || return 1
  if [ ! -f "$D/cert.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$D/key.pem" -out "$D/cert.pem" -days 3650 -subj "/CN=$h" >/dev/null 2>&1 \
      && echo "Сертификат Trojan создан" || echo "openssl нет: Trojan будет отключён (pkg install openssl-tool)"
    X setup "$h" "$b" >/dev/null
  fi
  echo "Отдельные порты и IP можно менять в веб-интерфейсе."
}

do_start() {
  [ -f "$D/xs.py" ] || write_files
  spid >/dev/null && { echo "Уже запущено"; } || {
    nohup env XS_HOME="$D" "$PYB" "$D/xs.py" serve > "$D/log/server.log" 2>&1 &
    command -v termux-wake-lock >/dev/null && termux-wake-lock
    sleep 2; }
  if spid >/dev/null; then
    echo "Админка: http://127.0.0.1:$(cat "$D/admin_port")/?k=$(cat "$D/admin_key")"
    tail -3 "$D/log/server.log"
    echo; echo "Ссылки на подписки:"; X sub
  else echo "Сервер не стартовал:"; cat "$D/log/server.log"; fi
}
do_stop() { p=$(spid) && kill "$p"; sleep 1; pkill -f "$D/bin/xray" 2>/dev/null; rm -f "$D/server.pid" "$D/xray.pid"; echo "Остановлено"; }

menu() {
  while :; do clear; spid >/dev/null && st="работает" || st="остановлен"
  cat <<E
==== XS ($st) ====
1) Установить Xray             6) Диагностика (почему не работает)
2) Настроить IP и порты        7) Список пользователей и ссылки подписок
3) Запустить                   8) Добавить пользователя (покажет ссылку)
4) Остановить                  9) Все конфиги пользователя
5) Перезапустить               0) Выход
Админка: http://127.0.0.1:$(cat "$D/admin_port" 2>/dev/null || echo 8787)/?k=$(cat "$D/admin_key" 2>/dev/null)
E
  read -rp "> " c; case $c in
   1) read -rp "Путь/URL к Xray.zip (Enter — скачать): " z; do_install "$z" ;; 2) do_setup ;; 3) do_start ;; 4) do_stop ;;
   5) do_stop; do_start ;; 6) X doctor ;; 7) X sub ;;
   8) read -rp "Имя: " n; read -rp "Дней (0 — бессрочно): " d; X add "$n" "${d:-30}" ;;
   9) read -rp "Имя: " n; X links "$n" ;; 0) exit 0 ;; esac
  echo; read -rp "Enter..." _; done
}

case "${1:-menu}" in
  install) shift; do_install "${1:-}" ;; setup) shift; do_setup "${1:-}" "${2:-}" ;;
  start) do_start ;; stop) do_stop ;; restart) do_stop; do_start ;;
  status) spid >/dev/null && echo "работает" || echo "остановлен" ;;
  doctor) [ -f "$D/xs.py" ] || write_files; X doctor ;;
  ips) [ -f "$D/xs.py" ] || write_files; X ips ;;
  sub) [ -f "$D/xs.py" ] || write_files; X sub "${2:-}" ;;
  add) [ -f "$D/xs.py" ] || write_files; X add "${2:?имя}" "${3:-30}" ;;
  links) X links "${2:?имя}" ;;
  files) write_files ;; menu) [ -f "$D/xs.py" ] || write_files; menu ;;
  *) echo "bash xs3.sh install|setup|start|stop|restart|status|doctor|ips|sub|add|links|menu" ;;
esac
