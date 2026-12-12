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
