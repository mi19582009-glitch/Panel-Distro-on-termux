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
