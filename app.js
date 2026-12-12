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
