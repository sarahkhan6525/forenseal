"""Operator console page served by every attestor at /console. Plain HTML, no build step."""

CONSOLE_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Forenseal · Attestor console</title>
<style>
:root{--bg:#0b0f14;--panel:#121820;--panel2:#18202a;--line:#253040;--ink:#d8e0ea;--strong:#f3f6fa;--muted:#8b98a8;
--amber:#f5b52e;--seal:#2fd39a;--alert:#ff6b6b;--info:#5fb0ff;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
html[data-theme=light]{--bg:#eef1f5;--panel:#fff;--panel2:#f5f7fa;--line:#d9dfe7;--ink:#2a3442;--strong:#0d1520;
--muted:#667487;--amber:#8f5d00;--seal:#0d8f63;--alert:#c43a3a;--info:#1f6fc4}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 var(--sans)}
body{background-image:radial-gradient(var(--line) 1px,transparent 1px);background-size:22px 22px}
.wrap{max-width:1100px;margin:0 auto;padding:22px 16px 60px}
.tape{height:10px;background:repeating-linear-gradient(135deg,var(--amber) 0 14px,#111 14px 28px);border-radius:6px 6px 0 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:16px}
h1{font-size:22px;margin:4px 0 2px;color:var(--strong)}h2{font-size:13px;letter-spacing:.12em;text-transform:uppercase;margin:0 0 12px;color:var(--strong)}
.eyebrow{font:700 11px var(--mono);letter-spacing:.16em;color:var(--amber);text-transform:uppercase}
.muted{color:var(--muted)}.small{font-size:12px}.mono{font-family:var(--mono)}
.head{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.badge{display:inline-block;padding:2px 8px;border-radius:5px;font:700 11px var(--mono);letter-spacing:.06em;border:1px solid var(--line);white-space:nowrap}
.b-seal{color:var(--seal);border-color:var(--seal)}.b-alert{color:var(--alert);border-color:var(--alert)}.b-amber{color:var(--amber);border-color:var(--amber)}.b-info{color:var(--info);border-color:var(--info)}
.node{width:62px;height:62px;border-radius:50%;border:2px solid var(--seal);display:grid;place-items:center;font:700 18px var(--mono);color:var(--seal);flex:none;box-shadow:0 0 0 6px color-mix(in srgb,var(--seal) 15%,transparent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.stat{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:12px}
.stat b{display:block;font:700 20px var(--mono);color:var(--strong);word-break:break-all}.stat span{font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.req{border:1px solid var(--line);border-left:4px solid var(--amber);border-radius:8px;padding:14px;margin-bottom:12px;background:var(--panel2);animation:in .35s ease}
.req.approved{border-left-color:var(--seal)}.req.sealed{border-left-color:var(--info)}.req.refused{border-left-color:var(--alert)}
.req h3{margin:0 0 6px;font-size:16px;color:var(--strong)}
.kv{display:grid;grid-template-columns:110px 1fr;gap:2px 10px;font-size:13px}.kv dt{color:var(--muted)}.kv dd{margin:0}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button{font:600 14px var(--sans);border-radius:7px;padding:8px 14px;border:1px solid var(--line);background:var(--panel);color:var(--ink);cursor:pointer}
button:hover{border-color:var(--muted)}button.ok{background:var(--seal);border-color:var(--seal);color:#04130d}button.no{color:var(--alert);border-color:var(--alert)}
button.primary{background:var(--amber);border-color:var(--amber);color:#1b1300}
button{min-height:40px;transition:border-color .14s,filter .14s,transform .14s}button:active{transform:translateY(1px)}:focus-visible{outline:2px solid var(--amber);outline-offset:2px}
html[data-theme=light] button.primary{color:#fff}html[data-theme=light] button.ok{color:#fff;background:#0b7552;border-color:#0b7552}
.theme{display:inline-flex;align-items:center;justify-content:center;width:40px;padding:0}.theme svg{width:18px;height:18px}
@media (prefers-reduced-motion: reduce){*{transition:none!important;animation:none!important}}
input{font:14px var(--sans);padding:9px 11px;border-radius:7px;border:1px solid var(--line);background:var(--panel2);color:var(--ink);min-width:0;flex:1}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;font:600 11px var(--sans);letter-spacing:.1em;text-transform:uppercase;color:var(--muted);padding:6px 8px;border-bottom:1px solid var(--line)}
td{padding:8px;border-bottom:1px solid var(--line);vertical-align:top}
.empty{border:1px dashed var(--line);border-radius:8px;padding:22px;text-align:center;color:var(--muted)}
.login{max-width:420px;margin:8vh auto}.err{color:var(--alert);min-height:20px;margin-top:8px}
.pulse{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--seal);margin-right:6px;animation:p 1.6s infinite}
.off{background:var(--alert);animation:none}
.tablewrap{overflow-x:auto}
@keyframes p{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--seal) 60%,transparent)}100%{box-shadow:0 0 0 10px transparent}}
@keyframes in{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
</style>
<script>
// Light / dark: the operator's choice is remembered in this browser; otherwise follow the computer's setting.
(function () {
  let t = null;
  try { t = localStorage.getItem('pqcoc.console.theme') } catch (e) {}
  if (t !== 'light' && t !== 'dark') t = window.matchMedia && matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  document.documentElement.dataset.theme = t;
})();
</script>
</head>
<body>
<div class="wrap" id="app"></div>
<script>
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = (t) => t ? new Date(t).toLocaleString() : '';
let token = null, refusing = null, who = null, timer = null;
const SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
const themeBtn = () => { const light = document.documentElement.dataset.theme === 'light';
  return `<button type="button" class="theme" data-theme-toggle aria-label="${light ? 'Switch to dark theme' : 'Switch to light theme'}" title="${light ? 'Dark theme' : 'Light theme'}">${SUN}</button>` };
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-theme-toggle]');
  if (!b) return;
  const t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('pqcoc.console.theme', t) } catch (err) {}
  b.setAttribute('aria-label', t === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
  b.title = t === 'light' ? 'Dark theme' : 'Light theme';
});
try { token = sessionStorage.getItem('pqcoc.console') } catch (e) {}

async function api(path, opts = {}) {
  const r = await fetch('/console/api' + path, {...opts, headers: {'Content-Type': 'application/json', ...(token ? {Authorization: 'Bearer ' + token} : {})}});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(j.detail || r.statusText); e.status = r.status; throw e; }
  return j;
}

async function showLogin(msg) {
  clearInterval(timer);
  if (!who) { try { who = await api('/whoami') } catch (e) { who = {name: 'Attestor', id: '?'} } }
  $('#app').innerHTML = `<div class="login card" style="padding:0"><div class="tape"></div><div style="padding:22px">
    <div class="head" style="justify-content:space-between"><div class="head"><div class="node">A${esc(who.id)}</div><div><div class="eyebrow">Forenseal · Attestor console</div><h1>${esc(who.name)}</h1>
    <div class="muted small">${esc(who.lab_name || '')}</div></div></div>${themeBtn()}</div>
    <p class="muted">Only this attestor's operator signs in here. You approve or refuse sensitive custody steps for this committee member.</p>
    <form id="lf" class="row"><input id="pw" type="password" placeholder="Operator password" autocomplete="current-password" autofocus>
    <button class="primary">Sign in</button></form><div class="err">${esc(msg || '')}</div></div></div>`;
  $('#lf').onsubmit = async (e) => {
    e.preventDefault();
    try { const r = await api('/login', {method: 'POST', body: JSON.stringify({password: $('#pw').value})});
      token = r.token; try { sessionStorage.setItem('pqcoc.console', token) } catch (e) {} start();
    } catch (err) { showLogin(err.message) }
  };
}

function line(k, v) { return v ? `<dt>${k}</dt><dd>${esc(v)}</dd>` : '' }

function request(p) {
  const s = p.summary || {};
  const st = p.status;
  const badge = st === 'waiting' ? '<span class="badge b-amber">Waiting for you</span>' : st === 'approved' ? '<span class="badge b-seal">You approved</span>' : st === 'sealed' ? '<span class="badge b-info">Sealed by the other operators</span>' : '<span class="badge b-alert">You refused</span>';
  const actions = st !== 'waiting' ? `<div class="muted small">${st === 'refused' && p.reason ? 'Reason: ' + esc(p.reason) + ' · ' : ''}${fmt(p.decided)}</div>`
    : refusing === p.key ? `<form class="row" data-refuse="${esc(p.key)}"><input name="r" placeholder="Reason for refusing (recorded)" required><button class="no">Refuse</button><button type="button" data-cancel>Cancel</button></form>`
    : `<div class="row"><button class="ok" data-approve="${esc(p.key)}">Approve</button><button class="no" data-refusing="${esc(p.key)}">Refuse…</button><span class="muted small">Received ${fmt(p.created)}</span></div>`;
  return `<div class="req ${st}"><div class="row" style="justify-content:space-between"><h3>${esc(s.title)}</h3>${badge}</div>
    <dl class="kv">${line('Item', s.item ? s.item + (s.item_title ? ' · ' + s.item_title : '') : '')}${line('Case', s.case)}${line('From', s.from)}${line('To', s.to)}${line('Purpose', s.purpose)}${line('Change', s.detail)}</dl>
    <div style="margin-top:10px">${actions}</div></div>`;
}

function render(d) {
  const waiting = d.pending.filter((p) => p.status === 'waiting');
  const signer = d.signer || {};
  document.title = (waiting.length ? `(${waiting.length}) ` : '') + 'Forenseal · Attestor A' + d.id;
  const pol = {'court': 'court submissions', 'release': 'releases from the evidence room', 'key-change': 'committee key changes'};
  $('#app').innerHTML = `
  <div class="card" style="padding:0"><div class="tape"></div><div style="padding:18px">
    <div class="head" style="justify-content:space-between">
      <div class="head"><div class="node">A${d.id}</div><div><div class="eyebrow">Forenseal attestor console · ${d.remote ? 'own computer' : 'running on the lab computer'}</div>
      <h1>${esc(d.name)}</h1><div class="muted small">${esc(d.lab_name)} · committee ${d.t} of ${d.n}</div></div></div>
      <div class="row"><span class="badge ${d.coordinator_online ? 'b-seal' : 'b-alert'}"><span class="pulse ${d.coordinator_online ? '' : 'off'}"></span>${d.coordinator_online ? 'Connected to the lab' : 'Lab server unreachable'}</span>
      <button id="out">Sign out</button>${themeBtn()}</div>
    </div></div></div>
  <div class="grid" style="margin-bottom:16px">
    <div class="stat"><b>${esc(d.computer)}</b><span>This computer · ${esc(d.address)}</span></div>
    <div class="stat"><b>${signer.loaded ? 'Share ' + (d.id + 1) + ' of ' + d.n : 'No share'}</b><span>${signer.loaded ? 'Key period ' + signer.period + ' loaded in signer' : 'Signer has no key share'}</span></div>
    <div class="stat"><b class="mono" style="font-size:14px">${d.share_sha256 ? esc(d.share_sha256.slice(0, 16)) + '…' : '—'}</b><span>Share file fingerprint (SHA-256)</span></div>
    <div class="stat"><b>${d.log_size}</b><span>Sealed records in my own log</span></div>
    <div class="stat"><b>${d.items}</b><span>Items I track</span></div>
    <div class="stat"><b>${d.handlers}</b><span>Certified people</span></div>
  </div>
  <div class="card"><div class="row" style="justify-content:space-between"><h2>Waiting for your decision</h2><span class="badge ${waiting.length ? 'b-amber' : ''}">${waiting.length}</span></div>
    <p class="muted small" style="margin-top:-6px">${d.policies.length ? 'This lab requires operator approval for ' + d.policies.map((p) => pol[p] || p).join(', ') + '. Everything else is checked automatically.' : 'Operator approval is switched off; every record is checked automatically.'}
    The committee needs ${d.t} of ${d.n} attestors; each operator decides independently.</p>
    ${d.pending.length ? d.pending.map(request).join('') : '<div class="empty">Nothing is waiting for you.</div>'}
  </div>
  <div class="card"><h2>My decisions</h2><div class="tablewrap"><table><thead><tr><th>When</th><th>Record</th><th>Decision</th><th>By</th></tr></thead><tbody>
    ${d.history.map((h) => `<tr><td class="small muted">${fmt(h.created)}</td><td><b>${esc(h.summary.title)}</b><div class="small muted">${esc([h.summary.item, h.summary.from && h.summary.to ? h.summary.from + ' → ' + h.summary.to : (h.summary.to || h.summary.detail)].filter(Boolean).join(' · '))}</div></td>
      <td><span class="badge ${h.outcome.includes('refused') ? 'b-alert' : 'b-seal'}">${esc(h.outcome)}</span>${h.reason ? '<div class="small muted">' + esc(h.reason) + '</div>' : ''}</td><td class="small">${esc(h.by)}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No decisions yet.</td></tr>'}
  </tbody></table></div></div>
  <p class="muted small">This attestor keeps its own log and its own key share. It approves a record only after checking every custody rule itself; the lab server cannot sign anything without ${d.t} attestors.</p>`;
  $('#out').onclick = async () => { try { await api('/logout', {method: 'POST'}) } catch (e) {} token = null; try { sessionStorage.removeItem('pqcoc.console') } catch (e) {} showLogin() };
  document.querySelectorAll('[data-approve]').forEach((b) => b.onclick = () => decide(b.dataset.approve, true, ''));
  document.querySelectorAll('[data-refusing]').forEach((b) => b.onclick = () => { refusing = b.dataset.refusing; render(d) });
  document.querySelectorAll('[data-cancel]').forEach((b) => b.onclick = () => { refusing = null; render(d) });
  document.querySelectorAll('[data-refuse]').forEach((f) => f.onsubmit = (e) => { e.preventDefault(); decide(f.dataset.refuse, false, f.r.value) });
}

async function decide(key, approve, reason) {
  try { await api('/decide', {method: 'POST', body: JSON.stringify({key, approve, reason})}); refusing = null; refresh() }
  catch (e) { if (e.status === 401) showLogin('Please sign in again.') }
}

async function refresh() {
  if (refusing) return;  // do not wipe a reason being typed
  try { render(await api('/state')) }
  catch (e) { if (e.status === 401) showLogin(); }
}

function start() { refresh(); clearInterval(timer); timer = setInterval(refresh, 2000) }
token ? start() : showLogin();
</script>
</body>
</html>
"""
