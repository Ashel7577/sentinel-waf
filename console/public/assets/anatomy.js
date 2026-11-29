// Attack anatomy: one attack, replayed request by request through the same
// pipeline the live sensor runs (brain enforcement, virtual patch, ownership,
// signatures, the shop, the brain's decision), in an isolated sandbox brain.
// Every number on this page comes from the replay the edge just ran.
import { KB, LAYERS, OWASP25 } from './anatomy-kb.js';
import { EXPLAIN, KILLCHAIN } from './explain.js';

let C;
export function registerAnatomy(VIEWS, ctx) { C = ctx; VIEWS.anatomy = ['Attack anatomy', viewAnatomy]; }

const AN = { attack: 'sqli', mode: 'protect', steps: [], shown: 0, total: 0, state: null, verify: null, learned: 0, running: false, err: '', sel: 0, approved: [] };
const THRESH = [[0.9, 'block', '#f43f5e'], [0.7, 'challenge', '#f59e0b'], [0.4, 'watch', '#38bdf8']];
const SERIES = ['#22d3ee', '#a78bfa', '#f59e0b', '#22c55e', '#fb7185', '#eab308'];
const secs = ms => (ms / 1000).toFixed(1) + ' s';

async function call(body) {
  for (let tries = 0; ; tries++) {
    const r = await fetch('/api/anatomy', { method: 'POST', headers: { 'content-type': 'application/json' }, credentials: 'same-origin', body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (r.status === 429 && tries < 6) { AN.err = j.message || 'Rate limited; waiting…'; C().soon(); await new Promise(res => setTimeout(res, 8000)); AN.err = ''; continue; }
    if (!r.ok) throw new Error(j.message || j.error || 'replay failed (' + r.status + ')');
    return j;
  }
}

// Reveals fetched steps one at a time so the replay reads like a timeline.
let revealTimer = null;
function reveal() {
  if (revealTimer) return;
  revealTimer = setInterval(() => {
    if (AN.shown < AN.steps.length) { AN.shown = Math.min(AN.steps.length, AN.shown + (AN.steps.length - AN.shown > 40 ? 4 : 1)); if (!AN.pinned) AN.sel = AN.shown - 1; C().soon(); }
    else if (!AN.running) { clearInterval(revealTimer); revealTimer = null; C().soon(); }
  }, 45);
}

async function replay() {
  if (AN.running) return;
  Object.assign(AN, { steps: [], shown: 0, total: 0, state: null, verify: null, err: '', sel: 0, pinned: false, approved: [], running: true });
  C().soon();
  try {
    let res = await call({ attack: AN.attack, mode: AN.mode, reset: true, from: 0 });
    for (;;) {
      Object.assign(AN, { total: res.total, state: res.state, learned: res.learned });
      AN.steps.push(...res.steps);
      reveal();
      if (res.next === null) break;
      res = await call({ attack: AN.attack, mode: AN.mode, from: res.next });
    }
  } catch (e) { AN.err = e.message; }
  AN.running = false;
  reveal();
  C().soon();
}

async function verify() {
  if (AN.running || !AN.steps.length) return;
  AN.running = true; AN.err = ''; C().soon();
  try { const res = await call({ attack: AN.attack, mode: AN.mode, verify: true }); AN.verify = res.steps; AN.state = res.state; } catch (e) { AN.err = e.message; }
  AN.running = false; C().soon();
}

async function approve(id) {
  try { const res = await call({ attack: AN.attack, mode: AN.mode, approve: id }); AN.approved.push(...res.approved); AN.state = res.state; AN.verify = null; } catch (e) { AN.err = e.message; }
  C().soon();
}

// ---------- derived numbers ----------
function summary(steps) {
  const by = k => steps.filter(s => s.layer === k).length;
  const acts = steps.flatMap(s => s.actions.map(a => ({ ...a, at: s.at, step: s.i })));
  const firstStop = steps.find(s => s.verdict !== 'allowed');
  const contain = acts.find(a => ['block-ip', 'challenge-fp', 'rate-limit', 'protect-account', 'virtual-patch'].includes(a.kind));
  const t0 = steps.length ? steps[0].at : 0;
  return {
    sent: steps.length, brain: by('brain'), patch: by('virtual-patch'), own: by('ownership'), sigs: by('signatures'),
    reached: steps.filter(s => s.verdict === 'allowed').length, breached: steps.filter(s => s.compromised).length,
    would: steps.filter(s => s.would_block).length, acts, firstStop, contain, t0,
  };
}

function layerPill(s) {
  if (s.layer === 'origin' && s.would_block) return `<span class="pill warn" title="protection OFF">would stop: ${C().esc((LAYERS[s.wouldLayer] || {}).short || s.wouldLayer)}</span>`;
  const L = LAYERS[s.layer] || LAYERS.origin;
  return `<span class="pill" style="background:${L.color}22;border-color:${L.color}66;color:${L.color}">${C().esc(L.short)}</span>`;
}
function outcome(s) {
  const { esc } = C();
  if (s.compromised) return `<span class="v-bad"><b>BREACHED</b> · ${esc(s.compromised)}</span>`;
  if (s.verdict === 'allowed') return `<span class="muted">${s.status} · reached the shop, no effect</span>`;
  return `<span class="v-${s.verdict}">${s.verdict}</span> <span class="faint">${s.status}</span>`;
}

// ---------- widgets ----------
function chain(m) {
  const kb = KB[AN.attack] || {};
  const st = (n, title, body, done, live) => `<div class="stage ${done ? 'done' : ''} ${live ? 'live' : ''}"><div class="n">${n}</div><h4>${title}</h4><p>${body}</p><div class="bar"><i style="width:${done ? 100 : live ? 50 : 0}%"></i></div></div>`;
  const pct = AN.total ? Math.round(100 * AN.shown / AN.total) : 0;
  const first = m.firstStop ? `request #${m.firstStop.i} stopped by ${LAYERS[m.firstStop.layer]?.name.toLowerCase() || m.firstStop.layer}` : AN.mode === 'monitor' ? `${m.would} would have been stopped` : 'nothing stopped yet';
  const resp = m.contain ? `${m.contain.kind} ${m.contain.target} at +${secs(m.contain.at - m.t0)}` : 'no decision yet';
  const patches = (AN.state && AN.state.patches || []);
  const prev = patches.length ? patches.map(p => `${p.id} ${p.active ? 'active' : 'awaits approval'}`).join(', ') : (kb.layers || []).includes('virtual-patch') ? 'patch not derived yet' : 'source-level containment';
  const ver = AN.verify ? `${AN.verify.filter(s => s.compromised).length} of ${AN.verify.length} fresh requests breached` : 'not checked yet';
  return `<div class="stages an-chain">
    ${st('1 · Threat', 'Model', `${esc2(OWASP25[kb.owasp] || 'Automated threat')} · ${(kb.cwe || []).join(', ')}`, true)}
    ${st('2 · Exploit', 'Requests sent', AN.total ? `${AN.shown} of ${AN.total} replayed (${pct}%)` : 'press Replay', AN.total && AN.shown === AN.total && !AN.running, AN.running)}
    ${st('3 · Detect', 'Inline decision', first, Boolean(m.firstStop || m.would))}
    ${st('4 · Respond', 'Autonomous action', resp, Boolean(m.contain))}
    ${st('5 · Prevent', 'Hardening', prev, patches.some(p => p.active) || (Boolean(m.contain) && !(kb.layers || []).includes('virtual-patch')))}
    ${st('6 · Verify', 'Fresh attacker', ver, Boolean(AN.verify && !AN.verify.some(s => s.compromised)))}
  </div>`;
}
const esc2 = s => C().esc(s);

function funnel(m) {
  const rows = [['brain', m.brain], ['virtual-patch', m.patch], ['ownership', m.own], ['signatures', m.sigs], ['origin', m.reached]];
  const max = Math.max(1, m.sent);
  return rows.map(([k, n]) => `<div class="an-frow"><span class="lbl">${esc2(LAYERS[k].name)}</span><span class="track"><i style="width:${(100 * n / max).toFixed(1)}%;background:${LAYERS[k].color}"></i></span><span class="mono n">${n}</span></div>`).join('')
    + `<div class="an-frow"><span class="lbl" style="color:#fb7185">Compromised the shop</span><span class="track"><i style="width:${(100 * m.breached / max).toFixed(1)}%;background:#fb7185"></i></span><span class="mono n" style="color:${m.breached ? '#fb7185' : 'inherit'}">${m.breached}</span></div>`
    + `<p class="faint" style="font-size:11.5px;margin:8px 0 0">Layers run in this order; each request is counted at the first layer that refused it.${AN.mode === 'monitor' ? ' Protection is OFF, so every request reached the shop; the brain still recorded what it would have done.' : ''}</p>`;
}

function confidenceChart(steps) {
  const { esc } = C();
  const series = new Map();
  for (const s of steps) for (const g of s.gauges || []) {
    const k = g.detector + ' · ' + g.target;
    if (!series.has(k)) series.set(k, []);
    series.get(k).push([s.at, g.c]);
  }
  if (!series.size) return `<div class="empty">${steps.length ? 'No behavioural detector accumulated evidence here: the decisions came from signatures, the shop’s own report of a compromise, or a virtual patch (see the decisions below).' : 'No evidence yet.'}</div>`;
  const W = 860, H = 230, L = 40, R = 10, T = 12, B = 24;
  const t0 = steps[0].at, t1 = Math.max(steps[steps.length - 1].at, t0 + 1000);
  const x = at => L + (at - t0) / (t1 - t0) * (W - L - R), y = c => T + (1 - c) * (H - T - B);
  let svg = '';
  for (const [v, name, col] of THRESH) svg += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="${col}" stroke-dasharray="4 4" opacity=".55"/><text x="${W - R - 4}" y="${y(v) - 4}" text-anchor="end" fill="${col}" font-size="10">${name} ${v.toFixed(2)}</text>`;
  for (const v of [0, 0.5, 1]) svg += `<text x="${L - 6}" y="${y(v) + 3}" text-anchor="end" fill="#56647a" font-size="10">${v.toFixed(1)}</text>`;
  const ticks = 6;
  for (let i = 0; i <= ticks; i++) { const at = t0 + (t1 - t0) * i / ticks; svg += `<text x="${x(at)}" y="${H - 6}" text-anchor="middle" fill="#56647a" font-size="10">+${((at - t0) / 1000).toFixed(0)}s</text>`; }
  let li = 0, legend = '';
  for (const [k, pts] of series) {
    const col = SERIES[li++ % SERIES.length];
    const d = pts.map(([at, c], i) => `${i ? 'L' : 'M'}${x(at).toFixed(1)},${y(c).toFixed(1)}`).join('');
    svg += `<path d="${d}" fill="none" stroke="${col}" stroke-width="2"/>` + pts.map(([at, c]) => `<circle cx="${x(at).toFixed(1)}" cy="${y(c).toFixed(1)}" r="2.2" fill="${col}"/>`).join('');
    legend += `<span><i style="background:${col}"></i>${esc(k)}</span>`;
  }
  const acts = steps.flatMap(s => s.actions.map(a => [s.at, a]));
  let row = 0, lastX = -999;
  for (const [at, a] of acts) {
    const xx = x(at);
    row = xx - lastX < 120 ? row + 1 : 0; lastX = xx;
    const col = a.tier === 'P1' ? '#f43f5e' : a.tier === 'P2' ? '#f59e0b' : '#38bdf8';
    svg += `<line x1="${xx}" x2="${xx}" y1="${T}" y2="${H - B}" stroke="${col}" stroke-width="1" opacity=".7"/><text x="${xx + 4}" y="${T + 10 + row * 12}" fill="${col}" font-size="10">${esc(a.kind)}</text>`;
  }
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="height:${H}px">${svg}</svg><div class="legend" style="margin-top:6px">${legend}</div>`;
}

function stepsTable(steps) {
  const { esc } = C();
  const t0 = steps.length ? steps[0].at : 0;
  return steps.map((s, i) => `<tr data-i="${i}" class="${i === AN.sel ? 'sel' : ''}${s.fresh ? ' fresh' : ''}"><td class="mono faint">${s.i}</td><td class="mono faint">+${((s.at - t0) / 1000).toFixed(1)}</td><td class="mono">${esc(s.src)}</td><td class="mono trunc" title="${esc(s.method + ' ' + s.path)}">${esc(s.method)} ${esc(s.path)}</td><td>${layerPill(s)}</td><td style="font-size:12px">${outcome(s)}</td></tr>`).join('');
}

function trace(s) {
  const { esc } = C();
  const kb = KB[AN.attack] || {};
  let h = `<div class="an-dh"><span class="mono faint">request #${s.i}${s.fresh ? ' · fresh source' : ''}</span>${layerPill(s)}<span class="grow"></span>${outcome(s)}</div>`;
  h += `<div class="an-sub">What Sentinel received</div><pre class="an-raw">${esc(s.raw)}</pre>`;
  if (s.layer === 'brain') {
    h += `<div class="an-sub">Decision before inspection</div><div class="an-note brain">${esc(s.reason)}<div class="faint" style="margin-top:4px">${esc(LAYERS.brain.desc)} The request never reached the analysers or the shop.</div></div>`;
  } else if (s.explain) {
    const x = s.explain;
    const pct = Math.min(100, 100 * x.score / Math.max(x.threshold * 2, x.score || 1));
    h += `<div class="an-sub">Signature engine · anomaly score</div>
      <div class="an-meter"><div class="fill" style="width:${pct}%;background:${x.blocked ? 'var(--bad)' : 'var(--good)'}"></div><div class="mark" style="left:${100 * x.threshold / Math.max(x.threshold * 2, x.score || 1)}%"><span>block at ${x.threshold}</span></div></div>
      <div class="faint" style="font-size:11.5px;margin:4px 0 10px">score <b class="mono" style="color:var(--text)">${x.score}</b> from ${x.total} extracted input${x.total === 1 ? '' : 's'} at paranoia level ${x.paranoia}${x.shown_clean ? ` · ${x.shown_clean} clean input${x.shown_clean === 1 ? '' : 's'} shown for contrast` : ''}</div>`;
    h += x.inputs.map(inp => `<div class="an-input ${inp.findings && inp.findings.length ? 'hit' : ''}">
      <div class="hd"><span class="pill mute">${esc(inp.location)}</span>${inp.name ? `<span class="mono">${esc(inp.name)}</span>` : ''}<span class="grow"></span>${inp.analysers.map(a => `<span class="chip">${esc(a)}</span>`).join('')}</div>
      <div class="decode">${inp.steps.map((st, k) => `${k ? '<div class="arrow">↓ ' + esc(st.stage) + '</div>' : ''}<code>${esc(st.value)}</code>`).join('')}</div>
      ${(inp.findings || []).map(f => `<div class="find"><span class="mono">${f.rule_id}</span><span class="pill bad">${esc(f.category)}</span><span class="grow">${esc(f.message)}</span><span class="mono">+${f.score}</span></div>`).join('')}
    </div>`).join('');
    const extra = (s.findings || []).filter(f => f.id === 9900 || f.id === 9301);
    if (extra.length) h += `<div class="an-sub">Brain-derived inline layers</div>` + extra.map(f => `<div class="an-note ${f.id === 9900 ? 'patch' : 'own'}"><b class="mono">${f.id === 9900 ? f.name : 'ownership'}</b> ${esc(f.msg)}</div>`).join('');
  }
  if (s.response) h += `<div class="an-sub">The shop's answer</div><pre class="an-raw resp ${s.compromised ? 'bad' : ''}">${esc(s.response)}</pre>`;
  if (s.compromised) h += `<div class="an-note bad"><b>Compromised.</b> ${esc(s.compromised)}${AN.mode === 'monitor' ? '' : ` <span class="faint">${esc(kb.residual || '')}</span>`}</div>`;
  if (s.actions.length) h += `<div class="an-sub">Brain decision after this request</div>` + s.actions.map(a => actionCard(a, false)).join('');
  if (s.gauges && s.gauges.length) h += `<div class="an-sub">Detector confidence after this request</div>` + s.gauges.map(g => `<div class="an-gauge"><span class="mono">${esc(g.detector)}</span><span class="faint mono">${esc(g.target)}</span><span class="grow"></span><span class="track"><i style="width:${(100 * g.c).toFixed(1)}%;background:${g.c >= g.threshold ? 'var(--bad)' : 'var(--accent)'}"></i><b style="left:${100 * g.threshold}%"></b></span><span class="mono">${g.c.toFixed(3)}</span></div><div class="faint mathline" style="margin:-2px 0 6px 2px">${g.evidence.map(esc).join(' · ')}</div>`).join('');
  return h;
}

function actionCard(a, withApprove) {
  const { esc } = C();
  const done = AN.approved.some(x => x.evidence && x.evidence.join(' ').includes(a.target)) || (AN.state && (AN.state.patches || []).some(p => p.id === a.target && p.active));
  return `<div class="alert ${a.tier}"><div class="h"><span class="pill ${a.tier.toLowerCase()}">${a.tier}</span><b>${esc(a.kind)}</b><span class="mono">${esc(a.target)}</span><span class="grow"></span><span class="mono faint">${a.confidence ? 'confidence ' + a.confidence.toFixed(3) : ''}</span></div>
    <div class="muted" style="font-size:12.5px;margin:4px 0">${esc(a.reason)}</div>${(a.evidence || []).map(x => `<div class="mathline">• ${esc(x)}</div>`).join('')}
    ${withApprove && a.needs_approval && a.kind === 'recommend-patch' ? (done ? '<div style="margin-top:8px"><span class="pill ok">approved in the sandbox</span></div>' : `<div style="margin-top:8px;display:flex;gap:8px;align-items:center"><button class="btn small primary" data-an-approve="${a.id}">Approve patch (sandbox)</button><span class="faint" style="font-size:11.5px">Guardrail: too little benign traffic learned for the brain to act alone</span></div>`) : ''}
    ${withApprove && a.needs_approval && a.kind === 'recommend-block-net' ? '<div class="faint" style="font-size:11.5px;margin-top:6px">Network blocks are approved from SOC alerts in the live lab.</div>' : ''}</div>`;
}

function prevention(m) {
  const { esc } = C();
  const kb = KB[AN.attack] || {};
  const patches = AN.state ? AN.state.patches || [] : [];
  let h = patches.length ? patches.map(p => `<div class="an-patch ${p.active ? 'on' : ''}"><div class="hd"><b class="mono">${esc(p.id)}</b><span class="pill ${p.active ? 'ok' : 'warn'}">${p.active ? 'active for every source' : 'awaiting approval'}</span><span class="grow"></span><span class="faint mono">refused ${p.refused}</span></div>
      <div class="mono" style="margin:6px 0">${esc(p.rule)}</div>
      <div class="faint" style="font-size:12px">Learned from ${p.learned_from} benign requests (longest value ${p.max_len} chars). Trigger: ${esc(p.trigger)}. Expires after 24 h unless renewed.</div></div>`).join('')
    : `<div class="faint" style="font-size:12.5px">${(kb.layers || []).includes('virtual-patch') ? (m.sent ? 'No patch yet: the attacked parameter needs two signature blocks, a reported compromise or an off-site redirect.' : 'Replay the attack to see whether the brain derives a patch.') : 'This attack has no parameter with a learnable shape, so prevention is source-level: the block, challenge or protection the brain decided, which also covers new requests with the same fingerprint.'}</div>`;
  h += `<div class="an-sub" style="margin-top:14px">Fresh attacker check</div><p class="faint" style="font-size:12.5px;margin:0 0 8px">Sends the first four requests again from <span class="mono">192.0.2.250</span>, an address the brain has never seen, so blocking the original source cannot be what stops them.</p>
    <button class="btn small" id="an-verify" ${!AN.steps.length || AN.running ? 'disabled' : ''}>Send them from a new address</button>`;
  if (AN.verify) {
    const bad = AN.verify.filter(s => s.compromised).length;
    h += `<table class="t" style="margin-top:10px"><tbody>${AN.verify.map(s => `<tr><td class="mono trunc" style="max-width:300px">${esc(s.method)} ${esc(s.path)}</td><td>${layerPill(s)}</td><td style="font-size:12px">${outcome(s)}</td></tr>`).join('')}</tbody></table>
      <div class="an-note ${bad ? 'bad' : 'ok'}" style="margin-top:8px">${bad ? `${bad} of ${AN.verify.length} got through and worked${AN.mode === 'monitor' ? ' (protection is OFF)' : ''}.` : `0 of ${AN.verify.length} got through: the defence holds for a source it has never seen.`}</div>`;
  }
  h += `<div class="an-sub" style="margin-top:14px">Residual risk</div><div class="faint" style="font-size:12.5px">${esc(kb.residual || '—')}</div>`;
  return h;
}

// ---------- the view ----------
function viewAnatomy(arg) {
  const { $, esc, ATTACKS, attackById } = C();
  if (arg && attackById(arg) && arg !== AN.attack) Object.assign(AN, { attack: arg, steps: [], shown: 0, total: 0, state: null, verify: null, approved: [] });
  const v = $('#view');
  const groups = [...new Set(ATTACKS.map(a => a.group))];
  v.innerHTML = `
  <div class="banner an-banner" style="background-image:url('/img/lab-code.jpg')">
    <div class="grow"><h2>Attack anatomy: one attack, request by request</h2>
      <p>The attack's real requests are replayed through the same pipeline the live sensor runs, in an isolated sandbox brain that starts from the shop's learned baseline. Pick a request to see exactly how it was decoded, scored and decided, what the shop answered, and how the brain's confidence moved. Nothing here touches the live run.</p></div>
    <div class="an-ctl">
      <select id="an-pick" class="an-select">${groups.map(g => `<optgroup label="${esc(g)}">${ATTACKS.filter(a => a.group === g).map(a => `<option value="${a.id}" ${a.id === AN.attack ? 'selected' : ''}>${esc(a.name)} · ${a.gen().length} req</option>`).join('')}</optgroup>`).join('')}</select>
      <div class="tabs" id="an-mode"><button data-m="protect">Protection ON</button><button data-m="monitor">Protection OFF</button></div>
      <button class="btn primary" id="an-run" style="padding:12px 20px">Replay attack</button>
    </div>
  </div>
  <div id="an-err"></div>
  <div id="an-chain" style="margin-top:14px"></div>
  <div class="grid g2" style="margin-top:14px">
    <div class="panel" id="an-brief"></div>
    <div class="panel" id="an-code"></div>
  </div>
  <div class="grid g6" style="margin-top:14px" id="an-kpis"></div>
  <div class="grid g31" style="margin-top:14px">
    <div class="grid" style="align-content:start">
      <div class="panel"><header><h3>Detector confidence over the attack</h3><div class="grow"></div><span class="hint">noisy-OR over the evidence window · dashed lines are the action thresholds</span></header><div class="pad" id="an-conf"></div></div>
      <div class="panel"><header><h3>Every request, in order</h3><div class="grow"></div><span class="hint" id="an-count"></span></header><div class="scroll" style="max-height:420px"><table class="t an-steps"><thead><tr><th>#</th><th>t</th><th>Source</th><th>Request</th><th>Decided by</th><th>Result</th></tr></thead><tbody id="an-steps"></tbody></table></div></div>
      <div class="grid g2">
        <div class="panel"><header><h3>Defence in depth</h3></header><div class="pad" id="an-funnel"></div></div>
        <div class="panel"><header><h3>Prevention</h3></header><div class="pad" id="an-prev"></div></div>
      </div>
      <div class="panel"><header><h3>Autonomous decisions</h3><div class="grow"></div><span class="hint">every action with the evidence and confidence that produced it</span></header><div class="alerts" style="max-height:none;padding:12px" id="an-acts"></div></div>
    </div>
    <div class="grid" style="align-content:start"><div class="panel an-sticky"><header><h3>Request drill-down</h3><div class="grow"></div><span class="hint">← click any request</span></header><div class="pad" id="an-drill"></div></div></div>
  </div>`;
  const paintMode = () => { for (const b of v.querySelectorAll('[data-m]')) b.classList.toggle('on', b.dataset.m === AN.mode); };
  paintMode();
  $('#an-pick').onchange = e => { location.hash = '#/anatomy/' + e.target.value; };
  $('#an-mode').onclick = e => { const b = e.target.closest('[data-m]'); if (b && !AN.running) { AN.mode = b.dataset.m; paintMode(); Object.assign(AN, { steps: [], shown: 0, total: 0, state: null, verify: null, approved: [] }); C().soon(); } };
  $('#an-run').onclick = replay;
  $('#an-steps').onclick = e => { const tr = e.target.closest('tr[data-i]'); if (tr) { AN.sel = Number(tr.dataset.i); AN.pinned = true; C().soon(); } };
  v.addEventListener('click', e => {
    if (e.target.closest('#an-verify')) verify();
    const ap = e.target.closest('[data-an-approve]');
    if (ap) { ap.disabled = true; approve(Number(ap.dataset.anApprove)); }
  });
  let lastKey = '';
  return {
    update() {
      const a = attackById(AN.attack), kb = KB[AN.attack] || {}, ex = EXPLAIN[AN.attack] || {}, kc = KILLCHAIN[AN.attack] || [];
      const steps = AN.steps.slice(0, AN.shown);
      const key = [AN.attack, AN.mode, AN.shown, AN.running, AN.sel, AN.err, AN.verify ? AN.verify.length : -1, AN.approved.length, (AN.state && AN.state.patches || []).map(p => p.id + p.active).join()].join('|');
      if (key === lastKey) return;
      lastKey = key;
      const m = summary(steps);
      $('#an-err').innerHTML = AN.err ? `<div class="err" style="display:block;margin-top:12px">${esc(AN.err)}</div>` : '';
      $('#an-run').disabled = AN.running;
      $('#an-run').textContent = AN.running ? `Replaying… ${AN.shown}/${AN.total || '…'}` : AN.steps.length ? 'Replay again' : `Replay ${a.gen().length} requests · protection ${AN.mode === 'monitor' ? 'OFF' : 'ON'}`;
      $('#an-chain').innerHTML = chain(m);
      $('#an-brief').innerHTML = `<header><h3>${esc(a.name)}</h3><div class="grow"></div><span class="hint">${esc(a.tool)}</span></header><div class="pad">
        <div style="display:flex;gap:5px;flex-wrap:wrap;margin-bottom:10px">${kb.owasp ? `<span class="pill bad">${esc(OWASP25[kb.owasp])}</span>` : ''}${(kb.cwe || []).map(c => `<span class="pill mute">${esc(c)}</span>`).join('')}${(kb.capec || []).map(c => `<span class="pill mute">${esc(c)}</span>`).join('')}<span class="pill info">ATT&amp;CK ${esc(a.attack)}</span>${a.oat ? `<span class="pill warn">${esc(a.oat)}</span>` : ''}${kc[0] ? `<span class="pill mute">${esc(kc[0])}</span>` : ''}</div>
        <div class="an-kv"><b>Target</b><span class="mono">${esc(a.target)}</span></div>
        <div class="an-kv"><b>How it works</b><span>${esc(ex.how || a.desc)}</span></div>
        <div class="an-kv"><b>If it works</b><span style="color:#fda4af">${esc(ex.impact || '')}</span></div>
        <div class="an-kv"><b>How Sentinel sees it</b><span>${esc(kb.detect || a.expect)}</span></div>
        <div class="an-kv"><b>Layers that apply</b><span>${(kb.layers || []).map(l => `<span class="pill" style="background:${LAYERS[l].color}22;border-color:${LAYERS[l].color}66;color:${LAYERS[l].color}" title="${esc(LAYERS[l].desc)}">${esc(LAYERS[l].name)}</span>`).join(' ')}</span></div>
      </div>`;
      $('#an-code').innerHTML = `<header><h3>The flaw and the fix</h3><div class="grow"></div><span class="hint">the pattern NovaGear imitates</span></header><div class="pad">
        <div class="an-sub" style="margin-top:0">Vulnerable</div><pre class="an-code bad">${esc(kb.vuln || '')}</pre>
        <div class="an-sub">Fixed in the application</div><pre class="an-code ok">${esc(kb.fix || '')}</pre>
        <p class="faint" style="font-size:11.5px;margin:8px 0 0">Sentinel stops exploitation in front of the application; the fix removes the flaw itself. Both are shown because a WAF is a compensating control, not a substitute.</p></div>`;
      const fs = m.firstStop, ct = m.contain;
      $('#an-kpis').innerHTML = `
        <div class="panel kpi"><div class="l">Requests replayed</div><div class="v">${m.sent}</div><div class="s">${AN.total ? `of ${AN.total} · baseline ${AN.learned} benign requests` : 'not started'}</div></div>
        <div class="panel kpi alert"><div class="l">Stopped inline</div><div class="v">${m.sigs + m.patch + m.own}</div><div class="s">${m.sigs} signatures · ${m.patch} patch · ${m.own} ownership</div></div>
        <div class="panel kpi acc"><div class="l">Stopped by brain decisions</div><div class="v">${m.brain}</div><div class="s">dropped or challenged before inspection</div></div>
        <div class="panel kpi amber"><div class="l">Reached the shop</div><div class="v">${m.reached}</div><div class="s">${AN.mode === 'monitor' ? `${m.would} would have been stopped` : 'allowed by every layer'}</div></div>
        <div class="panel kpi ${m.breached ? 'alert' : 'good'}"><div class="l">Compromised the shop</div><div class="v">${m.breached}</div><div class="s">ground truth reported by the shop</div></div>
        <div class="panel kpi"><div class="l">First stop · containment</div><div class="v" style="font-size:20px">${fs ? '#' + fs.i : '—'} · ${ct ? '+' + secs(ct.at - m.t0) : '—'}</div><div class="s">${ct ? esc(ct.kind + ' ' + ct.target) : 'no containment decision'}</div></div>`;
      $('#an-conf').innerHTML = steps.length ? confidenceChart(steps) : '<div class="empty">Replay the attack to watch the brain build confidence.</div>';
      $('#an-count').textContent = AN.total ? `${steps.length} of ${AN.total}` : '';
      const tb = $('#an-steps');
      const atEnd = tb.parentElement.parentElement.scrollTop + tb.parentElement.parentElement.clientHeight >= tb.parentElement.parentElement.scrollHeight - 40;
      tb.innerHTML = stepsTable(steps) || '<tr><td colspan="6" class="empty">No requests yet.</td></tr>';
      if (AN.running && atEnd && !AN.pinned) tb.parentElement.parentElement.scrollTop = 1e9;
      $('#an-funnel').innerHTML = funnel(m);
      $('#an-prev').innerHTML = prevention(m);
      const acts = [...m.acts, ...AN.approved];
      $('#an-acts').innerHTML = acts.length ? acts.map(x => actionCard(x, true)).join('') : '<div class="empty">No autonomous decision yet.</div>';
      const sel = steps[Math.min(AN.sel, steps.length - 1)];
      $('#an-drill').innerHTML = sel ? trace(sel) : '<div class="empty">The selected request will be dissected here: the raw bytes, every decoding pass, each rule that fired with its score, the shop\'s answer and the brain\'s reasoning.</div>';
    },
  };
}
