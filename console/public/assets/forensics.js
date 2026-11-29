// Forensics view and assistant tool-invocation. Logic is in forensics-core.js
// (unit-tested); this file is UI.
import * as F from './forensics-core.js';

let C;
export function registerForensics(VIEWS, ctx) { C = ctx; VIEWS.forensics = ['Forensics', viewForensics]; }

const fmtMs = ms => ms == null ? '—' : ms < 1000 ? Math.round(ms) + ' ms' : (ms / 1000).toFixed(1) + ' s';
const famPill = f => `<span class="pill ${f === 'SQL injection' || /RCE|Log4Shell|command/i.test(f) ? 'bad' : 'warn'}">${C().esc(f)}</span>`;

function viewForensics(arg) {
  const { $, esc, S } = C();
  const v = $('#view');
  const sources = () => {
    const seen = new Map();
    for (const e of S.events) { if (e.role === 'user') continue; const r = seen.get(e.src) || { n: 0, breach: 0, stopped: 0 }; r.n++; if (e.compromised) r.breach++; if (e.verdict !== 'allowed') r.stopped++; seen.set(e.src, r); }
    return [...seen.entries()].sort((a, b) => b[1].breach - a[1].breach || b[1].n - a[1].n);
  };
  v.innerHTML = `<div class="banner" style="background-image:url('/img/analyser-patch.jpg');margin-bottom:14px;padding:16px 20px"><div class="grow"><h2 style="font-size:17px">Forensic investigation</h2><p style="font-size:13px">Pick an attacking source to reconstruct exactly what it did, which safeguard caught each request (and why), how fast the brain responded, and whether anything got through. All from the event log, with a tamper-evident hash chain. No external tools.</p></div></div>
  <div class="grid g31"><div class="grid" style="align-content:start">
    <div class="panel" id="metrics"></div>
    <div class="panel" id="case"><div class="empty">Select a source on the right, or ask the assistant to "investigate &lt;ip&gt;".</div></div>
  </div>
  <div class="grid" style="align-content:start">
    <div class="panel"><header><h3>Attacking sources</h3><div class="grow"></div><span class="hint">most impact first</span></header><div class="scroll" style="max-height:360px"><table class="t"><thead><tr><th>Source</th><th class="n">Reqs</th><th class="n">Stopped</th><th class="n">Breached</th></tr></thead><tbody id="srcs"></tbody></table></div></div>
    <div class="panel" id="integrity"></div>
  </div></div>`;
  $('#srcs').onclick = e => { const tr = e.target.closest('tr[data-ip]'); if (tr) location.hash = '#/forensics/' + tr.dataset.ip; };
  let lastN = -1, lastArg = null;
  return {
    update() {
      const arg2 = (location.hash.split('/')[2] || '');
      if (S.events.length === lastN && arg2 === lastArg) return;
      lastN = S.events.length; lastArg = arg2;
      // metrics
      const m = F.responseMetrics(S.events, S.actions);
      const acc = m.accuracy;
      $('#metrics').innerHTML = `<header><h3>Response performance (this run)</h3></header><div class="grid g4 pad">
        <div class="panel kpi acc"><div class="l">First block</div><div class="v">${fmtMs(m.firstBlockMs)}</div><div class="s">after the run started</div></div>
        <div class="panel kpi acc"><div class="l">Mean time to detect</div><div class="v">${fmtMs(m.timeToDetect == null ? null : m.timeToDetect * 1000)}</div><div class="s">first request → source blocked</div></div>
        <div class="panel kpi good"><div class="l">Detection rate</div><div class="v">${acc.detectRate == null ? '—' : (acc.detectRate * 100).toFixed(1) + '%'}</div><div class="s">${acc.detected}/${acc.attacks} attack requests</div></div>
        <div class="panel kpi ${acc.falsePositives ? 'alert' : 'good'}"><div class="l">False positives</div><div class="v">${acc.fpRate == null ? '—' : (acc.fpRate * 100).toFixed(1) + '%'}</div><div class="s">${acc.falsePositives}/${acc.users} real-user requests</div></div>
        <div class="panel kpi ${m.breaches ? 'alert' : 'good'}"><div class="l">Breaches</div><div class="v">${m.breaches}</div><div class="s">attacks that succeeded</div></div>
        <div class="panel kpi"><div class="l">Mean time to contain</div><div class="v">${fmtMs(m.timeToContain == null ? null : m.timeToContain * 1000)}</div><div class="s">first hostile → contained</div></div>
      </div>`;
      // integrity
      const chain = F.buildChain(S.events);
      const ver = F.verifyChain(S.events, chain);
      $('#integrity').innerHTML = `<header><h3>Evidence integrity</h3></header><div class="pad"><div style="display:flex;gap:8px;align-items:center"><span class="pill ${ver.ok ? 'ok' : 'bad'}">${ver.ok ? 'VERIFIED' : 'BROKEN'}</span><span class="muted">${S.events.length} events, SHA-256 hash chain</span></div>
        <div class="mono faint" style="font-size:11px;margin-top:8px;word-break:break-all">head: ${esc(ver.head ? ver.head.slice(0, 32) + '…' : '—')}</div>
        <p class="muted" style="font-size:12.5px;margin:8px 0 0">Each event is hashed with the previous hash, so editing, inserting or reordering any record breaks the chain. This is the browser-side check; the sensor keeps the authoritative chain (<span class="mono">internal/evidence</span>).</p></div>`;
      // source list
      $('#srcs').innerHTML = sources().map(([ip, r]) => `<tr data-ip="${esc(ip)}" style="cursor:pointer" class="${ip === arg2 ? 'sel' : ''}"><td class="mono">${esc(ip)}</td><td class="n">${r.n}</td><td class="n">${r.stopped}</td><td class="n" style="${r.breach ? 'color:#fb7185;font-weight:700' : ''}">${r.breach}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">No attacks yet. Launch one in the Attack lab.</td></tr>';
      // case
      if (arg2) renderCase(arg2);
    },
  };
}

function renderCase(ip) {
  const { $, esc, t, rel } = C();
  const S = C().S;
  const r = F.investigate(ip, { events: S.events, actions: S.actions, brain: S.brain, attackName: C().attackName });
  const box = $('#case');
  if (!r.found) { box.innerHTML = `<div class="empty">${esc(ip)} sent no requests in this run.</div>`; return; }
  const sample = S.events.find(e => e.src === ip && e.verdict !== 'allowed') || S.events.find(e => e.src === ip);
  const chainSample = sample ? F.safeguardChain(sample) : [];
  box.innerHTML = `<header><h3>Investigation: ${esc(ip)}</h3><div class="grow"></div><span class="pill ${r.enforced === 'none' ? 'mute' : 'bad'}">${esc(r.enforced === 'none' ? 'not enforced' : r.enforced)}</span>${r.incident ? `<a class="hint" href="#/incidents/${r.incident}">${r.incident} →</a>` : ''}</header>
  <div class="pad">
    <div class="kv2" style="font-size:13px"><div>Requests</div><div>${r.requests}</div><div>Attack campaign</div><div>${esc(r.attackNames.join(', ') || '—')}</div>
      <div>Attributed tool</div><div><b>${esc(r.attribution.tool)}</b> <span class="faint">(${esc(r.attribution.from)}, confidence ${r.attribution.confidence})</span></div>
      <div>User agent</div><div class="mono" style="font-size:11.5px">${esc(r.ua || '—')}</div>
      <div>Verdicts</div><div>${r.verdicts.blocked} blocked · ${r.verdicts.dropped} dropped · ${r.verdicts.challenged} challenged · ${r.verdicts.allowed} allowed</div>
      <div>Time to block</div><div>${r.timeToBlock == null ? '—' : fmtMs(r.timeToBlock)} <span class="faint">(from first stopped request)</span></div></div>

    ${r.families.length ? `<h4 style="margin:16px 0 6px">Attack techniques used</h4><table class="t"><thead><tr><th>Family</th><th class="n">Requests</th></tr></thead><tbody>${r.families.map(([f, n]) => `<tr><td>${famPill(f)}</td><td class="n">${n}</td></tr>`).join('')}</tbody></table>
      ${r.techniques.length ? `<div class="pad faint" style="font-size:12px;padding-left:0">${r.techniques.map(([t2, n]) => `${esc(t2)} ×${n}`).join(' · ')}</div>` : ''}` : ''}
    ${r.recon.length ? `<h4 style="margin:16px 0 6px">Reconnaissance targets</h4><div style="display:flex;gap:6px;flex-wrap:wrap">${r.recon.map(([c, n]) => `<span class="pill mute">${esc(c)} ×${n}</span>`).join('')}</div>` : ''}

    <h4 style="margin:16px 0 6px">Safeguard chain for a representative request</h4>
    ${sample ? `<div class="mono faint" style="font-size:11.5px;margin-bottom:6px">${esc(sample.method)} ${esc(sample.path.length > 90 ? sample.path.slice(0, 90) + '…' : sample.path)}</div>` : ''}
    <div style="display:flex;flex-direction:column;gap:0">${chainSample.map((s, i) => `<div style="display:flex;gap:10px;padding:8px 0;border-top:${i ? '1px solid var(--line)' : '0'}">
      <div style="flex:none;width:18px;text-align:center">${s.breach ? '🔴' : s.acted ? '🟢' : '○'}</div>
      <div style="flex:1"><div><b>${esc(s.layer)}</b> <span class="muted" style="font-size:12.5px">${esc(s.detail)}</span></div><div style="font-size:12.5px;color:${s.breach ? '#fb7185' : s.acted ? '#4ade80' : 'var(--faint)'}">${esc(s.result)}</div></div></div>`).join('')}</div>

    ${r.breaches.length ? `<h4 style="margin:16px 0 6px;color:#fb7185">Root cause: ${r.breaches.length} request(s) succeeded</h4>${r.breaches.map(b => `<div style="border:1px solid rgba(244,63,94,.35);border-radius:8px;padding:10px;margin-bottom:8px"><div class="mono" style="font-size:11.5px">${esc(b.path)}</div><div style="margin-top:4px"><b>What:</b> ${esc(b.what)}</div><div><b>Why:</b> ${esc(b.why)}</div><div><b>Technique:</b> ${esc(b.technique)}</div><div style="color:#7dd3fc"><b>Fix:</b> ${esc(b.fix)}</div></div>`).join('')}` : `<div class="pad" style="padding-left:0"><span class="pill ok">No request from ${esc(ip)} reached the application successfully.</span></div>`}

    <h4 style="margin:16px 0 6px">Classified payloads</h4>
    <div class="scroll" style="max-height:260px"><table class="t"><thead><tr><th>t</th><th>Family</th><th>Technique</th><th>Payload</th><th>Verdict</th></tr></thead><tbody>${r.payloads.map(p => `<tr><td class="mono faint">${rel(p.ts)}</td><td>${famPill(p.familyName)}</td><td>${esc(p.technique || '')}</td><td class="mono trunc" style="max-width:320px" title="${esc(p.payload)}">${esc(p.payload)}</td><td class="v-${p.verdict}">${esc(p.verdict)}</td></tr>`).join('') || '<tr><td colspan="5" class="faint">No classified payloads (behavioural attack).</td></tr>'}</tbody></table></div>

    <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap"><a class="btn small" href="#/analyser">Open in packet analyser</a><a class="btn small" href="#/toolkit/blocklist">Export block rule</a>${r.incident ? `<a class="btn small" href="#/cases/${r.incident}">Open case</a>` : ''}</div>
  </div>`;
  function fmtMs(ms) { return ms == null ? '—' : ms < 1000 ? Math.round(ms) + ' ms' : (ms / 1000).toFixed(1) + ' s'; }
}
