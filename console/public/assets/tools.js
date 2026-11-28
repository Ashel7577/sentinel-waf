// SOC tools for the Sentinel console. Every view reads the same event log the
// rest of the console uses, so their numbers agree with the dashboard.
//
//   stats         Wireshark-style statistics: hierarchy, conversations, endpoints, HTTP, IO graph, expert info
//   logs          Zeek-style http.log / conn.log / notice.log, downloadable as TSV
//   detections    the engine's rule catalogue and the brain's detections as Sigma rules
//   decoder       a CyberChef-style recipe decoder plus the engine's own normaliser
//   intel         indicators of compromise, exported as CSV and STIX 2.1 (MISP / OpenCTI)
//   cases         TheHive-style case management, one case per incident
//   matrix        MITRE ATT&CK coverage for the attacks in the lab
//   resources     verified open-source tools and the GitHub topics behind this project
//   architecture  the security architecture, trust boundaries and an honest controls matrix
import { SERVER_V4, SERVER_V6, sportOf, uidOf } from './packet.js';

let C; // context from app.js
const dl = (name, text, type = 'text/plain') => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
};
const count = (arr, key) => { const m = new Map(); for (const x of arr) { const k = key(x); m.set(k, (m.get(k) || 0) + 1); } return [...m].sort((a, b) => b[1] - a[1]); };
const dst = e => (e.src.includes(':') ? SERVER_V6 : SERVER_V4);
const table = (head, rows, empty = 'No data in this run yet.') => `<table class="t"><thead><tr>${head.map(h => `<th${h.startsWith('#') ? ' class="n"' : ''}>${C().esc(h.replace(/^#/, ''))}</th>`).join('')}</tr></thead><tbody>${rows.length ? rows.join('') : `<tr><td colspan="${head.length}" class="empty">${empty}</td></tr>`}</tbody></table>`;

export function registerTools(VIEWS, ctx) {
  C = ctx;
  Object.assign(VIEWS, {
    stats: ['Traffic statistics', viewStats], logs: ['Network logs (Zeek format)', viewLogs], detections: ['Detections & Sigma', viewDetections],
    decoder: ['Decoder', viewDecoder], intel: ['Threat intel & IOCs', viewIntel], cases: ['Cases', viewCases],
    matrix: ['ATT&CK coverage', viewMatrix], resources: ['Resources (GitHub)', viewResources], architecture: ['Security architecture', viewArchitecture],
  });
}

// ---------------------------------------------------------------- statistics
function viewStats() {
  const { $, esc, fmt } = C();
  const v = $('#view');
  let tab = 'hier';
  const tabs = [['hier', 'Protocol hierarchy'], ['conv', 'Conversations'], ['end', 'Endpoints'], ['http', 'HTTP'], ['io', 'IO graph'], ['expert', 'Expert info']];
  v.innerHTML = `<div class="banner" style="background-image:url('/img/analyser-patch.jpg');margin-bottom:14px;padding:16px 20px"><div class="grow"><h2 style="font-size:17px">Traffic statistics</h2><p style="font-size:13px">The statistics a packet analyst opens first, computed from every request in this run. Open the same capture in Wireshark (Statistics menu) and the numbers match.</p></div><a class="btn small" href="#/analyser">Packet list →</a><a class="btn small" href="/api/pcap">Download pcapng</a></div>
  <div class="tabs" id="st">${tabs.map(([k, n]) => `<button data-t="${k}" class="${k === tab ? 'on' : ''}">${n}</button>`).join('')}</div><div class="panel" style="margin-top:10px" id="out"></div>`;
  $('#st').onclick = e => { const b = e.target.closest('button'); if (b) { tab = b.dataset.t; for (const x of $('#st').children) x.classList.toggle('on', x === b); draw(); } };
  function draw() {
    const { S, rel } = C();
    const E = S.events;
    const pkts = E.length * 5, bytes = E.reduce((n, e) => n + (e.len || 0) + (e.rlen || 0) + 5 * 54, 0);
    let h = '';
    if (tab === 'hier') {
      const v4 = E.filter(e => !e.src.includes(':')).length;
      const rows = [['Frame', pkts, bytes], ['  Ethernet II', pkts, bytes], [`    IPv4`, v4 * 5, null], [`    IPv6`, (E.length - v4) * 5, null], ['      TCP', pkts, null], ['        HTTP requests', E.length, E.reduce((n, e) => n + (e.len || 0), 0)], ['        HTTP responses', E.length, E.reduce((n, e) => n + (e.rlen || 0), 0)], ['        TCP handshake (SYN, SYN-ACK, ACK)', E.length * 3, E.length * 3 * 54]];
      h = table(['Protocol', '#Packets', '#Percent', '#Bytes'], rows.map(([n, p, b]) => `<tr><td class="mono" style="white-space:pre">${esc(n)}</td><td class="n">${fmt(p)}</td><td class="n">${pkts ? (100 * p / pkts).toFixed(1) : 0}%</td><td class="n">${b == null ? '' : fmt(b)}</td></tr>`));
    } else if (tab === 'conv') {
      const m = new Map();
      for (const e of E) { const k = e.src; const r = m.get(k) || { n: 0, out: 0, in: 0, first: e.ts, last: e.ts, stopped: 0 }; r.n++; r.out += e.len || 0; r.in += e.rlen || 0; r.last = e.ts; if (e.verdict !== 'allowed') r.stopped++; m.set(k, r); }
      h = table(['Address A', 'Port B', 'Address B', '#Requests', '#Bytes A→B', '#Bytes B→A', 'Start', 'Duration', '#Stopped'], [...m].sort((a, b) => b[1].n - a[1].n).map(([k, r]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">80</td><td class="mono">${k.includes(':') ? SERVER_V6 : SERVER_V4}</td><td class="n">${r.n}</td><td class="n">${fmt(r.out)}</td><td class="n">${fmt(r.in)}</td><td class="mono">${rel(r.first)}</td><td class="n">${((r.last - r.first) / 1000).toFixed(1)} s</td><td class="n">${r.stopped}</td></tr>`));
    } else if (tab === 'end') {
      const m = new Map();
      for (const e of E) { const r = m.get(e.src) || { n: 0, bytes: 0, fps: new Set(), uas: new Set(), att: new Set() }; r.n++; r.bytes += (e.len || 0) + (e.rlen || 0); r.fps.add(e.fp); r.uas.add(e.ua); r.att.add(C().attackName(C().stageOf(e))); m.set(e.src, r); }
      h = table(['Address', '#Requests', '#Bytes', 'Fingerprints', 'User agents', 'Actor'], [...m].sort((a, b) => b[1].n - a[1].n).map(([k, r]) => `<tr><td class="mono">${esc(k)}</td><td class="n">${r.n}</td><td class="n">${fmt(r.bytes)}</td><td class="mono">${esc([...r.fps].join(' '))}</td><td class="trunc" title="${esc([...r.uas].join('\n'))}">${esc([...r.uas][0] || '')}${r.uas.size > 1 ? ` +${r.uas.size - 1}` : ''}</td><td>${esc([...r.att].join(', '))}</td></tr>`));
    } else if (tab === 'http') {
      const g = (title, rows) => `<div class="panel"><header><h3>${title}</h3></header>${table(['Value', '#Count', '#Percent'], rows.slice(0, 15).map(([k, n]) => `<tr><td class="mono trunc">${esc(k)}</td><td class="n">${n}</td><td class="n">${(100 * n / Math.max(1, E.length)).toFixed(1)}%</td></tr>`))}</div>`;
      h = `<div class="grid g2 pad">${g('Request methods', count(E, e => e.method))}${g('Response codes', count(E, e => String(e.status)))}${g('Request paths', count(E, e => e.path.split('?')[0]))}${g('User agents', count(E, e => e.ua || '(none)'))}${g('Sentinel verdicts', count(E, e => e.verdict))}${g('Rule ids matched', count(E.flatMap(e => (e.rules || []).map(r => ({ r }))), x => String(x.r)))}</div>`;
    } else if (tab === 'io') {
      if (!E.length) { h = '<div class="empty">No traffic yet.</div>'; } else {
        const t0 = S.run.started, secs = Math.ceil((E[E.length - 1].ts - t0) / 1000) + 1;
        const series = { requests: Array(secs).fill(0), 'stopped by Sentinel': Array(secs).fill(0), 'errors (4xx/5xx from app)': Array(secs).fill(0) };
        for (const e of E) { const i = Math.floor((e.ts - t0) / 1000); if (i < 0 || i >= secs) continue; series.requests[i]++; if (e.verdict !== 'allowed') series['stopped by Sentinel'][i]++; else if (e.status >= 400) series['errors (4xx/5xx from app)'][i]++; }
        const max = Math.max(4, ...series.requests), W = 900, H = 240, L = 34;
        const col = { requests: '#38bdf8', 'stopped by Sentinel': '#f43f5e', 'errors (4xx/5xx from app)': '#f59e0b' };
        const path = arr => arr.map((y, i) => `${i ? 'L' : 'M'}${(L + i * (W - L - 8) / Math.max(1, secs - 1)).toFixed(1)} ${(H - 22 - y / max * (H - 40)).toFixed(1)}`).join(' ');
        h = `<div class="pad"><svg class="chart" viewBox="0 0 ${W} ${H}" style="height:260px">${[0, 0.5, 1].map(f => `<line x1="${L}" x2="${W - 8}" y1="${H - 22 - f * (H - 40)}" y2="${H - 22 - f * (H - 40)}" stroke="#152030"/><text x="${L - 6}" y="${H - 18 - f * (H - 40)}" fill="#56647a" font-size="10" text-anchor="end">${Math.round(f * max)}</text>`).join('')}${Object.entries(series).map(([k, a]) => `<path d="${path(a)}" fill="none" stroke="${col[k]}" stroke-width="1.6"/>`).join('')}<text x="${L}" y="${H - 4}" fill="#56647a" font-size="10">0 s</text><text x="${W - 8}" y="${H - 4}" fill="#56647a" font-size="10" text-anchor="end">${secs} s</text></svg>
          <div class="legend">${Object.keys(series).map(k => `<span><i style="background:${col[k]}"></i>${k} per second</span>`).join('')}</div></div>`;
      }
    } else if (tab === 'expert') {
      const items = [];
      for (const e of E) {
        if (e.compromised) items.push(['Error', 'Security', `Request succeeded against the application: ${e.compromised}`, e]);
        else if (e.verdict === 'blocked') items.push(['Warning', 'Security', `Blocked by rule ${(e.rules || []).join(', ')} (${(e.cats || []).join(', ')}), score ${e.score}`, e]);
        else if (e.verdict === 'dropped' || e.verdict === 'challenged') items.push(['Note', 'Response', `${e.verdict} by brain: ${e.reason || ''}`, e]);
        else if (e.would_block) items.push(['Warning', 'Security', `Would have been blocked (protection off): rules ${(e.rules || []).join(', ')}`, e]);
        else if (e.status >= 500) items.push(['Warning', 'Malformed', `Application error ${e.status}`, e]);
        else if (e.status === 404) items.push(['Chat', 'Sequence', 'Request for a missing resource (404)', e]);
      }
      const sum = count(items, x => x[0] + ' · ' + x[1] + ' · ' + x[2].replace(/\d+(\.\d+)*/g, 'N').slice(0, 70));
      const sev = { Error: 'bad', Warning: 'warn', Note: 'info', Chat: 'mute' };
      h = table(['Severity', 'Group', 'Summary', '#Count'], sum.slice(0, 60).map(([k, n]) => { const [s, g, m] = k.split(' · '); return `<tr><td><span class="pill ${sev[s]}">${s}</span></td><td>${esc(g)}</td><td class="mono" style="font-size:12px">${esc(m)}</td><td class="n">${n}</td></tr>`; }));
    }
    $('#out').innerHTML = h;
  }
  let last = -1;
  return { update() { if (C().S.events.length !== last) { last = C().S.events.length; draw(); } } };
}

// ------------------------------------------------------------ zeek-style logs
const ZEEK = {
  'http.log': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'trans_depth', 'method', 'host', 'uri', 'version', 'user_agent', 'request_body_len', 'response_body_len', 'status_code', 'status_msg', 'tags'],
  'conn.log': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state', 'history', 'orig_pkts', 'resp_pkts'],
  'notice.log': ['ts', 'uid', 'id.orig_h', 'note', 'msg', 'sub', 'src', 'actions'],
};
const STATUS = { 200: 'OK', 302: 'Found', 303: 'See Other', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 429: 'Too Many Requests', 500: 'Internal Server Error', 502: 'Bad Gateway' };
function zeekRows(name) {
  const { S } = C();
  const ts = x => (x / 1000).toFixed(6);
  if (name === 'http.log') return S.events.map(e => [ts(e.ts), uidOf(e), e.src, sportOf(e), dst(e), 80, 1, e.method, 'shop.demo', e.path, '1.1', e.ua || '-', Math.max(0, (e.len || 0) - (e.raw ? 0 : 0) - e.path.length - 20), e.rlen || 0, e.status, STATUS[e.status] || '-', e.verdict === 'allowed' ? (e.compromised ? 'SENTINEL::BREACH' : '-') : 'SENTINEL::' + e.verdict.toUpperCase()]);
  if (name === 'conn.log') return S.events.map(e => [ts(e.ts), uidOf(e), e.src, sportOf(e), dst(e), 80, 'tcp', 'http', '0.400', e.len || 0, e.rlen || 0, 'SF', 'ShADadf', 5, 4]);
  const out = [];
  for (const a of S.actions.filter(x => x.kind !== 'expired')) out.push([ts(a.ts), '-', /^[\d.:a-f]+$/.test(a.target) ? a.target : '-', 'Sentinel::' + a.kind.replace(/(^|-)\w/g, c => c.replace('-', '').toUpperCase()), a.reason, `confidence=${a.confidence} incident=${a.incident}`, a.target, 'Notice::ACTION_LOG' + (['block-ip', 'block-net'].includes(a.kind) ? ',Notice::ACTION_DROP' : '')]);
  for (const e of S.events.filter(x => x.compromised)) out.push([ts(e.ts), uidOf(e), e.src, 'Sentinel::Application_Compromised', e.compromised, `${e.method} ${e.path}`, e.src, 'Notice::ACTION_LOG,Notice::ACTION_EMAIL']);
  return out.sort((a, b) => a[0] - b[0]);
}
function zeekTSV(name) {
  const f = ZEEK[name];
  return ['#separator \\x09', '#set_separator\t,', '#empty_field\t(empty)', '#unset_field\t-', `#path\t${name.replace('.log', '')}`, `#open\t${new Date().toISOString().slice(0, 19).replace('T', '-')}`, '#fields\t' + f.join('\t'),
    ...zeekRows(name).map(r => r.map(x => String(x ?? '-').replace(/\t/g, ' ')).join('\t')), `#close\t${new Date().toISOString().slice(0, 19).replace('T', '-')}`].join('\n') + '\n';
}
function viewLogs() {
  const { $, esc } = C();
  const v = $('#view');
  let cur = 'http.log';
  v.innerHTML = `<div class="panel pad" style="margin-bottom:14px"><b>Zeek-format logs</b> <span class="muted">· the field layout of <a href="https://github.com/zeek/zeek" target="_blank" rel="noopener">Zeek</a>'s http.log, conn.log and notice.log, generated from this run's events. Download them as TSV and load them into Zeek tooling, Security Onion, Elastic or Wazuh.</span></div>
  <div style="display:flex;gap:8px;align-items:center"><div class="tabs" id="lt">${Object.keys(ZEEK).map(k => `<button data-l="${k}" class="${k === cur ? 'on' : ''}">${k}</button>`).join('')}</div><div style="flex:1"></div><button class="btn small" id="dlz">Download ${cur}</button></div>
  <div class="panel scroll" style="margin-top:10px;max-height:640px" id="lo"></div>`;
  $('#lt').onclick = e => { const b = e.target.closest('button'); if (b) { cur = b.dataset.l; for (const x of $('#lt').children) x.classList.toggle('on', x === b); $('#dlz').textContent = 'Download ' + cur; draw(); } };
  $('#dlz').onclick = () => dl(cur, zeekTSV(cur), 'text/tab-separated-values');
  function draw() {
    const rows = zeekRows(cur).slice(-400).reverse();
    $('#lo').innerHTML = table(ZEEK[cur], rows.map(r => `<tr>${r.map(x => `<td class="mono" style="font-size:11.5px;white-space:nowrap">${esc(String(x).length > 70 ? String(x).slice(0, 70) + '…' : x)}</td>`).join('')}</tr>`));
  }
  let last = -1;
  return { update() { const n = C().S.events.length + C().S.actions.length; if (n !== last) { last = n; draw(); } } };
}

// ------------------------------------------------------- detections & sigma
const SIGMA = [
  { id: 'a7e3c1d2-5b4f-4c8e-9a1d-2f6b7c8d9e01', title: 'Sentinel - injection blocked inline', level: 'high', tags: ['attack.initial_access', 'attack.t1190'], desc: 'The engine blocked a request carrying SQL, command, template, XXE, NoSQL or LDAP injection.',
    det: "  selection:\n    verdict: blocked\n    cats|contains:\n      - sqli\n      - cmdi\n      - ssti\n      - xxe\n      - nosqli\n      - ldapi\n      - rce\n  condition: selection" },
  { id: 'b8f4d2e3-6c5a-4d9f-8b2e-3a7c8d9e0f12', title: 'Sentinel - cross-site scripting blocked', level: 'medium', tags: ['attack.initial_access', 'attack.t1189'], desc: 'Reflected or stored XSS attempt blocked by the XSS analyser.',
    det: "  selection:\n    verdict: blocked\n    cats|contains: xss\n  condition: selection" },
  { id: 'c9a5e3f4-7d6b-4e0a-9c3f-4b8d9e0f1a23', title: 'Sentinel - SSRF to internal address', level: 'high', tags: ['attack.initial_access', 'attack.t1190'], desc: 'A parameter the server fetches points at cloud metadata, loopback or a private address (rules 9007, 9008, 9021).',
    det: "  selection:\n    rules|contains:\n      - 9007\n      - 9008\n      - 9021\n  condition: selection" },
  { id: 'd0b6f4a5-8e7c-4f1b-8d4a-5c9e0f1a2b34', title: 'Sentinel - application reported a successful exploit', level: 'critical', tags: ['attack.initial_access', 'attack.t1190'], desc: 'The protected application confirmed an attack succeeded. Every hit needs a human.',
    det: "  selection:\n    compromised|exists: true\n  condition: selection" },
  { id: 'e1c7a5b6-9f8d-4a2c-9e5b-6d0f1a2b3c45', title: 'Sentinel - password brute force against one account', level: 'high', tags: ['attack.credential_access', 'attack.t1110.001'], desc: 'Ten or more failed logins for the same account within 60 seconds (brain: protect-account).',
    det: "  selection:\n    path|startswith: /login\n    login_failed: true\n  condition: selection", corr: { type: 'event_count', group: ['account'], span: '60s', cond: 'gte: 10' } },
  { id: 'f2d8b6c7-0a9e-4b3d-8f6c-7e1a2b3c4d56', title: 'Sentinel - credential stuffing from many sources', level: 'high', tags: ['attack.credential_access', 'attack.t1110.004'], desc: 'Failed logins from three or more addresses sharing one client fingerprint (brain: challenge-fp).',
    det: "  selection:\n    path|startswith: /login\n    login_failed: true\n  condition: selection", corr: { type: 'value_count', group: ['fp'], field: 'src', span: '60s', cond: 'gte: 3' } },
  { id: 'a3e9c7d8-1b0f-4c4e-9a7d-8f2b3c4d5e67', title: 'Sentinel - HTTP flood from one source', level: 'medium', tags: ['attack.impact', 'attack.t1499.002'], desc: 'More than 40 requests in 10 seconds from one address (brain: rate-limit, then block).',
    det: "  selection:\n    verdict: allowed\n  condition: selection", corr: { type: 'event_count', group: ['src'], span: '10s', cond: 'gt: 40' } },
  { id: 'b4f0d8e9-2c1a-4d5f-8b8e-9a3c4d5e6f78', title: 'Sentinel - catalogue scraping', level: 'low', tags: ['attack.collection', 'attack.t1213'], desc: 'More than 10 catalogue reads in 60 seconds covering 6+ items, with little other browsing (brain: rate-limit).',
    det: "  selection:\n    resource|startswith: 'product:'\n  condition: selection", corr: { type: 'event_count', group: ['src'], span: '60s', cond: 'gt: 10' } },
  { id: 'c5a1e9f0-3d2b-4e6a-9c9f-0b4d5e6f7a89', title: 'Sentinel - reconnaissance scanning', level: 'low', tags: ['attack.reconnaissance', 'attack.t1595.003'], desc: 'Six or more probes of missing or sensitive paths in 60 seconds (brain: watch).',
    det: "  selection:\n    probe: true\n  condition: selection", corr: { type: 'event_count', group: ['src'], span: '60s', cond: 'gte: 6' } },
];
function sigmaYAML(r) {
  const base = `title: ${r.title}\nid: ${r.id}\nstatus: experimental\ndescription: ${r.desc}\nreferences:\n  - https://github.com/Ashel7577/sentinel-waf\nauthor: Sentinel\ndate: 2026-11-29\ntags:\n${r.tags.map(x => '  - ' + x).join('\n')}\nlogsource:\n  product: sentinel\n  service: edge\ndetection:\n${r.det}\nfields:\n  - src\n  - fp\n  - path\n  - rules\nfalsepositives:\n  - Security scanners you run yourself\nlevel: ${r.level}\n`;
  if (!r.corr) return base;
  const cid = r.id.slice(0, -2) + 'ff';
  return base + `---\ntitle: ${r.title} (threshold)\nid: ${cid}\nstatus: experimental\ncorrelation:\n  type: ${r.corr.type}\n  rules:\n    - ${r.id}\n  group-by:\n${r.corr.group.map(g => '    - ' + g).join('\n')}\n  timespan: ${r.corr.span}\n  condition:\n    ${r.corr.field ? `field: ${r.corr.field}\n    ` : ''}${r.corr.cond}\nlevel: ${r.level}\n`;
}
function viewDetections() {
  const { $, esc } = C();
  const v = $('#view');
  v.innerHTML = `<div class="grid g2">
    <div class="panel"><header><h3>Engine rule catalogue</h3><span class="hint" id="rc"></span><div class="grow"></div></header>
      <div class="pad" style="padding-bottom:0"><div class="filter"><input id="rq" placeholder="Search rules: sqli, 9021, traversal, template…"></div></div>
      <div class="scroll" style="max-height:620px;margin-top:10px" id="rl"></div></div>
    <div class="panel"><header><h3>Brain detections as Sigma rules</h3><div class="grow"></div><button class="btn small" id="dls">Download all (.yml)</button></header>
      <div class="pad muted" style="font-size:12.5px">Portable rules in the <a href="https://github.com/SigmaHQ/sigma" target="_blank" rel="noopener">Sigma</a> format over Sentinel's event log, including Sigma correlation rules for the behavioural detections. Convert them to Splunk, Elastic or Wazuh queries with <a href="https://github.com/SigmaHQ/pySigma" target="_blank" rel="noopener">pySigma</a>.</div>
      <div class="scroll" style="max-height:620px" id="sg"></div></div></div>`;
  let cat = [];
  fetch('/assets/catalog.json').then(r => r.json()).then(j => { cat = j; draw(); }).catch(() => { $('#rl').innerHTML = '<div class="empty">Rule catalogue unavailable.</div>'; });
  function draw() {
    const q = ($('#rq').value || '').toLowerCase();
    const hits = cat.filter(r => !q || (r.id + ' ' + r.category + ' ' + r.name).toLowerCase().includes(q));
    const fired = new Map(); for (const e of C().S.events) for (const r of e.rules || []) fired.set(r, (fired.get(r) || 0) + 1);
    $('#rc').textContent = `${cat.length} rules · ${fired.size} fired this run`;
    $('#rl').innerHTML = table(['ID', 'Category', 'Rule', '#Score', '#Fired', 'Source'], hits.map(r => `<tr><td class="mono">${r.id}</td><td><span class="pill mute">${esc(r.category)}</span></td><td>${esc(r.name)}${r.pattern ? `<div class="mono faint" style="font-size:10.5px;word-break:break-all">${esc(r.pattern.slice(0, 160))}${r.pattern.length > 160 ? '…' : ''}</div>` : ''}</td><td class="n">${r.score}</td><td class="n" style="${fired.get(r.id) ? 'color:#fb7185;font-weight:600' : ''}">${fired.get(r.id) || ''}</td><td class="mono faint" style="font-size:11px"><a href="https://github.com/Ashel7577/sentinel-waf/blob/main/${esc(r.source)}" target="_blank" rel="noopener">${esc(r.source.split('/').pop())}</a></td></tr>`));
  }
  $('#rq').oninput = draw;
  $('#sg').innerHTML = SIGMA.map(r => `<div style="border-top:1px solid var(--line);padding:10px 16px"><div style="display:flex;gap:8px;align-items:center"><b>${esc(r.title)}</b><span class="pill ${r.level === 'critical' ? 'bad' : r.level === 'high' ? 'warn' : 'info'}">${r.level}</span>${r.corr ? '<span class="pill mute">correlation</span>' : ''}</div><pre class="mono" style="margin:8px 0 0;font-size:11px;color:#b6c3d3;white-space:pre-wrap">${esc(sigmaYAML(r))}</pre></div>`).join('');
  $('#dls').onclick = () => dl('sentinel-sigma.yml', SIGMA.map(sigmaYAML).join('---\n'), 'application/x-yaml');
  let last = -1;
  return { update() { if (C().S.events.length !== last) { last = C().S.events.length; if (cat.length) draw(); } } };
}

// ------------------------------------------------------------------ decoder
const OPS = {
  'URL decode': s => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return unescape(s); } },
  'URL encode': s => encodeURIComponent(s),
  'Base64 decode': s => { const b = atob(s.replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '')); try { return decodeURIComponent(escape(b)); } catch { return b; } },
  'Base64 encode': s => btoa(unescape(encodeURIComponent(s))),
  'Hex decode': s => s.replace(/[^0-9a-f]/gi, '').match(/../g)?.map(h => String.fromCharCode(parseInt(h, 16))).join('') || '',
  'Hex encode': s => [...new TextEncoder().encode(s)].map(b => b.toString(16).padStart(2, '0')).join(''),
  'HTML entity decode': s => { const t = document.createElement('textarea'); t.innerHTML = s; return t.value; },
  'Unicode unescape': s => s.replace(/\\u([0-9a-f]{4})|%u([0-9a-f]{4})/gi, (_, a, b) => String.fromCharCode(parseInt(a || b, 16))),
  'From char codes': s => (s.match(/\d+/g) || []).map(n => String.fromCharCode(Number(n))).join(''),
  'JWT decode': s => s.split('.').slice(0, 2).map(p => { try { return JSON.stringify(JSON.parse(OPS['Base64 decode'](p)), null, 2); } catch { return '(not JSON)'; } }).join('\n'),
  'Lower case': s => s.toLowerCase(),
  'Remove null bytes': s => s.replace(/\0|%00/g, ''),
};
function viewDecoder() {
  const { $, esc, api } = C();
  const v = $('#view');
  let recipe = ['URL decode'];
  v.innerHTML = `<div class="banner" style="background-image:url('/img/lab-code.jpg');margin-bottom:14px;padding:16px 20px"><div class="grow"><h2 style="font-size:17px">Decoder</h2><p style="font-size:13px">Peel encoded payloads apart the way <a href="https://github.com/gchq/CyberChef" target="_blank" rel="noopener">CyberChef</a> does, then ask the engine how it reads the same input and whether it would block it.</p></div></div>
  <div class="grid" style="grid-template-columns:260px 1fr 1fr">
    <div class="panel"><header><h3>Operations</h3></header><div class="pad" style="display:flex;flex-direction:column;gap:6px">${Object.keys(OPS).map(k => `<button class="btn small" data-op="${esc(k)}" style="justify-content:flex-start">${esc(k)}</button>`).join('')}
      <button class="btn small primary" id="magic" style="margin-top:8px">Magic: decode until stable</button></div></div>
    <div class="panel"><header><h3>Recipe</h3><div class="grow"></div><button class="btn small" id="clr">Clear</button></header><div class="pad" id="rec"></div>
      <div class="pad" style="padding-top:0"><label class="faint" style="font-size:12px">Input</label><textarea class="in mono" id="in" rows="10">%3Cscr%3Cscript%3Eipt%3Ealert(document.cookie)%3C%2Fscript%3E%27%20UNION%20SELECT%20password%20FROM%20users--</textarea></div></div>
    <div class="panel"><header><h3>Output</h3></header><div class="pad"><pre class="mono" id="out" style="margin:0;white-space:pre-wrap;word-break:break-all;color:#e2e8f0;min-height:120px"></pre>
      <div style="display:flex;gap:8px;margin-top:12px"><button class="btn small" id="norm">Engine normaliser</button><button class="btn small" id="insp">Would Sentinel block it?</button></div>
      <div id="eng" style="margin-top:10px"></div></div></div></div>`;
  const run = () => {
    let s = $('#in').value, err = '';
    for (const op of recipe) { try { s = OPS[op](s); } catch (e) { err = `${op}: ${e.message}`; break; } }
    $('#out').textContent = err ? s + '\n\n[' + err + ']' : s;
    $('#rec').innerHTML = recipe.map((op, i) => `<div style="display:flex;gap:8px;align-items:center;margin-bottom:6px"><span class="pill info">${i + 1}</span><span style="flex:1">${esc(op)}</span><button class="btn small" data-rm="${i}">✕</button></div>`).join('') || '<span class="faint">Add operations from the left.</span>';
  };
  v.addEventListener('click', async e => {
    const op = e.target.closest('[data-op]'); if (op) { recipe.push(op.dataset.op); run(); }
    const rm = e.target.closest('[data-rm]'); if (rm) { recipe.splice(Number(rm.dataset.rm), 1); run(); }
  });
  $('#clr').onclick = () => { recipe = []; run(); };
  $('#in').oninput = run;
  $('#magic').onclick = () => {
    recipe = []; let s = $('#in').value;
    for (let i = 0; i < 8; i++) {
      const cands = [['URL decode', /%[0-9a-f]{2}/i], ['HTML entity decode', /&#?\w+;/], ['Unicode unescape', /\\u[0-9a-f]{4}|%u[0-9a-f]{4}/i], ['Base64 decode', /^[A-Za-z0-9+/=_-]{16,}$/]];
      const hit = cands.find(([op, re]) => re.test(s.trim()));
      if (!hit) break;
      let n; try { n = OPS[hit[0]](s.trim()); } catch { break; }
      if (n === s) break;
      recipe.push(hit[0]); s = n;
    }
    run();
  };
  $('#norm').onclick = async () => {
    const r = await (await api('/api/normalize', { s: $('#out').textContent })).json();
    $('#eng').innerHTML = `<div class="faint" style="font-size:12px">Engine's normalised form (what the rules see):</div><pre class="mono" style="margin:4px 0 0;white-space:pre-wrap;word-break:break-all;color:#7dd3fc">${esc(r.out ?? r.error)}</pre>`;
  };
  $('#insp').onclick = async () => {
    const r = await (await api('/api/inspect', { method: 'GET', path: '/search?q=' + encodeURIComponent($('#out').textContent) })).json();
    $('#eng').innerHTML = `<div style="display:flex;gap:8px;align-items:center"><span class="pill ${r.blocked ? 'bad' : 'ok'}">${r.blocked ? 'BLOCK' : 'ALLOW'}</span><span class="muted">score ${r.score} as a query parameter</span></div>${(r.findings || []).map(f => `<div class="mathline">rule ${f.rule_id} [${esc(f.category)}] ${esc(f.message)}</div>`).join('')}`;
  };
  run();
  return { update() {} };
}

// ------------------------------------------------------------- threat intel
function iocs() {
  const { S, attackById } = C();
  const out = new Map();
  const add = (type, value, ctx) => { const k = type + '|' + value; const r = out.get(k) || { type, value, first: ctx.ts, last: ctx.ts, hits: 0, verdicts: new Set(), attacks: new Set(), techniques: new Set(), incidents: new Set() }; r.hits++; r.last = Math.max(r.last, ctx.ts); if (ctx.verdict) r.verdicts.add(ctx.verdict); if (ctx.attack) { r.attacks.add(ctx.attack); const a = attackById(ctx.attack); if (a) r.techniques.add(a.attack); } if (ctx.incident) r.incidents.add(ctx.incident); out.set(k, r); };
  const hostile = new Set();
  for (const a of S.actions) if (a.kind !== 'expired' && a.kind !== 'unblock') hostile.add(a.target);
  for (const e of S.events) {
    if (e.role === 'user') continue;
    const bad = e.verdict !== 'allowed' || e.compromised || e.would_block || hostile.has(e.src);
    if (!bad) continue;
    add(e.src.includes(':') ? 'ipv6-addr' : 'ipv4-addr', e.src, e);
    if (e.ua) add('user-agent', e.ua, e);
    add('client-fingerprint', e.fp, e);
  }
  for (const a of S.actions) if (a.kind === 'block-net' || a.kind === 'recommend-block-net') add('ipv4-cidr', a.target, { ts: a.ts, incident: a.incident });
  for (const i of S.brain.incidents || []) for (const s of i.sources) { const r = out.get((s.includes(':') ? 'ipv6-addr' : 'ipv4-addr') + '|' + s); if (r) r.incidents.add(i.id); }
  return [...out.values()].sort((a, b) => b.hits - a.hits);
}
function stix(list) {
  const now = new Date().toISOString();
  const uuid = () => crypto.randomUUID();
  const ident = { type: 'identity', spec_version: '2.1', id: 'identity--' + uuid(), created: now, modified: now, name: 'Sentinel WAF', identity_class: 'system' };
  const objs = [ident];
  const aps = new Map();
  for (const r of list.filter(x => ['ipv4-addr', 'ipv6-addr', 'ipv4-cidr', 'user-agent'].includes(x.type))) {
    const pattern = r.type === 'user-agent' ? `[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '${r.value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}']` : `[${r.type === 'ipv4-cidr' ? 'ipv4-addr' : r.type}:value = '${r.value}']`;
    const ind = { type: 'indicator', spec_version: '2.1', id: 'indicator--' + uuid(), created: now, modified: now, created_by_ref: ident.id, name: `${r.type} ${r.value}`.slice(0, 200), description: `Seen ${r.hits} times attacking the NovaGear shop (${[...r.attacks].join(', ') || 'brain action'}); verdicts: ${[...r.verdicts].join(', ')}.`, indicator_types: ['malicious-activity'], pattern, pattern_type: 'stix', valid_from: new Date(r.first).toISOString(), labels: [...r.incidents] };
    objs.push(ind);
    for (const t of r.techniques) {
      if (!aps.has(t)) { const ap = { type: 'attack-pattern', spec_version: '2.1', id: 'attack-pattern--' + uuid(), created: now, modified: now, name: t, external_references: [{ source_name: 'mitre-attack', external_id: t, url: `https://attack.mitre.org/techniques/${t.replace('.', '/')}/` }] }; aps.set(t, ap); objs.push(ap); }
      objs.push({ type: 'relationship', spec_version: '2.1', id: 'relationship--' + uuid(), created: now, modified: now, relationship_type: 'indicates', source_ref: ind.id, target_ref: aps.get(t).id });
    }
  }
  return JSON.stringify({ type: 'bundle', id: 'bundle--' + uuid(), objects: objs }, null, 2);
}
function viewIntel() {
  const { $, esc, t } = C();
  const v = $('#view');
  v.innerHTML = `<div class="panel pad" style="margin-bottom:14px;display:flex;gap:12px;align-items:center"><div style="flex:1"><b>Indicators of compromise</b> <span class="muted">· extracted from requests Sentinel stopped, requests that breached the shop, and the brain's actions. Export to <a href="https://github.com/MISP/MISP" target="_blank" rel="noopener">MISP</a> or <a href="https://github.com/OpenCTI-Platform/opencti" target="_blank" rel="noopener">OpenCTI</a> as STIX 2.1, or to any SIEM blocklist as CSV.</span></div><button class="btn small" id="csv">Export CSV</button><button class="btn small primary" id="stix">Export STIX 2.1</button></div>
  <div class="grid g4" id="ik" style="margin-bottom:14px"></div><div class="panel scroll" style="max-height:640px" id="il"></div>`;
  $('#csv').onclick = () => { const l = iocs(); dl('sentinel-iocs.csv', 'type,value,first_seen,last_seen,hits,verdicts,attacks,techniques,incidents\n' + l.map(r => [r.type, r.value, new Date(r.first).toISOString(), new Date(r.last).toISOString(), r.hits, [...r.verdicts].join(' '), [...r.attacks].join(' '), [...r.techniques].join(' '), [...r.incidents].join(' ')].map(x => `"${String(x).replace(/"/g, '""')}"`).join(',')).join('\n') + '\n', 'text/csv'); };
  $('#stix').onclick = () => dl('sentinel-iocs.stix.json', stix(iocs()), 'application/json');
  let last = -1;
  return {
    update() {
      const n = C().S.events.length + C().S.actions.length; if (n === last) return; last = n;
      const l = iocs();
      const by = k => l.filter(r => r.type === k).length;
      $('#ik').innerHTML = [['Hostile IPv4 addresses', by('ipv4-addr')], ['Networks', by('ipv4-cidr')], ['Tool user agents', by('user-agent')], ['Client fingerprints', by('client-fingerprint')]].map(([k, n2]) => `<div class="panel kpi"><div class="l">${k}</div><div class="v">${n2}</div></div>`).join('');
      $('#il').innerHTML = table(['Type', 'Value', 'First seen', 'Last seen', '#Hits', 'Verdicts', 'Attacks', 'ATT&CK', 'Incidents'], l.map(r => `<tr><td><span class="pill mute">${r.type}</span></td><td class="mono trunc" style="max-width:340px" title="${esc(r.value)}">${esc(r.value)}</td><td class="mono">${t(r.first)}</td><td class="mono">${t(r.last)}</td><td class="n">${r.hits}</td><td style="font-size:12px">${esc([...r.verdicts].join(', '))}</td><td style="font-size:12px">${esc([...r.attacks].map(C().attackName).join(', '))}</td><td class="mono" style="font-size:12px">${esc([...r.techniques].join(' '))}</td><td class="mono" style="font-size:12px">${esc([...r.incidents].join(' '))}</td></tr>`), 'No indicators yet. Launch an attack.');
    },
  };
}

// -------------------------------------------------------------------- cases
function viewCases(arg) {
  const { $, esc, t, api, S } = C();
  const v = $('#view');
  const load = () => api('/api/cases').then(r => r.json()).then(j => { S.cases = j; C().soon(); });
  load();
  v.addEventListener('change', async e => {
    const el = e.target.closest('[data-case]'); if (!el) return;
    const body = { id: el.dataset.case };
    if (el.dataset.f === 'status') body.status = el.value;
    if (el.dataset.f === 'assignee') body.assignee = el.value;
    if (el.dataset.f === 'task') { body.task = Number(el.dataset.i); body.done = el.checked; }
    const r = await api('/api/cases/update', body);
    if (!r.ok) { alert((await r.json()).error); load(); }
  });
  v.addEventListener('click', async e => {
    const b = e.target.closest('[data-note]'); if (!b) return;
    const ta = v.querySelector(`textarea[data-for="${b.dataset.note}"]`);
    if (!ta.value.trim()) return;
    const r = await api('/api/cases/update', { id: b.dataset.note, note: ta.value });
    if (!r.ok) alert((await r.json()).error); else ta.value = '';
  });
  let lastSig = '';
  return {
    update() {
      const cs = C().S.cases || [];
      const sig = JSON.stringify(cs.map(c => [c.id, c.updated]));
      if (sig === lastSig) return; lastSig = sig;
      const ro = C().S.me && C().S.me.role === 'demo';
      const sel = arg && cs.find(c => c.id === arg);
      if (!sel) {
        v.innerHTML = `<div class="panel pad" style="margin-bottom:14px"><b>Cases</b> <span class="muted">· one case per incident, opened by the brain the moment it acts, with an analyst checklist, assignee and notes. Modelled on <a href="https://github.com/TheHive-Project/TheHive" target="_blank" rel="noopener">TheHive</a>'s case / task / observable workflow.${ro ? ' The demo account can read cases; analysts can work them.' : ''}</span></div>
        <div class="panel">${table(['Case', 'Title', 'Severity', 'Status', 'Assignee', 'Tasks', 'Notes', 'Opened', 'Updated'], cs.slice().reverse().map(c => `<tr style="cursor:pointer" onclick="location.hash='#/cases/${c.id}'"><td class="mono"><a href="#/cases/${c.id}">${c.id}</a></td><td>${esc(c.title)}</td><td><span class="pill ${c.severity.toLowerCase()}">${c.severity}</span></td><td><span class="pill ${c.status === 'resolved' ? 'ok' : c.status === 'false-positive' ? 'mute' : c.status === 'in-progress' ? 'info' : 'warn'}">${c.status}</span></td><td>${esc(c.assignee || '—')}</td><td class="n">${c.tasks.filter(x => x.done).length}/${c.tasks.length}</td><td class="n">${c.notes.length}</td><td class="mono">${t(c.created)}</td><td class="mono">${t(c.updated)}</td></tr>`), 'No cases yet. The brain opens one with its first action on an incident.')}</div>`;
        return;
      }
      const inc = (C().S.brain.incidents || []).find(i => i.id === sel.id);
      v.innerHTML = `<div style="display:flex;gap:8px;margin-bottom:14px"><a class="btn small" href="#/cases">← All cases</a><a class="btn small" href="#/incidents/${sel.id}">Open incident</a><a class="btn small" href="#/intel">IOCs</a></div>
      <div class="grid g31"><div class="grid" style="align-content:start">
        <div class="panel pad"><div class="faint mono">${sel.id} · run ${esc(sel.run)}</div><h2 style="margin:6px 0">${esc(sel.title)}</h2>
          <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center"><span class="pill ${sel.severity.toLowerCase()}">${sel.severity}</span>
          <select data-case="${sel.id}" data-f="status" ${ro ? 'disabled' : ''} style="width:auto;margin:0">${['new', 'in-progress', 'resolved', 'false-positive'].map(s => `<option ${s === sel.status ? 'selected' : ''}>${s}</option>`).join('')}</select>
          <input data-case="${sel.id}" data-f="assignee" value="${esc(sel.assignee)}" placeholder="assignee" ${ro ? 'disabled' : ''} style="width:180px;margin:0"></div></div>
        <div class="panel"><header><h3>Tasks</h3></header><div class="pad">${sel.tasks.map((x, i) => `<label style="display:flex;gap:10px;padding:6px 0;align-items:center"><input type="checkbox" data-case="${sel.id}" data-f="task" data-i="${i}" ${x.done ? 'checked' : ''} ${ro ? 'disabled' : ''}><span style="${x.done ? 'text-decoration:line-through;color:var(--faint)' : ''}">${esc(x.t)}</span></label>`).join('')}</div></div>
        <div class="panel"><header><h3>Notes</h3></header><div class="pad">${sel.notes.map(n => `<div style="padding:8px 0;border-bottom:1px solid var(--line)"><div class="faint" style="font-size:12px">${t(n.ts)} UTC · ${esc(n.who)}</div><div>${esc(n.text)}</div></div>`).join('')}
          ${ro ? '' : `<textarea class="in" data-for="${sel.id}" rows="3" placeholder="Add a note" style="margin-top:10px"></textarea><button class="btn small primary" data-note="${sel.id}">Add note</button>`}</div></div></div>
        <div class="grid" style="align-content:start"><div class="panel"><header><h3>Observables</h3></header><div class="pad mono" style="font-size:12px;line-height:1.8">${inc ? inc.sources.map(s => `ip: ${esc(s)}`).join('<br>') + '<br>' + inc.fps.map(f => `fingerprint: ${esc(f)}`).join('<br>') : '<span class="faint">Incident not in the current run.</span>'}</div></div>
          ${inc ? `<div class="panel"><header><h3>Brain actions</h3></header><div class="pad">${C().S.actions.filter(a => a.incident === sel.id).map(a => `<div class="mathline">${t(a.ts)} ${esc(a.kind)} ${esc(a.target)} (${a.confidence})</div>`).join('')}</div></div>` : ''}</div></div>`;
    },
  };
}

// ------------------------------------------------------------ ATT&CK matrix
const TACTICS = [
  ['Reconnaissance', ['T1595.003']], ['Initial Access', ['T1190', 'T1189', 'T1566.002']], ['Execution', ['T1059.004']], ['Persistence', ['T1505.003']],
  ['Credential Access', ['T1110.001', 'T1110.004']], ['Discovery', ['T1083']], ['Collection', ['T1213']], ['Impact', ['T1499.002']],
];
const TNAME = { 'T1595.003': 'Active Scanning: Wordlist Scanning', T1190: 'Exploit Public-Facing Application', T1189: 'Drive-by Compromise', 'T1566.002': 'Phishing: Spearphishing Link', 'T1059.004': 'Command and Scripting Interpreter: Unix Shell', 'T1505.003': 'Server Software Component: Web Shell', 'T1110.001': 'Brute Force: Password Guessing', 'T1110.004': 'Brute Force: Credential Stuffing', T1083: 'File and Directory Discovery', T1213: 'Data from Information Repositories', 'T1499.002': 'Endpoint DoS: Service Exhaustion Flood' };
function viewMatrix() {
  const { $, esc, ATTACKS } = C();
  const v = $('#view');
  return {
    update() {
      const m = C().metrics();
      v.innerHTML = `<div class="panel pad" style="margin-bottom:14px"><b>MITRE ATT&amp;CK coverage</b> <span class="muted">· the techniques the attack lab exercises, grouped by tactic, coloured by what happened in this run. Green: every request stopped. Red: at least one request breached the shop. Grey: not run yet. Technique ids link to attack.mitre.org.</span></div>
      <div class="grid" style="grid-template-columns:repeat(${TACTICS.length},minmax(150px,1fr));overflow-x:auto">${TACTICS.map(([tac, techs]) => `<div><div class="faint" style="font-size:11px;letter-spacing:1px;text-transform:uppercase;padding:6px 4px;border-bottom:2px solid var(--line2);margin-bottom:8px">${esc(tac)}</div>${techs.map(tq => {
        const atks = ATTACKS.filter(a => a.attack === tq);
        const gs = atks.map(a => m.stages[a.id]).filter(Boolean);
        const sent = gs.reduce((n, g) => n + g.sent, 0), br = gs.reduce((n, g) => n + g.compromised, 0), st = gs.reduce((n, g) => n + g.blocked + g.dropped + g.challenged, 0);
        const cls = !sent ? 'var(--line2)' : br ? 'rgba(244,63,94,.55)' : 'rgba(34,197,94,.5)';
        return `<div style="border:1px solid ${cls};background:${!sent ? 'transparent' : br ? 'rgba(244,63,94,.08)' : 'rgba(34,197,94,.07)'};border-radius:10px;padding:10px;margin-bottom:8px"><a class="mono" href="https://attack.mitre.org/techniques/${tq.replace('.', '/')}/" target="_blank" rel="noopener" style="font-size:11.5px">${tq}</a><div style="font-weight:600;font-size:12.5px;margin:2px 0 6px">${esc(TNAME[tq])}</div>${atks.map(a => `<div class="faint" style="font-size:11.5px">· ${esc(a.name)}</div>`).join('')}${sent ? `<div style="margin-top:6px;font-size:11.5px"><span class="pill ${br ? 'bad' : 'ok'}">${br ? br + ' breached' : 'all stopped'}</span> <span class="faint">${st}/${sent} stopped</span></div>` : ''}</div>`;
      }).join('')}</div>`).join('')}</div>`;
    },
  };
}

// --------------------------------------------------------------- resources
function viewResources() {
  const { $, esc, fmt } = C();
  const v = $('#view');
  v.innerHTML = '<div class="empty">Loading…</div>';
  fetch('/assets/resources.json').then(r => r.json()).then(d => {
    v.innerHTML = `<div class="panel pad" style="margin-bottom:14px"><b>Open-source resources</b> <span class="muted">· the SOC tools Sentinel exports to, the references its attack lab is built from, and the GitHub topics behind this project (OSCP, social engineering, Cisco networking). Stars and archive status were read from the GitHub API on <b>${esc(d.checked)}</b>.</span></div>
    ${d.groups.map(g => `<div class="panel" style="margin-bottom:14px"><header><h3>${esc(g.name)}</h3><span class="hint">${esc(g.why)}</span><div class="grow"></div>${g.topic ? `<a class="btn small" href="https://github.com/topics/${esc(g.topic)}" target="_blank" rel="noopener">github.com/topics/${esc(g.topic)} ↗</a>` : ''}</header>
      <div class="grid pad" style="grid-template-columns:repeat(auto-fill,minmax(300px,1fr))">${g.items.map(it => `<a class="tier-card" href="https://github.com/${esc(it.repo)}" target="_blank" rel="noopener" style="gap:6px;padding:14px">
        <div style="display:flex;gap:8px;align-items:center"><svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor" style="opacity:.8"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg><b class="mono" style="font-size:12.5px;color:var(--text)">${esc(it.repo)}</b></div>
        <div style="display:flex;gap:6px;flex-wrap:wrap"><span class="pill mute">★ ${fmt(it.stars)}</span><span class="pill mute">${esc(it.license)}</span>${it.archived ? '<span class="pill warn">archived</span>' : ''}</div>
        <div style="color:#c3cfdc;font-size:13px">${esc(it.desc)}</div><div class="faint" style="font-size:12px"><b style="color:var(--muted)">With Sentinel:</b> ${esc(it.link)}</div></a>`).join('')}</div></div>`).join('')}
    <p class="credit">${esc(d.note)}</p>`;
  }).catch(() => { v.innerHTML = '<div class="empty">Could not load resources.json.</div>'; });
  return { update() {} };
}

// ---------------------------------------------------------- architecture
const CONTROLS = [
  ['Govern', 'Roles and access', 'Demo (read-only), analyst, admin; separate admin portal', 'done'],
  ['Govern', 'Audit trail', 'Every sign-in, run, approval, rollback and case change is logged', 'done'],
  ['Identify', 'Asset and attack-surface inventory', 'Shop endpoints catalogued in the attack lab; no automatic discovery', 'partial'],
  ['Identify', 'Threat model', 'docs/THREAT_MODEL.md; ATT&CK mapping per attack', 'done'],
  ['Protect', 'Origin isolation', 'Shop has no public route; only reachable through Sentinel', 'done'],
  ['Protect', 'Layer-7 inspection', '4 analysers + extended rules, dual-parse check, anomaly scoring', 'done'],
  ['Protect', 'Edge DDoS and managed rules', "Cloudflare's network in front of the Worker", 'done'],
  ['Protect', 'Credential storage', 'PBKDF2-SHA256, 100,000 rounds; HMAC-signed HttpOnly cookies', 'done'],
  ['Protect', 'Rate limiting and account protection', 'Brain rate-limits sources and protects accounts under brute force', 'done'],
  ['Protect', 'Open-redirect protection', 'No signature yet: the lab shows it succeeding', 'gap'],
  ['Protect', 'TLS client fingerprinting (JA3/JA4)', 'Needs Cloudflare Bot Management (paid); header-shape fingerprint used instead', 'gap'],
  ['Detect', 'Signature detection', 'Inline, per request, rule ids recorded', 'done'],
  ['Detect', 'Behavioural detection', 'Flood, DDoS, brute force, stuffing, scraping, recon', 'done'],
  ['Detect', 'Ground-truth breach detection', 'The application reports successful exploits', 'done'],
  ['Detect', 'Portable detections', 'Sigma rules exported', 'done'],
  ['Respond', 'Autonomous containment', 'Block, challenge, rate-limit, protect account; confidence-gated', 'done'],
  ['Respond', 'Human-in-the-loop guardrails', 'Network blocks need approval; allowlist; monitor-only switch; rollback', 'done'],
  ['Respond', 'Alerting', 'Tiered P1–P4, live console, desktop, Telegram', 'done'],
  ['Respond', 'Case management', 'One case per incident with tasks and notes', 'done'],
  ['Respond', 'Threat-intel sharing', 'IOC export as CSV and STIX 2.1', 'done'],
  ['Recover', 'Evidence and forensics', 'Event log (JSONL), pcapng, Zeek-format logs, incident PDF', 'done'],
  ['Recover', 'Action expiry and rollback', 'Every action expires; analysts can roll back', 'done'],
  ['Recover', 'Backup and restore of console data', 'Durable Object storage only; no off-platform backup', 'gap'],
];
function viewArchitecture() {
  const { $, esc } = C();
  const v = $('#view');
  const box = (x, y, w, h, title, lines, accent) => `<g><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10" fill="${accent ? 'rgba(34,211,238,.08)' : '#0b121c'}" stroke="${accent ? '#22d3ee' : '#2a3a52'}" stroke-width="${accent ? 1.6 : 1.1}"/><text x="${x + w / 2}" y="${y + 22}" text-anchor="middle" fill="#e2e8f0" font-size="13" font-weight="600">${title}</text>${lines.map((l, i) => `<text x="${x + w / 2}" y="${y + 41 + i * 15}" text-anchor="middle" fill="#8392a7" font-size="11">${l}</text>`).join('')}</g>`;
  const arrow = (d, label, lx, ly, color = '#56647a') => `<path d="${d}" fill="none" stroke="${color}" stroke-width="1.3" marker-end="url(#ar)"/>${label ? `<text x="${lx}" y="${ly}" fill="#8392a7" font-size="10.5">${label}</text>` : ''}`;
  v.innerHTML = `<div class="panel pad" style="margin-bottom:14px"><b>Security architecture</b> <span class="muted">· how a request travels, where each trust boundary is, which control acts where, and an honest list of what is not covered.</span></div>
  <div class="panel pad"><svg viewBox="0 0 1100 560" style="width:100%;height:auto" role="img" aria-label="Sentinel security architecture">
    <defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#56647a"/></marker></defs>
    <rect x="200" y="20" width="560" height="380" rx="14" fill="none" stroke="#f59e0b" stroke-dasharray="5 5"/><text x="212" y="40" fill="#fbbf24" font-size="11">TRUST BOUNDARY · Cloudflare account (Workers, Durable Objects, secrets)</text>
    <rect x="560" y="150" width="190" height="240" rx="12" fill="none" stroke="#22c55e" stroke-dasharray="4 4"/><text x="572" y="168" fill="#4ade80" font-size="11">PRIVATE · no public route</text>
    ${box(20, 110, 150, 80, 'Internet', ['shoppers, attackers,', 'your curl'])}
    ${box(20, 250, 150, 80, 'SOC team', ['console, admin portal,', 'phone alerts'])}
    ${box(220, 60, 160, 80, 'Cloudflare edge', ['TLS, DDoS protection,', 'managed rules'])}
    ${box(220, 170, 320, 120, 'Sentinel edge Worker', ['sessions and roles (HMAC cookies)', 'brain enforcement: drop / challenge', 'engine: normalise → analysers → rules', 'forwards allowed requests only'], true)}
    ${box(220, 310, 320, 80, 'Durable Object (SQLite)', ['event log · brain state · cases', 'alerts · audit · users'])}
    ${box(575, 190, 160, 90, 'NovaGear shop', ['separate Worker', 'reports breaches', '(ground truth)'])}
    ${box(575, 300, 160, 70, 'Shop store', ['reviews (Durable Object)'])}
    ${box(800, 60, 270, 80, 'Response brain (Go → WebAssembly)', ['noisy-OR confidence, guardrails,', 'actions expire, humans approve /24'])}
    ${box(800, 170, 270, 80, 'Alerting', ['WebSocket to every console,', 'desktop notifications, Telegram'])}
    ${box(800, 280, 270, 110, 'Exports', ['pcapng → Wireshark / Arkime', 'Zeek logs, JSONL → SIEM / Wazuh', 'Sigma → pySigma, STIX → MISP / OpenCTI', 'incident report PDF'])}
    ${box(220, 440, 520, 90, 'Build and supply chain (GitHub)', ['CI: vet, race tests, fuzzing, CRS comparison, GoTestWAF, attack lab against the edge', 'release: goreleaser, cosign keyless signing, build provenance; Dependabot; Scorecard'])}
    ${arrow('M170 150 H215 V100', 'HTTPS', 178, 142)}
    ${arrow('M300 140 V165', '', 0, 0)}
    ${arrow('M540 230 H570', 'service binding', 470, 222)}
    ${arrow('M655 280 V295', '', 0, 0)}
    ${arrow('M380 290 V305', 'every verdict', 388, 302)}
    ${arrow('M540 350 H600 V350', '', 0, 0)}
    ${arrow('M540 200 H780 V100 H795', 'events', 700, 112)}
    ${arrow('M540 260 H790 V210 H795', 'decisions', 720, 205)}
    ${arrow('M540 370 H790 V335 H795', 'exports', 735, 330)}
    ${arrow('M170 290 H215', 'WebSocket', 168, 282)}
  </svg></div>
  <div class="grid g2" style="margin-top:14px">
    <div class="panel"><header><h3>Controls by NIST CSF 2.0 function</h3><div class="grow"></div><span class="hint">${CONTROLS.filter(c => c[3] === 'done').length} in place · ${CONTROLS.filter(c => c[3] === 'partial').length} partial · ${CONTROLS.filter(c => c[3] === 'gap').length} gaps</span></header>
      ${table(['Function', 'Control', 'How', 'Status'], CONTROLS.map(([f, c, h, st]) => `<tr><td>${esc(f)}</td><td><b>${esc(c)}</b></td><td class="muted" style="font-size:12.5px">${esc(h)}</td><td><span class="pill ${st === 'done' ? 'ok' : st === 'partial' ? 'warn' : 'bad'}">${st === 'done' ? 'in place' : st}</span></td></tr>`))}</div>
    <div class="grid" style="align-content:start">
      <div class="panel"><header><h3>Request path</h3></header><div class="pad"><ol style="margin:0;padding-left:20px;line-height:1.7">
        <li>Cloudflare terminates TLS and applies its DDoS protection and managed rules.</li>
        <li>The Sentinel edge asks the brain first: is this source, fingerprint or account under an action? If so: drop or challenge.</li>
        <li>The engine extracts every input, normalises it, reads bodies several ways (dual-parse), runs the analysers and rules, and scores the request.</li>
        <li>Blocked requests get a 403 with a reference id. Allowed requests go to the shop over the private binding.</li>
        <li>The shop answers; if a payload would have worked, it says so in a header that Sentinel records and strips.</li>
        <li>Every request becomes one event: the console, brain, cases, logs and exports all read that one log.</li></ol></div></div>
      <div class="panel"><header><h3>What an attacker could still do</h3></header><div class="pad"><ul style="margin:0;padding-left:20px;line-height:1.7;color:#c3cfdc">
        <li>Open redirects succeed today (no signature).</li>
        <li>A slow, low-volume attacker under every threshold is only seen by signatures.</li>
        <li>Header-shape fingerprints can be changed by a careful bot; TLS fingerprints (JA3/JA4) need a paid Cloudflare plan.</li>
        <li>The demo's attacker addresses are simulated; real deployments see real client IPs.</li></ul></div></div>
    </div></div>`;
  return { update() {} };
}
