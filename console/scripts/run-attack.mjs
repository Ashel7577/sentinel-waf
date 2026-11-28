// Runs the live attack against a Sentinel edge from the command line and
// prints what the edge recorded: per-stage verdicts and every brain action.
// Usage: node scripts/run-attack.mjs <base-url> <admin-password> [speed]
import { buildPlan, runPlan } from '../public/assets/attack.js';

const base = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/$/, '');
const pass = process.argv[3];
const speed = Number(process.argv[4] || 1);
if (!pass) { console.error('usage: run-attack.mjs <base> <admin-password> [speed]'); process.exit(2); }

const login = await fetch(base + '/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ user: 'admin', pass, portal: 'admin' }) });
if (!login.ok) { console.error('login failed', login.status, await login.text()); process.exit(1); }
const cookie = login.headers.get('set-cookie').split(';')[0];
const api = (p, body) => fetch(base + p, { method: body ? 'POST' : 'GET', headers: { cookie, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });

const start = await (await api('/api/run/start', {})).json();
if (!start.token) { console.error(start); process.exit(1); }
console.log('run', start.run);
const plan = buildPlan();
const t0 = Date.now();
let n = 0;
const edge = {};
await runPlan({ base, token: start.token, plan, speed, onResult: (item, status, verdict) => { if (status === 403 && !verdict) edge[item.stage] = (edge[item.stage] || 0) + 1; if (++n % 50 === 0) process.stdout.write(`  ${n}/${plan.length} sent, ${((Date.now() - t0) / 1000).toFixed(0)} s\n`); } });
// let the brain's verify window close incidents
await new Promise(r => setTimeout(r, 50_000));

const evs = (await (await api(`/api/events.jsonl?run=${start.run}`)).text()).trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
const ov = await (await api('/api/admin/overview')).json();
const stageOf = e => e.role === 'user' ? 'users' : /Nikto/.test(e.ua) ? 'recon' : /sqlmap/.test(e.ua) ? 'sqli' : /python-requests/.test(e.ua) ? 'stuffing' : e.src === '192.0.2.15' ? 'exploit' : 'other';
const table = {};
for (const e of evs) {
  const st = stageOf(e);
  table[st] ??= { sent: 0, allowed: 0, blocked: 0, dropped: 0, challenged: 0, compromised: 0 };
  table[st].sent++; table[st][e.verdict]++; if (e.compromised) table[st].compromised++;
}
console.log('\nrecorded events:', evs.length, 'of', plan.length, 'planned');
console.table(table);
if (Object.keys(edge).length) console.log('stopped by Cloudflare edge before reaching Sentinel (not in the event log):', edge);
console.log('\nbrain actions:');
for (const a of ov.brain.actions || []) console.log(`  #${a.id} +${((a.ts - evs[0].ts) / 1000).toFixed(1)}s ${a.tier} ${a.kind} ${a.target} conf=${a.confidence} ${a.incident} — ${a.reason}`);
console.log('\nincidents:');
for (const i of ov.brain.incidents || []) console.log(`  ${i.id} ${i.title} [${i.status}] conf=${i.confidence} sources=${i.sources.length}`);

// --assert: fail (exit 1) unless the defence held. Used by CI.
if (process.argv.includes('--assert')) {
  const users = table.users || { sent: 0, allowed: 0 };
  const compromised = Object.values(table).reduce((n, r) => n + r.compromised, 0);
  const kinds = new Set((ov.brain.actions || []).map(a => a.kind));
  const checks = [
    ['every real-user request allowed', users.sent > 0 && users.allowed === users.sent],
    ['no request compromised the app', compromised === 0],
    ['brain blocked at least one source', kinds.has('block-ip')],
    ['brain challenged the stuffing bot', kinds.has('challenge-fp')],
    ['brain asked a human for the network block', kinds.has('recommend-block-net')],
    ['every incident contained', (ov.brain.incidents || []).every(i => i.status === 'contained')],
  ];
  let ok = true;
  for (const [name, pass] of checks) { console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}`); ok &&= pass; }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const fs = await import('node:fs');
    const rows = Object.entries(table).map(([k, r]) => `| ${k} | ${r.sent} | ${r.allowed} | ${r.blocked} | ${r.dropped} | ${r.challenged} | ${r.compromised} |`).join('\n');
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Live attack against the Sentinel edge (wrangler dev)\n\n| actor | sent | allowed | blocked | dropped | challenged | compromised |\n|---|---|---|---|---|---|---|\n${rows}\n\n${(ov.brain.actions || []).map(a => `- ${a.tier} **${a.kind}** \`${a.target}\` confidence ${a.confidence}: ${a.reason}`).join('\n')}\n\n${checks.map(([n, p]) => `- ${p ? '✅' : '❌'} ${n}`).join('\n')}\n`);
  }
  process.exit(ok ? 0 : 1);
}
