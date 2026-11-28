// Runs selected attacks against a Sentinel edge and prints what the edge
// recorded, per attack. Same catalogue and sender as the console's attack lab.
//
// Usage: node scripts/run-attack.mjs <base-url> <admin-password> [options]
//   --attacks sqli,xss,...   attack ids (default: every attack)
//   --preset campaign        or a preset from attacks.js
//   --off                    protection OFF for this run (shows what would happen)
//   --speed 1                time scale (1 = real time)
//   --assert                 exit 1 unless the defence held (CI)
import { ATTACKS, PRESETS, buildPlan, runPlan } from '../public/assets/attacks.js';

const args = process.argv.slice(2);
const base = (args[0] || 'http://127.0.0.1:8787').replace(/\/$/, '');
const pass = args[1];
const opt = k => { const i = args.indexOf('--' + k); return i > 0 ? args[i + 1] : undefined; };
if (!pass || pass.startsWith('--')) { console.error('usage: run-attack.mjs <base> <admin-password> [--attacks a,b] [--preset p] [--off] [--speed n] [--assert]'); process.exit(2); }
const ids = opt('attacks') ? opt('attacks').split(',') : opt('preset') ? PRESETS.find(p => p.id === opt('preset')).attacks : ATTACKS.map(a => a.id);
const mode = args.includes('--off') ? 'monitor' : 'protect';
const speed = Number(opt('speed') || 1);
if (!(speed > 0)) { console.error('--speed must be a positive number'); process.exit(2); }

const login = await fetch(base + '/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ user: 'admin', pass, portal: 'admin' }) });
if (!login.ok) { console.error('login failed', login.status, await login.text()); process.exit(1); }
const cookie = login.headers.get('set-cookie').split(';')[0];
const api = (p, body) => fetch(base + p, { method: body ? 'POST' : 'GET', headers: { cookie, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });

const start = await (await api('/api/run/start', { mode, attacks: ids })).json();
if (!start.token) { console.error(start); process.exit(1); }
const plan = buildPlan(ids);
const t0 = Date.now();
console.log(`run ${start.run} · protection ${mode === 'monitor' ? 'OFF' : 'ON'} · ${ids.length} attack(s) · ${plan.length} requests`);
const edge = {};
await runPlan({ base, token: start.token, plan, speed, onResult: (item, status, verdict) => { if (status === 403 && !verdict) edge[item.attack] = (edge[item.attack] || 0) + 1; } });
await api('/api/run/stop', {});
await new Promise(r => setTimeout(r, 1500));

const evs = (await (await api(`/api/events.jsonl?run=${start.run}`)).text()).trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
const ov = await (await api('/api/admin/overview')).json();
const blank = () => ({ sent: 0, allowed: 0, blocked: 0, dropped: 0, challenged: 0, would_block: 0, compromised: 0 });
const table = {};
for (const e of evs) {
  const r = table[e.attack || (e.role === 'user' ? 'users' : 'external')] ??= blank();
  r.sent++; r[e.verdict]++; if (e.would_block) r.would_block++; if (e.compromised) r.compromised++;
}
for (const [k, n] of Object.entries(edge)) (table[k] ??= blank()).cf_edge = n;
console.table(table);
console.log('brain actions:');
for (const a of ov.brain.actions || []) if (a.kind !== 'expired') console.log(`  +${((a.ts - t0) / 1000).toFixed(1)}s ${a.tier} ${a.kind} ${a.target} conf=${a.confidence} — ${a.reason}`);

if (args.includes('--assert')) {
  const users = table.users || blank();
  const known = new Set(['redirect']); // documented gap: no open-redirect signature yet
  const breached = Object.entries(table).filter(([k, r]) => k !== 'users' && r.compromised > 0).map(([k]) => k);
  const checks = [
    ['every real-user request allowed', users.sent > 0 && users.allowed === users.sent],
    ['no attack compromised the shop (documented gaps excepted)', breached.every(k => known.has(k))],
  ];
  let ok = true;
  for (const [name, p] of checks) { console.log(`${p ? 'PASS' : 'FAIL'}  ${name}`); ok &&= p; }
  if (breached.length) console.log('breached:', breached.join(', '));
  if (process.env.GITHUB_STEP_SUMMARY) {
    const fs = await import('node:fs');
    const rows = Object.entries(table).map(([k, r]) => `| ${k} | ${r.sent} | ${r.allowed} | ${r.blocked} | ${r.dropped} | ${r.challenged} | ${r.compromised} |`).join('\n');
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Attack lab against the edge (wrangler dev, protection ${mode === 'monitor' ? 'OFF' : 'ON'})\n\n| attack | sent | allowed | blocked | dropped | challenged | compromised |\n|---|---|---|---|---|---|---|\n${rows}\n\n${checks.map(([n, p]) => `- ${p ? '✅' : '❌'} ${n}`).join('\n')}\n`);
  }
  process.exit(ok ? 0 : 1);
}
