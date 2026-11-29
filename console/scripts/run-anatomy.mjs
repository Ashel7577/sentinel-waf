// Replays attacks through the attack-anatomy sandbox (POST /api/anatomy),
// the same calls the console's Attack anatomy view makes, and prints what
// each layer did. The sandbox never touches the live run.
//
// Usage: node scripts/run-anatomy.mjs <base-url> [options]
//   --attacks sqli,xss,...   attack ids (default: every attack)
//   --off                    protection OFF (decisions recorded, nothing enforced)
//   --assert                 exit 1 unless, with protection ON, a fresh source
//                            repeating the attack compromises nothing (CI)
import { ATTACKS } from '../public/assets/attacks.js';

const args = process.argv.slice(2);
const base = (args[0] || 'http://127.0.0.1:8787').replace(/\/$/, '');
const opt = k => { const i = args.indexOf('--' + k); return i > 0 ? args[i + 1] : undefined; };
const ids = opt('attacks') ? opt('attacks').split(',') : ATTACKS.map(a => a.id);
const mode = args.includes('--off') ? 'monitor' : 'protect';

const login = await fetch(base + '/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ user: 'demo', pass: 'sentinel-demo' }) });
if (!login.ok) { console.error('login failed', login.status); process.exit(1); }
const cookie = login.headers.get('set-cookie').split(';')[0];
const call = async body => {
  for (let tries = 0; ; tries++) {
    const r = await fetch(base + '/api/anatomy', { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (r.status === 429 && tries < 8) { await new Promise(res => setTimeout(res, 8000)); continue; }
    const j = await r.json();
    if (!r.ok) throw new Error(`${r.status} ${j.message || j.error}`);
    return j;
  }
};

const rows = {};
let failed = false;
for (const id of ids) {
  const steps = [];
  let res = await call({ attack: id, mode, reset: true, from: 0 });
  steps.push(...res.steps);
  while (res.next !== null) { res = await call({ attack: id, mode, from: res.next }); steps.push(...res.steps); }
  const verify = await call({ attack: id, mode, verify: true });
  const by = k => steps.filter(s => s.layer === k).length;
  const firstStop = steps.find(s => s.verdict !== 'allowed');
  const acts = steps.flatMap(s => s.actions);
  const fresh = verify.steps;
  rows[id] = {
    sent: steps.length, signatures: by('signatures'), patch: by('virtual-patch'), ownership: by('ownership'), brain: by('brain'),
    reached: steps.filter(s => s.verdict === 'allowed').length, breached: steps.filter(s => s.compromised).length,
    first_stop: firstStop ? `#${steps.indexOf(firstStop) + 1}` : '—', decisions: [...new Set(acts.map(a => a.kind))].join(' ') || '—',
    patches: (verify.state.patches || []).map(p => p.id + (p.active ? '' : '?')).join(' ') || '—',
    fresh_breached: fresh.filter(s => s.compromised).length + '/' + fresh.length,
  };
  if (mode === 'protect' && fresh.some(s => s.compromised)) failed = true;
}
console.log(`attack anatomy sandbox · protection ${mode === 'monitor' ? 'OFF' : 'ON'} · learned baseline from the shopper model`);
console.table(rows);
if (args.includes('--assert')) {
  console.log(`${failed ? 'FAIL' : 'PASS'}  a fresh source repeating each attack compromised nothing`);
  process.exit(failed ? 1 : 0);
}
