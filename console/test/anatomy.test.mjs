// Checks the data behind the Attack anatomy view and the positive model's
// parameter extraction. Run with: node --test console/test/
import test from 'node:test';
import assert from 'node:assert/strict';
import { ATTACKS, baselineTraffic, paramsOf, userTraffic } from '../public/assets/attacks.js';
import { KB, LAYERS, OWASP25 } from '../public/assets/anatomy-kb.js';
import { EXPLAIN, KILLCHAIN } from '../public/assets/explain.js';

test('every attack has a complete anatomy entry', () => {
  for (const a of ATTACKS) {
    const k = KB[a.id];
    assert.ok(k, `no KB entry for ${a.id}`);
    assert.ok(k.vuln && k.fix && k.detect && k.residual, `incomplete KB entry for ${a.id}`);
    assert.ok(k.cwe.length && k.cwe.every(c => /^CWE-\d+$/.test(c)), `bad CWE for ${a.id}`);
    assert.ok(k.capec.every(c => /^CAPEC-\d+$/.test(c)), `bad CAPEC for ${a.id}`);
    assert.ok(!k.owasp || OWASP25[k.owasp], `unknown OWASP id for ${a.id}`);
    assert.ok(k.layers.length && k.layers.every(l => LAYERS[l]), `unknown layer for ${a.id}`);
    assert.ok(EXPLAIN[a.id] && KILLCHAIN[a.id], `no explanation or kill-chain phase for ${a.id}`);
  }
  assert.deepEqual(Object.keys(KB).sort(), ATTACKS.map(a => a.id).sort(), 'KB has entries for attacks that do not exist');
});

test('paramsOf reads query, form and JSON, and never keeps secrets', () => {
  assert.deepEqual(paramsOf('/api/products?id=3', '', ''), { id: '3' });
  assert.deepEqual(paramsOf('/login', 'email=a%40b.co&password=hunter2', 'application/x-www-form-urlencoded'), { email: 'a@b.co' });
  assert.deepEqual(paramsOf('/api/checkout/pay', JSON.stringify({ card: '4242424242424242', cvc: '123', amount: 34, items: [1] }), 'application/json'), { amount: '34' });
  assert.deepEqual(paramsOf('/x', '{not json', 'application/json'), {});
  assert.deepEqual(paramsOf('/x?token=abc&session=def&q=ok', '', ''), { q: 'ok' });
});

test('the learned baseline is benign shopper traffic with enough samples to patch', () => {
  const rows = baselineTraffic();
  assert.ok(rows.length > 150, 'baseline too small');
  const count = key => rows.filter(r => r.kv[key] !== undefined).length;
  assert.ok(count('id') >= 12, 'too few product ids to learn');
  assert.ok(count('url') >= 12, 'too few redirect targets to learn');
  for (const r of rows) for (const v of Object.values(r.kv)) assert.ok(!/[<>"]|\.\.|\$\(|;/.test(v), `suspicious value in baseline: ${v}`);
  const att = new Set(ATTACKS.flatMap(a => a.gen().map(x => x.src)));
  assert.ok(userTraffic(30000).every(u => !att.has(u.src)), 'shoppers share an address with an attacker');
});

test('signed-in shoppers only read their own orders', () => {
  // Mirrors the shop's ownership formula: order 1001+i belongs to CUSTOMERS[(i*7) % 10].
  const CUSTOMERS = ['alex@novagear.shop', 'sam@novagear.shop', 'kim@novagear.shop', 'jordan.p@mail.com', 'riley@mail.com', 'maria.g@mail.com', 'dev.k@mail.com', 'lee.w@mail.com', 'noor.a@mail.com', 'tom.b@mail.com'];
  const TOK = { nv_s_9f2c41e8a7d3b6015c4e: 'alex@novagear.shop', nv_s_3b7e90d1c4a85f62e019: 'sam@novagear.shop', nv_s_c5d81a6f2e94b07c3d18: 'kim@novagear.shop', nv_s_e2a9c7d40b6f13859a7c: 'riley@mail.com' };
  for (const r of userTraffic(300000)) {
    const m = r.path.match(/^\/api\/orders\/(\d+)$|invoice-(\d+)\.pdf/);
    if (!m) continue;
    const id = Number(m[1] || m[2]);
    const tok = ((r.headers.authorization || '').split(' ')[1]) || '';
    if (m[1]) assert.equal(CUSTOMERS[((id - 1001) * 7) % 10], TOK[tok], `shopper reads order ${id} they do not own`);
  }
});
