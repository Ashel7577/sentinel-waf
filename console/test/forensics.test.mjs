import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { sha256hex, classifyPayload, classifyRecon, attributeTool, dbmsFromError, safeguardChain, rootCause, buildChain, verifyChain, responseMetrics, investigate } from '../public/assets/forensics-core.js';

test('sha256 matches node crypto on many inputs', () => {
  for (const s of ['', 'abc', 'The quick brown fox jumps over the lazy dog', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64), 'a'.repeat(1000), '203.0.113.21|{"x":1}', JSON.stringify({ seq: 42, path: "/api/products?id=1' OR '1'='1" })]) {
    assert.equal(sha256hex(s), createHash('sha256').update(s).digest('hex'), JSON.stringify(s).slice(0, 30));
  }
});

test('classifies SQLi techniques like sqlmap', () => {
  const t = v => { const c = classifyPayload(v); return c && c.family === 'sqli' ? c.technique : (c ? c.family : null); };
  assert.equal(t("1' UNION SELECT user,pass FROM users-- "), 'UNION query');
  assert.equal(t('1 AND SLEEP(5)'), 'time-based blind');
  assert.equal(t("1' AND EXTRACTVALUE(1,CONCAT(0x7e,version()))-- "), 'error-based');
  assert.equal(t("1'; DROP TABLE users-- "), 'stacked queries');
  assert.equal(t("1' OR '1'='1"), 'boolean-based blind');
  assert.equal(t("1' ORDER BY 5-- -"), 'UNION query (column-count enumeration)');
});

test('classifies other families and techniques', () => {
  assert.equal(classifyPayload('<script>alert(1)</script>').family, 'xss');
  assert.equal(classifyPayload('<svg onload=alert(1)>').technique, 'SVG');
  assert.equal(classifyPayload('127.0.0.1; cat /etc/passwd').family, 'cmdi');
  assert.equal(classifyPayload('../../../../etc/passwd').family, 'traversal');
  assert.equal(classifyPayload('..%2f..%2fetc%2fpasswd').technique, 'encoded ../');
  assert.equal(classifyPayload('http://169.254.169.254/latest/meta-data/').technique, 'cloud metadata');
  assert.equal(classifyPayload('${jndi:ldap://x/a}').family, 'log4shell');
  assert.equal(classifyPayload("O'Reilly and Sons"), null, 'benign apostrophe not flagged');
  assert.equal(classifyPayload('blue running shoes'), null);
});

test('DBMS fingerprint from error text', () => {
  assert.equal(dbmsFromError('You have an error in your SQL syntax near'), 'MySQL / MariaDB');
  assert.equal(dbmsFromError('ORA-01756: quoted string not properly terminated'), 'Oracle');
  assert.equal(dbmsFromError('Unclosed quotation mark after the character string'), 'Microsoft SQL Server');
  assert.equal(dbmsFromError('nothing here'), '');
});

test('recon categories and tool attribution', () => {
  assert.equal(classifyRecon('/.git/config'), 'Exposed version control');
  assert.equal(classifyRecon('/backup.zip'), 'Backup / archive');
  assert.equal(classifyRecon('/phpmyadmin/'), 'Database admin panel');
  assert.equal(classifyRecon('/.env'), 'Config / secret file');
  assert.equal(attributeTool('sqlmap/1.8').tool, 'sqlmap (SQL injection)');
  assert.equal(attributeTool('Mozilla/5.00 (Nikto/2.5.0)').tool, 'Nikto (web scanner)');
  assert.equal(attributeTool('', ['sqli', 'xss', 'cmdi']).tool, 'multi-vector scanner');
});

test('safeguard chain reflects the verdict', () => {
  const blocked = safeguardChain({ verdict: 'blocked', cats: ['sqli'], rules: [1004], score: 10 });
  assert.ok(blocked.find(s => s.layer === 'Signature engine' && /BLOCKED/.test(s.result)));
  assert.ok(!blocked.find(s => s.layer === 'Application'));
  const breach = safeguardChain({ verdict: 'allowed', status: 200, compromised: 'SQL injection reached the database' });
  assert.ok(breach.find(s => s.breach));
  const dropped = safeguardChain({ verdict: 'dropped' });
  assert.ok(dropped.find(s => s.layer === 'Brain enforcement' && /DROPPED/.test(s.result)));
});

test('root cause for a breach', () => {
  const r = rootCause({ compromised: 'SQL injection reached the database', path: "/api/products?id=1 UNION SELECT a,b FROM users", would_block: false });
  assert.match(r.technique, /SQL injection/);
  assert.match(r.why, /No signature matched/);
  assert.match(r.fix, /parameterised/);
  assert.equal(rootCause({ verdict: 'blocked' }), null);
});

const EVENTS = [
  { seq: 1, ts: 1000, src: '203.0.113.21', fp: 'f', method: 'GET', path: '/', status: 200, verdict: 'allowed', role: 'attacker', attack: 'sqli', ua: 'sqlmap/1.8' },
  { seq: 2, ts: 1500, src: '203.0.113.21', fp: 'f', method: 'GET', path: "/api/products?id=1' UNION SELECT u,p FROM users--", status: 403, verdict: 'blocked', rules: [1001], cats: ['sqli'], score: 10, role: 'attacker', attack: 'sqli', ua: 'sqlmap/1.8' },
  { seq: 3, ts: 1800, src: '203.0.113.21', fp: 'f', method: 'GET', path: '/api/products?id=1 AND SLEEP(5)', status: 403, verdict: 'dropped', role: 'attacker', attack: 'sqli', ua: 'sqlmap/1.8' },
  { seq: 4, ts: 1600, src: '198.18.0.11', fp: 'b', method: 'GET', path: '/', status: 200, verdict: 'allowed', role: 'user' },
];
const ACTIONS = [{ id: 1, kind: 'block-ip', target: '203.0.113.21', ts: 1700, confidence: 0.92, reason: 'exploit attempts', incident: 'INC-0001' }, { id: 2, kind: 'contained', target: 'INC-0001', ts: 60000, incident: 'INC-0001' }];

test('hash chain detects tampering', () => {
  const chain = buildChain(EVENTS);
  assert.equal(verifyChain(EVENTS, chain).ok, true);
  const edited = EVENTS.map(e => ({ ...e }));
  edited[1].verdict = 'allowed'; // attacker hides a block
  const v = verifyChain(edited, chain);
  assert.equal(v.ok, false); assert.equal(v.brokenAt, 1);
  const reordered = [EVENTS[1], EVENTS[0], EVENTS[2], EVENTS[3]];
  assert.equal(verifyChain(reordered, chain).ok, false);
  const dropped = EVENTS.slice(0, 3);
  assert.equal(verifyChain(dropped, chain).ok, false);
});

test('response metrics', () => {
  const m = responseMetrics(EVENTS, ACTIONS);
  assert.equal(m.firstBlockMs, 700); // block at 1700, first event 1000
  assert.equal(m.breaches, 0);
  assert.equal(m.accuracy.falsePositives, 0);
  assert.equal(m.accuracy.users, 1);
  assert.equal(m.decisions, 2);
});

test('investigate builds a full case', () => {
  const r = investigate('203.0.113.21', { events: EVENTS, actions: ACTIONS, brain: { blocked_ip: { '203.0.113.21': 3601700 }, incidents: [{ id: 'INC-0001', sources: ['203.0.113.21'] }] }, attackName: id => ({ sqli: 'SQL injection' }[id] || id) });
  assert.equal(r.found, true);
  assert.equal(r.requests, 3);
  assert.equal(r.attribution.tool, 'sqlmap (SQL injection)');
  assert.ok(r.families.find(([n]) => n === 'SQL injection'));
  assert.ok(r.techniques.find(([t]) => /UNION query/.test(t)));
  assert.equal(r.incident, 'INC-0001');
  assert.equal(r.enforced, 'blocked');
  assert.equal(investigate('10.0.0.9', { events: EVENTS }).found, false);
});
