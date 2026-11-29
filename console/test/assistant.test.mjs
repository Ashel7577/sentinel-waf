import test from 'node:test';
import assert from 'node:assert/strict';
import { ask, search, KB } from '../public/assets/assistant-core.js';

const top = q => ask(q, {}).title;

test('knowledge base ids are unique and answers are non-empty', () => {
  assert.equal(new Set(KB.map(e => e.id)).size, KB.length);
  for (const e of KB) assert.ok(e.a.length > 80 && e.q.length, e.id);
});

test('answers common questions with the right entry', () => {
  const cases = [
    ['how do i stop sql injection', 'What is SQL injection?'],
    ['what is xss', 'What is cross-site scripting?'],
    ['explain ssrf and the metadata endpoint', 'What is SSRF?'],
    ['is cisco type 7 safe', 'Is Cisco type 7 password encryption secure?'],
    ['how do I spot a phishing email', 'How do I spot a phishing e-mail?'],
    ['what are spf dkim and dmarc', 'What are SPF, DKIM and DMARC?'],
    ['difference between brute force and credential stuffing', 'What is credential stuffing?'],
    ['what are the phases of incident response', 'What are the phases of incident response?'],
    ['how does the brain calculate confidence', 'How does the brain decide?'],
    ['what is a ddos', 'What is a DDoS attack?'],
    ['how should we store passwords', 'How should passwords be stored?'],
    ['how to harden a cisco router', 'How do I harden a Cisco router?'],
    ['what does p1 mean', 'What do P1, P2, P3 and P4 mean?'],
    ['is 2fa by sms safe', 'What is MFA?'],
    ['what is the owasp top 10', 'What is the OWASP Top 10?'],
    ['what is log4shell', 'What is Log4Shell?'],
  ];
  for (const [q, want] of cases) assert.equal(top(q), want, q);
});

test('says it is not sure instead of guessing', () => {
  for (const q of ['what is the weather in london', 'best pizza recipe', 'what is the best pizza', 'what is a good way to cook rice', 'asdkjh qwe']) assert.equal(ask(q, {}).kind, 'none', q);
});

const data = {
  run: { id: 'R-1', mode: 'protect' },
  events: [
    { src: '203.0.113.21', role: 'attacker', attack: 'sqli', verdict: 'blocked', rules: [1004], method: 'GET', path: "/api/products?id=1'", ts: 1000 },
    { src: '203.0.113.21', role: 'attacker', attack: 'sqli', verdict: 'dropped', rules: [], method: 'GET', path: '/api/products?id=2 OR 1=1', ts: 2000 },
    { src: '198.18.0.11', role: 'user', verdict: 'allowed', method: 'GET', path: '/', ts: 1500 },
  ],
  actions: [{ id: 1, kind: 'block-ip', target: '203.0.113.21', confidence: 0.925, reason: 'exploit attempts from one source', evidence: ['4 blocked'], incident: 'INC-0001', ts: 1800 }],
  brain: { blocked_ip: { '203.0.113.21': 3601800 }, incidents: [{ id: 'INC-0001', title: 'SQL injection attack', tier: 'P1', status: 'contained', confidence: 0.925, sources: ['203.0.113.21'] }] },
  alerts: [{}], catalog: [{ id: 9021, category: 'ssrf', score: 5, name: 'SSRF to a loopback or private address', source: 'internal/waf/rules.json' }],
  attackName: id => ({ sqli: 'SQL injection' }[id] || id),
};

test('live: why was an IP blocked', () => {
  const r = ask('why was 203.0.113.21 blocked?', data);
  assert.equal(r.kind, 'live');
  assert.match(r.text, /2 requests/); assert.match(r.text, /SQL injection/); assert.match(r.text, /block-ip \(confidence 0\.925\)/); assert.match(r.text, /blocked until/);
});
test('live: rule, incident, run summary, enforcement, breaches, false positives', () => {
  assert.match(ask('what is rule 9021', data).text, /SSRF to a loopback/);
  assert.match(ask('tell me about INC-0001', data).title, /SQL injection attack/);
  assert.match(ask('what happened in this run', data).text, /Sentinel stopped 2 attack requests; 0 succeeded/);
  assert.match(ask('who is blocked right now', data).text, /203\.0\.113\.21 blocked until/);
  assert.match(ask('did anything get through', data).text, /No request succeeded/);
  assert.match(ask('were there any false positives in this run', data).text, /0 of 1 real-shopper/);
});

test('search returns ranked results', () => {
  const r = search('sql injection prevention', 3);
  assert.equal(r[0].e.id, 'sqli');
  assert.ok(r[0].score > r[1].score);
});

test('routes tool requests and investigate to the right view', () => {
  const r = q => ask(q, data);
  assert.match(r('investigate 203.0.113.21').see[0], /#\/forensics\/203\.0\.113\.21/);
  assert.match(r('analyse this url https://paypa1.com').see[0], /#\/toolkit\/url/);
  assert.match(r('check these email headers for spoofing').see[0], /#\/toolkit\/email/);
  assert.match(r('audit my cisco router config').see[0], /#\/toolkit\/cisco/);
  assert.match(r('decode this cisco type 7 password').see[0], /#\/toolkit\/cisco7/);
  assert.match(r('analyse this syslog').see[0], /#\/toolkit\/syslog/);
  assert.match(r('export a blocklist acl').see[0], /#\/toolkit\/blocklist/);
  assert.match(r('calculate the subnet for 10.0.0.0').see[0], /#\/toolkit\/subnet/);
  assert.match(r('identify this hash').see[0], /#\/toolkit\/hash/);
  // a plain security question is NOT hijacked by a tool route
  assert.equal(r('what is sql injection').kind, 'kb');
});
