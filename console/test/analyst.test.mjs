// node --test console/test
import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, analyzeEmailHeaders, cisco7Decode, cisco7Encode, auditCiscoConfig, analyzeSyslog, exportBlocklist, toWildcard, subnetInfo, identifyHash, md5, registrableDomain, incidentReport } from '../public/assets/analyst-core.js';

test('md5 known answers (RFC 1321)', () => {
  assert.equal(md5(''), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(md5('abc'), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(md5('The quick brown fox jumps over the lazy dog'), '9e107d9d372bb6826bd81d3542a419d6');
  assert.equal(md5('a'.repeat(1000)), 'cabe45dcc9ae5b66ba86600cca6b8ba8');
});

test('cisco type 7 round trip and known vector', () => {
  assert.equal(cisco7Decode('0822455D0A16'), 'cisco');
  assert.equal(cisco7Encode('cisco', 8), '0822455D0A16');
  for (const pw of ['Winter2026!', 'a', 'P@ssw0rd with spaces']) assert.equal(cisco7Decode(cisco7Encode(pw, 13)), pw);
  assert.throws(() => cisco7Decode('xyz'));
});

test('url: typosquat, brand-in-subdomain, IP host, @ trick, open redirect', () => {
  const v = u => analyzeUrl(u).verdict;
  assert.equal(v('https://novagear.shop/product/3'), 'clean');
  assert.equal(v('https://www.google.com/search?q=boots'), 'clean');
  assert.equal(v('https://paypa1.com/login'), 'malicious');
  assert.equal(v('https://novagear.shop.account-verify.top/login'), 'malicious');
  assert.equal(v('http://203.0.113.9/office365/login.php'), 'malicious');
  assert.equal(v('https://novagear.shop@evil.example/'), 'malicious');
  assert.ok(analyzeUrl('https://novagear.shop/go?url=https://evil.example/login').findings.some(f => /Redirects off-site/.test(f.msg)));
  assert.ok(analyzeUrl('https://xn--pypal-4ve.com/').findings.some(f => /Punycode/.test(f.msg)));
  assert.equal(analyzeUrl('javascript:alert(1)').verdict, 'malicious');
  assert.equal(registrableDomain('a.b.example.co.uk'), 'example.co.uk');
});

test('email headers: spoofed sender with reply-to and failed auth', () => {
  const r = analyzeEmailHeaders(`Received: from mail.attacker.example (mail.attacker.example [203.0.113.66]) by mx.novagear.shop with ESMTP id 1; Sat, 29 Nov 2026 09:00:05 +0000
Authentication-Results: mx.novagear.shop; spf=fail smtp.mailfrom=paypa1-billing.com; dkim=none; dmarc=fail header.from=paypal.com
From: "PayPal Billing" <service@paypal.com>
Reply-To: billing@paypa1-billing.com
Return-Path: <bounce@paypa1-billing.com>
Subject: Action required: your account is suspended
Message-ID: <123@attacker.example>
X-Mailer: PHPMailer 6.1.4
Date: Sat, 29 Nov 2026 09:00:00 +0000

body`);
  assert.equal(r.auth.spf, 'fail');
  assert.equal(r.auth.dmarc, 'fail');
  assert.equal(r.originIp, '203.0.113.66');
  assert.equal(r.verdict, 'malicious');
  assert.ok(r.findings.some(f => /Reply-To/.test(f.msg)));
  assert.ok(r.findings.some(f => /PHPMailer/.test(f.msg)));
});

test('email headers: display name that contains a different address', () => {
  const r = analyzeEmailHeaders('From: "NovaGear Billing <billing@novagear.shop>" <billing@novagear-billing.com>\nSubject: x\n\n');
  assert.ok(r.findings.some(f => /Display name shows novagear\.shop but the address is @novagear-billing\.com/.test(f.msg)), JSON.stringify(r.findings));
});

test('email headers: clean internal mail', () => {
  const r = analyzeEmailHeaders(`Received: from mail.novagear.shop ([198.18.0.5]) by mx.novagear.shop; Sat, 29 Nov 2026 09:00:01 +0000
Authentication-Results: mx.novagear.shop; spf=pass; dkim=pass; dmarc=pass
From: Kim <kim@novagear.shop>
Subject: Stock report
Message-ID: <abc@novagear.shop>

hi`);
  assert.equal(r.verdict, 'clean');
});

const WEAK = `hostname EDGE-RTR1
version 15.2
enable password cisco123
username admin password 7 0822455D0A16
ip http server
snmp-server community public RO
snmp-server community private RW
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/1
line vty 0 4
 transport input telnet ssh
 exec-timeout 0 0
 login
`;
const STRONG = `hostname EDGE-RTR1
version 17.3
service timestamps log datetime msec localtime show-timezone
service password-encryption
enable algorithm-type scrypt secret 9 $9$abcdefghijklmn$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ
aaa new-model
no ip http server
no ip source-route
no ip bootp server
no cdp run
ip ssh version 2
login block-for 120 attempts 5 within 60
banner login ^C Authorised access only ^C
logging buffered 64000 informational
logging host 10.0.0.50
ntp server 10.0.0.1
archive
 log config
  logging enable
snmp-server community Xk82-ro RO 10
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.0
 no ip redirects
 no ip unreachables
 no ip proxy-arp
line vty 0 4
 access-class MGMT in
 exec-timeout 10 0
 transport input ssh
`;
test('cisco audit: weak config fails the important checks and reveals the type 7 password', () => {
  const r = auditCiscoConfig(WEAK);
  const st = id => r.checks.find(c => c.id === id).status;
  for (const id of ['1.1', '1.2', '1.5', '1.6', '1.7', '1.8', '2.1', '3.1', '3.2', '4.1']) assert.equal(st(id), 'fail', id);
  assert.match(r.checks.find(c => c.id === '1.2').evidence, /"cisco"/);
  assert.ok(r.score < 30, 'score ' + r.score);
});
test('cisco audit: hardened config passes', () => {
  const r = auditCiscoConfig(STRONG);
  assert.equal(r.failed, 0, JSON.stringify(r.checks.filter(c => c.status === 'fail').map(c => c.id)));
  assert.equal(r.score, 100);
});

test('syslog: brute force then success then config change, ACL port scan', () => {
  const lines = [];
  for (let i = 0; i < 6; i++) lines.push(`*Nov 29 09:0${i}:00.123: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 203.0.113.66] [localport: 22] [Reason: Login Authentication Failed] at 09:0${i}:00 UTC Sat Nov 29 2026`);
  lines.push('*Nov 29 09:07:00.001: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 203.0.113.66] [localport: 22] at 09:07:00 UTC Sat Nov 29 2026');
  lines.push('*Nov 29 09:08:00.001: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (203.0.113.66)');
  for (const p of [21, 22, 23, 25, 80, 443, 3389]) lines.push(`*Nov 29 09:10:00.001: %SEC-6-IPACCESSLOGP: list 101 denied tcp 198.51.100.7(40000) -> 10.0.0.1(${p}), 1 packet`);
  const r = analyzeSyslog(lines.join('\n'));
  assert.equal(r.events.length, lines.length);
  const msgs = r.alerts.map(a => a.msg).join('\n');
  assert.match(msgs, /Brute force: 6 failed logins from 203\.0\.113\.66/);
  assert.match(msgs, /Successful login from 203\.0\.113\.66 after repeated failures/);
  assert.match(msgs, /configuration change/);
  assert.match(msgs, /Port scan: 198\.51\.100\.7 hit 7 different ports/);
});

test('blocklist export formats', () => {
  const e = [{ value: '203.0.113.21' }, { value: '198.51.100.0/24' }];
  assert.equal(toWildcard(24), '0.0.0.255');
  const ios = exportBlocklist(e, 'ios');
  assert.match(ios, /deny ip host 203\.0\.113\.21 any log/);
  assert.match(ios, /deny ip 198\.51\.100\.0 0\.0\.0\.255 any log/);
  assert.match(exportBlocklist(e, 'asa'), /network-object 198\.51\.100\.0 255\.255\.255\.0/);
  assert.match(exportBlocklist(e, 'iptables'), /-s 198\.51\.100\.0\/24 -j DROP/);
  assert.equal(exportBlocklist(e, 'cloudflare'), '(ip.src in {203.0.113.21 198.51.100.0/24})');
});

test('subnet calculator', () => {
  const s = subnetInfo('198.51.100.77/26');
  assert.equal(s.network, '198.51.100.64'); assert.equal(s.broadcast, '198.51.100.127'); assert.equal(s.usable, 62); assert.equal(s.wildcard, '0.0.0.63');
  assert.equal(s.scope, 'documentation TEST-NET-2 (RFC 5737)');
  assert.ok(s.contains('198.51.100.100')); assert.ok(!s.contains('198.51.100.200'));
  assert.equal(subnetInfo('10.1.2.3 255.255.0.0').cidr, '10.1.0.0/16');
  assert.throws(() => subnetInfo('10.0.0.0 255.0.255.0'));
});

test('hash identification', () => {
  const names = h => identifyHash(h).map(x => x.name).join(' | ');
  assert.match(names(md5('x')), /MD5/);
  assert.match(names('$2b$12$' + 'a'.repeat(53)), /bcrypt/);
  assert.match(names('0822455D0A16'), /Cisco type 7/);
  assert.match(names('a'.repeat(64)), /SHA-256/);
});

test('incident report renders', () => {
  const md = incidentReport({
    incident: { id: 'INC-0001', title: 'SQL injection attack', tier: 'P1', status: 'contained', confidence: 0.925, opened: 1, updated: 2, sources: ['203.0.113.21'], fps: ['fp-1'] },
    actions: [{ incident: 'INC-0001', kind: 'block-ip', target: '203.0.113.21', tier: 'P1', confidence: 0.925, reason: 'exploit attempts', evidence: ['4 blocked'], ts: 5, expires: 3600005 }],
    events: [{ src: '203.0.113.21', ts: 3, method: 'GET', path: "/api/products?id=1'", verdict: 'blocked', rules: [1004], attack: 'sqli', ua: 'sqlmap' }],
    alerts: [], run: { id: 'R-1', mode: 'protect' },
  });
  assert.match(md, /# Incident report: INC-0001/);
  assert.match(md, /\| IP address \| 203\.0\.113\.21 \|/);
  assert.match(md, /No request succeeded/);
});
