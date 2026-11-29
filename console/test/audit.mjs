// Adversarial audit: throw malformed, hostile and edge-case inputs at every
// toolkit function and report anything that crashes or returns nonsense.
import * as A from '../public/assets/analyst-core.js';

let problems = 0;
const bad = (where, msg) => { problems++; console.log(`  ✗ ${where}: ${msg}`); };
const safe = (where, fn) => { try { return fn(); } catch (e) { bad(where, 'THREW ' + e.message); return undefined; } };

console.log('URL analyser');
for (const u of ['', '   ', 'not a url at all', 'http://', 'https://.', 'ftp://x', '://evil', 'http://' + 'a'.repeat(5000),
  'https://' + 'п'.repeat(40) + '.com', 'javascript:alert(1)//', 'data:text/html,<script>x</script>', 'HtTpS://PayPal.Com@evil.io/',
  'https://例え.テスト/', 'http://[::1]/', 'http://0x7f.1/', 'https://a..b...c.com', 'https://xn--/', 'https://sub.sub.sub.sub.sub.novagear.shop/',
  '//evil.example', 'https://novagear.shop/go?url=%2F%2Fevil.example', 'https://1.2.3.4.5.6/', 'mailto:x@y.com']) {
  const r = safe('url ' + JSON.stringify(u).slice(0, 40), () => A.analyzeUrl(u));
  if (r && (typeof r.score !== 'number' || r.score < 0 || r.score > 100 || !['clean', 'suspicious', 'malicious'].includes(r.verdict))) bad('url ' + u.slice(0, 30), 'bad score/verdict ' + r.score + '/' + r.verdict);
}

console.log('E-mail header analyser');
for (const h of ['', 'garbage with no colon', 'From: \nTo:\n', 'From: a@b\nReceived: nonsense\n', ':\n:\n:\n',
  'From: "' + 'x'.repeat(2000) + '" <a@b.com>', 'Received: from x by y; not a date\n', 'From: a@b@c@d\n',
  'Authentication-Results: spf=weird dkim= dmarc\n', 'Received: from [999.999.999.999]\n']) {
  const r = safe('email ' + JSON.stringify(h).slice(0, 30), () => A.analyzeEmailHeaders(h));
  if (r && !Array.isArray(r.findings)) bad('email', 'findings not array');
}

console.log('Cisco config auditor');
for (const c of ['', 'hostname\n', 'x'.repeat(100000), 'interface\ninterface\ninterface\n', 'line vty 0 4\n',
  'snmp-server community\n', 'password 7 ZZZ\n', 'enable password 7 \n', '!!!!\n   \n\t\n', 'username x password 7 0']) {
  const r = safe('cisco ' + JSON.stringify(c).slice(0, 30), () => A.auditCiscoConfig(c));
  if (r && (typeof r.score !== 'number' || r.score < 0 || r.score > 100)) bad('cisco', 'bad score ' + r.score);
  if (r) for (const ch of r.checks) if (!['pass', 'fail', 'n/a'].includes(ch.status)) bad('cisco', 'bad status ' + ch.id + ' ' + ch.status);
}

console.log('Cisco type 7');
for (const s of ['', 'x', '00', '0', '070C285F4D06', '2go', '1', 'ZZZZ', '13061E010803', 'ff' + 'a'.repeat(200), '9922']) {
  let d; try { d = A.cisco7Decode(s); } catch (e) { if (!/not a type 7|out of range/.test(e.message)) bad('c7dec ' + s, 'unexpected error ' + e.message); continue; }
  if (d !== undefined) { const re = safe('c7 roundtrip', () => A.cisco7Decode(A.cisco7Encode(d, 5))); if (re !== undefined && re !== d && d) bad('c7 roundtrip', `${JSON.stringify(d)} -> ${JSON.stringify(re)}`); }
}

console.log('Syslog analyser');
for (const s of ['', 'random line\nanother line', '%SEC-6-IPACCESSLOGP: list\n', '<189>junk',
  '%SEC_LOGIN-4-LOGIN_FAILED:\n'.repeat(1000), 'no mnemonic here at all 12:00:00']) {
  const r = safe('syslog ' + JSON.stringify(s).slice(0, 25), () => A.analyzeSyslog(s));
  if (r && (!Array.isArray(r.events) || !Array.isArray(r.alerts))) bad('syslog', 'bad shape');
}

console.log('Blocklist export');
for (const fmt of ['ios', 'asa', 'iptables', 'nftables', 'nginx', 'cloudflare', 'plain', 'unknown']) {
  for (const e of [[], [{ value: '1.2.3.4' }], [{ value: '10.0.0.0/8' }], [{ value: '2001:db8::1' }], [{ value: '2001:db8::/32' }], [{ value: '1.2.3.4' }, { value: 'fe80::1/64' }]]) {
    safe(`blocklist ${fmt}`, () => A.exportBlocklist(e, fmt));
  }
}

console.log('Subnet calculator');
for (const [s, shouldThrow] of [['198.51.100.0/24', false], ['10.0.0.1', false], ['0.0.0.0/0', false], ['255.255.255.255/32', false],
  ['1.2.3.4 255.255.255.0', false], ['1.2.3.4/33', true], ['1.2.3.4 255.0.255.0', true], ['999.1.1.1/24', true], ['', true], ['garbage', true],
  ['1.2.3.4/0', false], ['1.2.3.4/31', false], ['1.2.3.4/32', false]]) {
  let threw = false, r;
  try { r = A.subnetInfo(s); } catch { threw = true; }
  if (threw !== shouldThrow) bad('subnet ' + s, `threw=${threw} expected=${shouldThrow}`);
  if (r && r.usable < 0) bad('subnet ' + s, 'negative usable ' + r.usable);
}
// cross-check a known case
{ const r = A.subnetInfo('172.16.5.130/26'); if (r.network !== '172.16.5.128' || r.broadcast !== '172.16.5.191' || r.usable !== 62 || r.wildcard !== '0.0.0.63') bad('subnet /26', JSON.stringify([r.network, r.broadcast, r.usable, r.wildcard])); }

console.log('Hash');
for (const h of ['', 'x', A.md5(''), A.md5('abc'), '$2b$12$' + 'a'.repeat(53), '0822455D0A16', '*'.repeat(41), 'not-a-hash!!']) safe('hash ' + h.slice(0, 20), () => A.identifyHash(h));
// md5 against a reference set
const MD5 = { '': 'd41d8cd98f00b204e9800998ecf8427e', 'The quick brown fox jumps over the lazy dog': '9e107d9d372bb6826bd81d3542a419d6', 'message digest': 'f96b697d7cb7938d525a2f31aaf161d0', 'abcdefghijklmnopqrstuvwxyz': 'c3fcd3d76192e4007dfb496cca67e13b' };
for (const [k, v] of Object.entries(MD5)) if (A.md5(k) !== v) bad('md5', `${JSON.stringify(k)} -> ${A.md5(k)} != ${v}`);
for (let n = 54; n <= 70; n++) if (A.md5('a'.repeat(n)).length !== 32) bad('md5 len', 'n=' + n);

console.log(problems ? `\n${problems} problem(s) found` : '\nno problems found');
process.exit(problems ? 1 : 0);
