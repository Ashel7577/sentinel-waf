// Analyst toolkit: pure functions, no DOM, unit-tested in console/test.
//
//   analyzeUrl          phishing / malicious URL triage
//   analyzeEmailHeaders raw e-mail headers: auth results, relay path, spoofing signs
//   auditCiscoConfig    Cisco IOS hardening audit (CIS-style checks)
//   cisco7Decode/Encode Cisco type 7 password reversal
//   analyzeSyslog       Cisco IOS / generic syslog triage
//   exportBlocklist     brain decisions as Cisco ACL, ASA, iptables, nftables, nginx, Cloudflare
//   subnetInfo          IPv4 subnet / wildcard calculator
//   identifyHash, md5   hash format identification and hashing
//   incidentReport      Markdown incident report

// ------------------------------------------------------------------ helpers
const SEV = { high: 3, medium: 2, low: 1, info: 0 };
const finding = (sev, msg, detail = '') => ({ sev, msg, detail });
const scoreOf = fs => Math.min(100, fs.reduce((n, f) => n + ({ high: 40, medium: 15, low: 5, info: 0 }[f.sev] || 0), 0));
export const verdictOf = s => (s >= 50 ? 'malicious' : s >= 25 ? 'suspicious' : 'clean');

export function levenshtein(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}

// ------------------------------------------------------------- URL analyser
const BRANDS = ['novagear', 'paypal', 'microsoft', 'office365', 'outlook', 'google', 'apple', 'icloud', 'amazon', 'netflix', 'dhl', 'fedex', 'ups', 'chase', 'wellsfargo', 'bankofamerica', 'linkedin', 'facebook', 'instagram', 'whatsapp', 'cloudflare', 'github', 'dropbox', 'docusign', 'adobe', 'coinbase', 'binance', 'steam'];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc', 's.id', 'lnkd.in'];
const RISKY_TLDS = ['zip', 'mov', 'top', 'xyz', 'click', 'link', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'support', 'rest', 'fit', 'loan', 'cam', 'quest', 'icu', 'buzz', 'sbs'];
const TWO_LEVEL = ['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.in', 'com.br', 'com.cn', 'co.za', 'com.mx', 'com.sg', 'co.kr'];
const CONFUSABLE = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ԁ': 'd', 'ɡ': 'g' };
const deconfuse = s => s.replace(/rn/g, 'm').replace(/vv/g, 'w').split('').map(c => CONFUSABLE[c] || c).join('');

export function registrableDomain(host) {
  const labels = host.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const last2 = labels.slice(-2).join('.');
  return TWO_LEVEL.includes(last2) ? labels.slice(-3).join('.') : last2;
}

function ipHost(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return 'dotted IPv4';
  if (/^\d{8,10}$/.test(host)) return 'integer IPv4 (' + host + ')';
  if (/^0x[0-9a-f]{6,8}$/i.test(host)) return 'hex IPv4';
  if (/^(0\d+\.){3}0\d+$/.test(host)) return 'octal IPv4';
  if (host.startsWith('[')) return 'IPv6 literal';
  return '';
}

export function analyzeUrl(input, { ownDomains = ['novagear.shop'] } = {}) {
  const raw = String(input || '').trim();
  const out = { input: raw, findings: [], parts: {}, score: 0, verdict: 'clean' };
  if (!raw) return out;
  const f = out.findings;
  if (/^(javascript|data|vbscript):/i.test(raw)) { f.push(finding('high', `Script-capable URL scheme (${raw.split(':')[0]}:)`, 'Runs code when clicked; never legitimate in an e-mail link.')); out.score = 100; out.verdict = 'malicious'; return out; }
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : 'http://' + raw); } catch { f.push(finding('medium', 'Not a valid URL', 'Malformed links are often used to slip past filters.')); out.score = scoreOf(f); out.verdict = verdictOf(out.score); return out; }
  const host = u.hostname.toLowerCase();
  let unicodeHost = host;
  try { unicodeHost = decodeURIComponent(host); } catch { /* keep */ }
  const reg = registrableDomain(host);
  out.parts = { scheme: u.protocol.replace(':', ''), host, registrable: reg, port: u.port || '', path: u.pathname, query: u.search, user: u.username };
  if (u.protocol === 'http:') f.push(finding('low', 'No TLS (http://)', 'Credentials typed into this page travel unencrypted.'));
  if (!['http:', 'https:'].includes(u.protocol)) f.push(finding('medium', `Unusual scheme ${u.protocol}`));
  if (u.username || raw.replace(/^[a-z]+:\/\//i, '').split('/')[0].includes('@')) {
    f.push(finding('high', 'Credentials / @ before the host', `Browsers go to "${host}"; the text before @ is only there to look trustworthy.`));
    if (/\.[a-z]{2,}$/i.test(decodeURIComponent(u.username || ''))) f.push(finding('high', `Disguised destination: looks like ${decodeURIComponent(u.username)} but opens ${host}`));
  }
  const ip = ipHost(host);
  if (ip) f.push(finding('high', `Host is a raw IP address (${ip})`, 'Legitimate brands use domain names.'));
  if (u.port && !['80', '443'].includes(u.port)) f.push(finding('medium', `Non-standard port ${u.port}`));
  if (host.includes('xn--')) f.push(finding('high', 'Punycode (internationalised) domain', 'Often used for homoglyph look-alikes, e.g. a Cyrillic "а" instead of a Latin "a".'));
  if (/[^\x00-\x7f]/.test(unicodeHost)) f.push(finding('high', 'Non-ASCII characters in the host', 'Possible homoglyph attack.'));
  if (SHORTENERS.includes(reg) || SHORTENERS.includes(host)) f.push(finding('medium', `URL shortener (${reg})`, 'Hides the real destination; expand it before trusting it.'));
  const tld = host.split('.').pop();
  if (RISKY_TLDS.includes(tld)) f.push(finding('medium', `High-abuse top-level domain .${tld}`));
  if (host.split('.').length > 4) f.push(finding('low', `${host.split('.').length} host labels`, 'Deep subdomains are used to push the real domain out of view on phones.'));
  if (raw.length > 150) f.push(finding('low', `Very long URL (${raw.length} characters)`));
  if ((raw.match(/%[0-9a-f]{2}/gi) || []).length > 5) f.push(finding('low', 'Heavily percent-encoded'));
  if (/\.(exe|scr|js|vbs|hta|iso|img|msi|bat|ps1|lnk|apk|docm|xlsm)(\?|$)/i.test(u.pathname)) f.push(finding('high', 'Links straight to an executable or macro file', u.pathname.split('/').pop()));
  else if (/\.(zip|rar|7z|html?)$/i.test(u.pathname) && !ownDomains.includes(reg)) f.push(finding('low', 'Links to an archive or HTML attachment-style file', u.pathname.split('/').pop()));
  // brand impersonation
  const regName = reg.split('.')[0];
  const labels = host.split('.');
  for (const b of BRANDS) {
    const own = ownDomains.some(d => d.startsWith(b + '.')) && ownDomains.includes(reg);
    if (own) continue;
    const inSub = labels.slice(0, -2).some(l => l.includes(b));
    if (inSub && regName !== b) { f.push(finding('high', `Brand "${b}" in a subdomain of ${reg}`, `The site actually belongs to ${reg}.`)); continue; }
    if (regName !== b && regName.includes(b)) { f.push(finding('medium', `Brand "${b}" inside another domain name (${reg})`)); continue; }
    if (regName !== b && deconfuse(regName) === b) { f.push(finding('high', `Look-alike of "${b}" using substituted characters (${regName})`)); continue; }
    if (regName !== b && b.length >= 5 && levenshtein(regName, b) <= (b.length >= 8 ? 2 : 1)) f.push(finding('high', `Typosquat of "${b}" (${regName}, edit distance ${levenshtein(regName, b)})`));
  }
  if (ownDomains.includes(reg)) f.push(finding('info', `Registrable domain ${reg} is one of ours`));
  // open-redirect parameters that leave the site
  for (const [k, v] of u.searchParams) {
    if (/^(url|next|redirect|redirect_uri|redir|return|returnurl|goto|dest|destination|continue|target|r|u)$/i.test(k) && /^(https?:)?\/\/|^[a-z]+\.[a-z]{2,}/i.test(v)) {
      let to = '';
      try { to = new URL(v.startsWith('//') ? 'https:' + v : /^https?:/i.test(v) ? v : 'https://' + v).hostname; } catch { /* */ }
      if (to && registrableDomain(to) !== reg) f.push(finding('high', `Redirects off-site through "${k}=" to ${to}`, ownDomains.includes(reg) ? 'An open redirect on our own domain lends our name to the attacker.' : ''));
    }
  }
  if (/(log[-_]?in|sign[-_]?in|verify|verification|secure|account|update|confirm|password|wallet|invoice|unlock|suspend)/i.test(u.pathname + u.search) && f.some(x => SEV[x.sev] >= 2)) f.push(finding('medium', 'Credential-harvesting words in the path', 'Combined with the signs above, typical of a phishing landing page.'));
  out.score = scoreOf(f);
  out.verdict = verdictOf(out.score);
  return out;
}

// ------------------------------------------------------ e-mail header analyser
export function parseHeaders(raw) {
  const lines = String(raw || '').replace(/\r\n/g, '\n').split('\n');
  const headers = [];
  for (const l of lines) {
    if (!l.trim()) { if (headers.length) break; continue; }
    if (/^[ \t]/.test(l) && headers.length) headers[headers.length - 1].value += ' ' + l.trim();
    else { const i = l.indexOf(':'); if (i > 0) headers.push({ name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() }); }
  }
  return headers;
}
// The real address is the last <...>; anything before it is display text an attacker controls.
const realAddr = v => { const all = [...String(v || '').matchAll(/<([^<>]+)>/g)]; return all.length ? all[all.length - 1][1] : String(v || ''); };
const addrDomain = v => (String(v || '').match(/@([a-z0-9.-]+\.[a-z]{2,})/i) || [])[1]?.toLowerCase() || '';

export function analyzeEmailHeaders(raw) {
  const H = parseHeaders(raw);
  const get = n => H.filter(h => h.name.toLowerCase() === n.toLowerCase()).map(h => h.value);
  const one = n => get(n)[0] || '';
  const f = [];
  const from = one('From'), returnPath = one('Return-Path'), replyTo = one('Reply-To'), msgId = one('Message-ID'), subject = one('Subject');
  const fromD = addrDomain(realAddr(from)), rpD = addrDomain(realAddr(returnPath)), rtD = addrDomain(realAddr(replyTo)), midD = (msgId.match(/@([^>\s]+)/) || [])[1]?.toLowerCase() || '';
  // authentication results
  const authText = [...get('Authentication-Results'), ...get('ARC-Authentication-Results')].join(' ');
  const res = k => (authText.match(new RegExp(`\\b${k}=(\\w+)`, 'i')) || [])[1]?.toLowerCase() || '';
  const spf = res('spf') || (one('Received-SPF').match(/^(\w+)/) || [])[1]?.toLowerCase() || '';
  const dkim = res('dkim'), dmarc = res('dmarc');
  const auth = { spf: spf || 'none', dkim: dkim || (get('DKIM-Signature').length ? 'present, unverified' : 'none'), dmarc: dmarc || 'none' };
  if (['fail', 'softfail', 'permerror'].includes(spf)) f.push(finding(spf === 'fail' ? 'high' : 'medium', `SPF ${spf}`, 'The sending server is not authorised to send for this domain.'));
  if (dkim === 'fail' || dkim === 'permerror') f.push(finding('high', `DKIM ${dkim}`, 'The signature does not match: the message was altered or forged.'));
  if (dmarc === 'fail') f.push(finding('high', 'DMARC fail', 'The visible From domain is not aligned with SPF or DKIM.'));
  if (!spf && !dkim && !dmarc) f.push(finding('low', 'No authentication results recorded', 'Check whether the receiving gateway evaluates SPF / DKIM / DMARC.'));
  // identity mismatches
  if (fromD && rpD && registrableDomain(fromD) !== registrableDomain(rpD)) f.push(finding('medium', `Return-Path domain (${rpD}) differs from From (${fromD})`, 'Bounces go somewhere other than the claimed sender.'));
  if (fromD && rtD && registrableDomain(fromD) !== registrableDomain(rtD)) f.push(finding('high', `Reply-To (${rtD}) differs from From (${fromD})`, 'Replies go to the attacker, a classic business-e-mail-compromise trick.'));
  if (fromD && midD && registrableDomain(fromD) !== registrableDomain(midD) && !/google|outlook|amazonses|sendgrid|mailgun|protection/.test(midD)) f.push(finding('low', `Message-ID domain (${midD}) differs from From`));
  const display = (from.match(/^\s*"([^"]*)"/) || from.match(/^\s*([^<"]*?)\s*</) || [])[1] || '';
  const displayD = addrDomain(display);
  if (displayD && fromD && displayD !== fromD) f.push(finding('high', `Display name shows ${displayD} but the address is @${fromD}`));
  if (fromD) { const u = analyzeUrl('https://' + fromD); for (const x of u.findings) if (/Typosquat|Look-alike|Punycode|Brand/.test(x.msg)) f.push(finding(x.sev, 'Sender domain: ' + x.msg)); }
  // tooling markers
  const mailer = one('X-Mailer') + ' ' + one('User-Agent');
  if (H.some(h => /^x-gophish/i.test(h.name)) || /gophish/i.test(mailer)) f.push(finding('info', 'GoPhish marker present', 'This is a phishing-simulation campaign (authorised awareness test) if your team runs one; otherwise treat as phishing.'));
  if (/phpmailer|king phisher|swiftmailer|mass ?mailer|turbo-mailer/i.test(mailer)) f.push(finding('medium', `Bulk / phishing-kit mailer: ${mailer.trim()}`));
  if (one('X-PHP-Originating-Script')) f.push(finding('medium', `Sent by a PHP script: ${one('X-PHP-Originating-Script')}`, 'Often a compromised website used as a spam relay.'));
  if (/urgent|verify|suspend|password|invoice|payment|unusual sign-?in|action required|gift card|wire/i.test(subject)) f.push(finding('low', `Pressure words in the subject: "${subject}"`));
  // relay path (Received headers, newest first)
  const hops = get('Received').map(v => {
    const ipm = v.match(/\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)\]/i) || v.match(/\((?:[^)]*?)(\d{1,3}(?:\.\d{1,3}){3})\)/);
    const dt = v.split(';').pop().trim();
    const t = Date.parse(dt);
    return { from: (v.match(/\bfrom\s+(\S+)/i) || [])[1] || '', by: (v.match(/\bby\s+(\S+)/i) || [])[1] || '', with: (v.match(/\bwith\s+(\S+)/i) || [])[1] || '', ip: ipm ? ipm[1] : '', date: dt, t: Number.isNaN(t) ? null : t };
  }).reverse();
  for (let i = 1; i < hops.length; i++) if (hops[i].t && hops[i - 1].t) hops[i].delay = (hops[i].t - hops[i - 1].t) / 1000;
  const origin = hops.find(h => h.ip && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(h.ip));
  if (hops.some(h => h.delay < -60)) f.push(finding('low', 'Received timestamps go backwards', 'Forged or mis-clocked relay headers.'));
  const dateH = Date.parse(one('Date'));
  if (!Number.isNaN(dateH) && hops.length && hops[hops.length - 1].t && dateH - hops[hops.length - 1].t > 3600e3) f.push(finding('low', 'Date header is later than final delivery', 'The Date header was set by the sender and may be forged.'));
  const score = scoreOf(f);
  return { headers: H, from, fromDomain: fromD, returnPath, replyTo, subject, messageId: msgId, auth, hops, originIp: origin ? origin.ip : '', findings: f, score, verdict: verdictOf(score) };
}

// ------------------------------------------------------ Cisco type 7 passwords
const XLAT = 'dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87';
export function cisco7Decode(hex) {
  const s = String(hex || '').trim();
  if (!/^\d{2}([0-9a-f]{2})+$/i.test(s)) throw new Error('not a type 7 string (two-digit seed followed by hex pairs)');
  let seed = parseInt(s.slice(0, 2), 10);
  if (seed > 15) throw new Error(`seed ${s.slice(0, 2)} is out of range: Cisco type 7 seeds are 00-15`);
  let out = '';
  for (let i = 2; i < s.length; i += 2) out += String.fromCharCode(parseInt(s.slice(i, i + 2), 16) ^ XLAT.charCodeAt(seed++ % XLAT.length));
  return out;
}
export function cisco7Encode(pw, seed = 8) {
  let out = String(seed).padStart(2, '0');
  for (let i = 0; i < pw.length; i++) out += (pw.charCodeAt(i) ^ XLAT.charCodeAt((seed + i) % XLAT.length)).toString(16).toUpperCase().padStart(2, '0');
  return out;
}

// ------------------------------------------------------ Cisco IOS config audit
function blocks(cfg, re) {
  const out = [];
  let cur = null;
  for (const line of cfg.split('\n')) {
    if (/^\S/.test(line)) { cur = re.test(line) ? { head: line.trim(), body: [] } : null; if (cur) out.push(cur); }
    else if (cur && line.trim()) cur.body.push(line.trim());
  }
  return out;
}
export function auditCiscoConfig(text) {
  const cfg = String(text || '').replace(/\r/g, '');
  const has = re => re.test(cfg);
  const checks = [];
  const add = (id, area, title, pass, fix, sev = 'medium', evidence = '') => checks.push({ id, area, title, status: pass === null ? 'n/a' : pass ? 'pass' : 'fail', sev, fix, evidence });
  const type7 = [...cfg.matchAll(/(?:password|key)\s+7\s+([0-9A-F]+)/gi)].map(m => m[1]);
  const clearPw = [...cfg.matchAll(/^\s*(?:enable password|username \S+ password|password)\s+(?:0\s+)?(\S+)\s*$/gim)].filter(m => !/^7$/.test(m[1])).map(m => m[0].trim());
  add('1.1', 'Management access', 'Enable secret is set (not enable password)', has(/^enable (secret|algorithm-type)/m) && !has(/^enable password/m), 'Use "enable algorithm-type scrypt secret <pw>" and remove "enable password".', 'high');
  add('1.2', 'Management access', 'No clear-text or type 7 passwords', !clearPw.length && !type7.length, 'Store passwords as type 8/9 secrets ("username x algorithm-type scrypt secret ..."). Type 7 is reversible in one step.', 'high', [...clearPw, ...type7.map(t => `type 7 ${t} → "${(() => { try { return cisco7Decode(t); } catch { return '?'; } })()}"`)].join('; '));
  add('1.3', 'Management access', 'service password-encryption enabled', has(/^service password-encryption/m), 'Add "service password-encryption" (only obscures; still use secrets).', 'low');
  add('1.4', 'Management access', 'AAA new-model enabled', has(/^aaa new-model/m), 'Enable "aaa new-model" and central authentication (TACACS+/RADIUS) with a local fallback.', 'medium');
  add('1.5', 'Management access', 'SSH version 2 only', has(/^ip ssh version 2/m), 'Add "ip ssh version 2" (and a 2048-bit RSA key).', 'high');
  const vty = blocks(cfg, /^line vty/);
  add('1.6', 'Management access', 'VTY lines accept SSH only (no Telnet)', vty.length ? vty.every(b => b.body.some(l => /^transport input ssh$/.test(l))) : null, 'Under every "line vty": "transport input ssh".', 'high', vty.filter(b => !b.body.some(l => /^transport input ssh$/.test(l))).map(b => b.head + ': ' + (b.body.find(l => l.startsWith('transport input')) || 'transport input (default: all)')).join('; '));
  add('1.7', 'Management access', 'VTY lines restricted by access-class', vty.length ? vty.every(b => b.body.some(l => /^access-class \S+ in/.test(l))) : null, 'Add "access-class <mgmt-acl> in" so only the management network can log in.', 'high');
  const lines = blocks(cfg, /^line (vty|con|aux)/);
  add('1.8', 'Management access', 'Idle sessions time out (exec-timeout ≤ 10 min, not 0)', lines.length ? lines.every(b => { const m = b.body.find(l => l.startsWith('exec-timeout')); if (!m) return true; const [mi, se] = m.split(/\s+/).slice(1).map(Number); return !(mi === 0 && (se || 0) === 0) && mi <= 10; }) : null, 'Set "exec-timeout 10 0" (or less) on con, aux and vty.', 'medium');
  add('1.9', 'Management access', 'Login brute-force protection (login block-for)', has(/^login block-for/m), 'Add "login block-for 120 attempts 5 within 60" and "login on-failure log".', 'medium');
  add('1.10', 'Management access', 'Login banner configured', has(/^banner (login|motd)/m), 'Add a legal "banner login" (required for prosecution in many jurisdictions).', 'low');
  add('2.1', 'Services', 'HTTP management server disabled', !has(/^ip http server/m), 'Use "no ip http server"; if a web UI is needed use "ip http secure-server" with an access-class.', 'high');
  add('2.2', 'Services', 'CDP disabled globally or on edge interfaces', has(/^no cdp run/m) || has(/no cdp enable/m), 'Use "no cdp run", or "no cdp enable" on interfaces facing untrusted networks.', 'low');
  add('2.3', 'Services', 'Small servers and finger disabled', !has(/^service (tcp|udp)-small-servers/m) && !has(/^(ip finger|service finger)/m), 'Remove "service tcp-small-servers", "service udp-small-servers" and "ip finger".', 'medium');
  add('2.4', 'Services', 'IP source routing disabled', has(/^no ip source-route/m), 'Add "no ip source-route".', 'medium');
  add('2.5', 'Services', 'BOOTP server disabled', has(/^no ip bootp server/m), 'Add "no ip bootp server".', 'low');
  const comm = [...cfg.matchAll(/^snmp-server community (\S+)(?:[ \t]+(?:view \S+[ \t]+)?(RO|RW))?(?:[ \t]+(\S+))?/gim)];
  add('3.1', 'SNMP', 'No default SNMP communities (public / private)', !comm.some(m => /^(public|private|cisco|community)$/i.test(m[1])), 'Remove default communities; prefer SNMPv3 with authPriv.', 'high', comm.filter(m => /^(public|private|cisco|community)$/i.test(m[1])).map(m => m[0]).join('; '));
  add('3.2', 'SNMP', 'No read-write SNMP community', !comm.some(m => (m[2] || '').toUpperCase() === 'RW'), 'Remove RW communities; manage configuration over SSH.', 'high');
  add('3.3', 'SNMP', 'SNMP communities restricted by ACL', comm.length ? comm.every(m => m[3]) : null, 'Append an access-list to every "snmp-server community".', 'medium');
  add('4.1', 'Logging & time', 'Remote syslog server configured', has(/^logging (host )?\d{1,3}(\.\d{1,3}){3}/m), 'Add "logging host <siem-ip>" so logs survive a compromise of the device.', 'high');
  add('4.2', 'Logging & time', 'Local buffered logging', has(/^logging buffered/m), 'Add "logging buffered 64000 informational".', 'low');
  add('4.3', 'Logging & time', 'Timestamps with date and time', has(/^service timestamps log datetime/m), 'Add "service timestamps log datetime msec localtime show-timezone".', 'medium');
  add('4.4', 'Logging & time', 'NTP configured', has(/^ntp server/m), 'Add "ntp server <ip>" (ideally with authentication) so log times correlate.', 'medium');
  add('4.5', 'Logging & time', 'Configuration changes logged', has(/^archive[\s\S]*?log config[\s\S]*?logging enable/m), 'Under "archive": "log config", "logging enable", "notify syslog".', 'medium');
  const ifs = blocks(cfg, /^interface /);
  const l3 = ifs.filter(b => b.body.some(l => /^ip address \d/.test(l)));
  const access = ifs.filter(b => b.body.some(l => /^switchport mode access/.test(l)));
  const live = ifs.filter(b => !b.body.includes('shutdown') && !/Loopback|Vlan1$|Null/.test(b.head));
  add('5.1', 'Interfaces', 'No proxy ARP on routed interfaces', l3.length ? l3.every(b => b.body.includes('no ip proxy-arp')) : null, 'Add "no ip proxy-arp" on routed interfaces.', 'low', l3.filter(b => !b.body.includes('no ip proxy-arp')).map(b => b.head).join(', '));
  add('5.2', 'Interfaces', 'ICMP redirects / unreachables disabled on routed interfaces', l3.length ? l3.every(b => b.body.includes('no ip redirects') && b.body.includes('no ip unreachables')) : null, 'Add "no ip redirects" and "no ip unreachables".', 'low');
  add('5.3', 'Interfaces', 'Port security on access ports', access.length ? access.every(b => b.body.some(l => l.startsWith('switchport port-security'))) : null, 'Add "switchport port-security" (maximum 2, violation restrict) on access ports.', 'medium', access.filter(b => !b.body.some(l => l.startsWith('switchport port-security'))).map(b => b.head.replace('interface ', '')).join(', '));
  add('5.4', 'Interfaces', 'BPDU Guard on PortFast access ports', access.length ? access.filter(b => b.body.some(l => l.startsWith('spanning-tree portfast'))).every(b => b.body.some(l => l.includes('bpduguard'))) || has(/^spanning-tree portfast (edge )?bpduguard default/m) : null, 'Add "spanning-tree portfast edge bpduguard default".', 'medium');
  add('5.5', 'Interfaces', 'DHCP snooping enabled', access.length ? has(/^ip dhcp snooping/m) : null, 'Enable "ip dhcp snooping" and "ip dhcp snooping vlan <ids>"; trust only uplinks.', 'medium');
  add('5.6', 'Interfaces', 'Dynamic ARP inspection enabled', access.length ? has(/^ip arp inspection vlan/m) : null, 'Enable "ip arp inspection vlan <ids>" (needs DHCP snooping).', 'medium');
  add('5.7', 'Interfaces', 'Unused interfaces shut down', ifs.length ? live.every(b => b.body.length > 0) : null, 'Shut down and describe unused ports; move them to an unused VLAN.', 'low', live.filter(b => b.body.length === 0).map(b => b.head.replace('interface ', '')).join(', '));
  const scored = checks.filter(c => c.status !== 'n/a');
  const pts = { high: 3, medium: 2, low: 1 };
  const total = scored.reduce((n, c) => n + pts[c.sev], 0), got = scored.filter(c => c.status === 'pass').reduce((n, c) => n + pts[c.sev], 0);
  const hostname = (cfg.match(/^hostname (\S+)/m) || [])[1] || '';
  const version = (cfg.match(/^version (\S+)/m) || [])[1] || '';
  return { hostname, version, checks, score: total ? Math.round(100 * got / total) : 0, passed: scored.filter(c => c.status === 'pass').length, failed: scored.filter(c => c.status === 'fail').length, interfaces: ifs.length };
}

// --------------------------------------------------------------- syslog
const SEVN = ['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'informational', 'debug'];
const MNEMONIC_NOTES = {
  'SEC_LOGIN-4-LOGIN_FAILED': ['auth', 'Failed login'], 'SEC_LOGIN-5-LOGIN_SUCCESS': ['auth', 'Successful login'], 'SEC_LOGIN-1-QUIET_MODE_ON': ['auth', 'Login blocked after repeated failures'],
  'SSH-5-SSH2_USERAUTH': ['auth', 'SSH authentication'], 'SYS-5-CONFIG_I': ['change', 'Configuration changed'], 'PARSER-5-CFGLOG_LOGGEDCMD': ['change', 'Command logged'],
  'SEC-6-IPACCESSLOGP': ['acl', 'ACL match'], 'SEC-6-IPACCESSLOGDP': ['acl', 'ACL match (ICMP)'], 'SEC-6-IPACCESSLOGS': ['acl', 'ACL match'], 'SEC-6-IPACCESSLOGNP': ['acl', 'ACL match'],
  'PORT_SECURITY-2-PSECURE_VIOLATION': ['l2', 'Port-security violation'], 'SW_DAI-4-DHCP_SNOOPING_DENY': ['l2', 'ARP inspection drop (possible ARP spoofing)'], 'DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT': ['l2', 'DHCP server on an untrusted port (rogue DHCP)'],
  'STORM_CONTROL-3-FILTERED': ['l2', 'Broadcast/multicast storm filtered'], 'SPANTREE-2-BLOCK_BPDUGUARD': ['l2', 'BPDU received on a protected port'], 'CDP-4-NATIVE_VLAN_MISMATCH': ['l2', 'Native VLAN mismatch'],
  'LINK-3-UPDOWN': ['link', 'Interface state'], 'LINEPROTO-5-UPDOWN': ['link', 'Line protocol state'], 'SYS-5-RESTART': ['system', 'Device restarted'], 'SYS-5-RELOAD': ['system', 'Reload requested'],
  'OSPF-5-ADJCHG': ['routing', 'OSPF neighbour change'], 'BGP-5-ADJCHANGE': ['routing', 'BGP neighbour change'], 'ASA-6-106015': ['acl', 'ASA deny TCP (no connection)'], 'ASA-4-106023': ['acl', 'ASA deny by access-group'],
  'ASA-6-605004': ['auth', 'ASA login denied'], 'ASA-6-605005': ['auth', 'ASA login permitted'], 'ASA-5-111008': ['change', 'ASA command executed'],
};
export function parseSyslogLine(line) {
  const l = String(line).trim();
  if (!l) return null;
  const m = l.match(/%([A-Z0-9_]+)-(\d)-([A-Z0-9_]+):\s*(.*)$/);
  const pri = l.match(/^<(\d{1,3})>/);
  const ts = (l.match(/(\*?[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}(?:\.\d+)?)/) || [])[1] || (l.match(/(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^ ]*)/) || [])[1] || '';
  const ev = { raw: l, ts: ts.replace(/^\*/, ''), facility: '', severity: pri ? Number(pri[1]) % 8 : 6, mnemonic: '', msg: l, kind: 'other' };
  if (m) { ev.facility = m[1]; ev.severity = Number(m[2]); ev.mnemonic = `${m[1]}-${m[2]}-${m[3]}`; ev.msg = m[4]; }
  else { const a = l.match(/%(ASA|FTD)-(\d)-(\d{6}):\s*(.*)$/); if (a) { ev.facility = a[1]; ev.severity = Number(a[2]); ev.mnemonic = `${a[1]}-${a[2]}-${a[3]}`; ev.msg = a[4]; } }
  ev.sevName = SEVN[ev.severity] || 'info';
  const note = MNEMONIC_NOTES[ev.mnemonic];
  if (note) [ev.kind, ev.note] = note;
  else if (/fail(ed)? (login|password|authentication)|authentication failure|invalid user/i.test(ev.msg)) { ev.kind = 'auth'; ev.note = 'Failed login'; }
  ev.user = (ev.msg.match(/\[user:\s*([^\]]+)\]|user(?:name)?[ =:]+'?([\w.@-]+)/i) || []).slice(1).find(Boolean) || '';
  ev.src = (ev.msg.match(/\[Source:\s*([\d.]+)\]/i) || ev.msg.match(/(?:from|src|source)[ =:]+(?:inside:|outside:)?(\d{1,3}(?:\.\d{1,3}){3})/i) || ev.msg.match(/(\d{1,3}(?:\.\d{1,3}){3})\(\d+\)\s*->/) || [])[1] || '';
  const acl = ev.msg.match(/list (\S+) (denied|permitted) (\w+) (\d{1,3}(?:\.\d{1,3}){3})\(?(\d*)\)? -> (\d{1,3}(?:\.\d{1,3}){3})\(?(\d*)\)?,? (\d+) packet/);
  if (acl) Object.assign(ev, { acl: acl[1], action: acl[2], proto: acl[3], src: acl[4], sport: acl[5], dst: acl[6], dport: acl[7], packets: Number(acl[8]) });
  if (ev.mnemonic === 'SYS-5-CONFIG_I') ev.user = (ev.msg.match(/by (\S+)/) || [])[1] || ev.user;
  return ev;
}
export function analyzeSyslog(text) {
  const events = String(text || '').split('\n').map(parseSyslogLine).filter(Boolean);
  const alerts = [];
  const fails = new Map();
  for (const e of events.filter(x => x.kind === 'auth' && /fail|denied/i.test(x.note + ' ' + x.msg))) { const k = e.src || e.user || '?'; fails.set(k, (fails.get(k) || 0) + 1); }
  for (const [k, n] of fails) if (n >= 5) alerts.push(finding('high', `Brute force: ${n} failed logins from ${k}`, 'Block the source and check whether a success followed.'));
  const successAfter = events.filter(e => e.kind === 'auth' && /success|permitted/i.test(e.note + ' ' + e.msg) && fails.get(e.src || e.user) >= 3);
  for (const e of successAfter) alerts.push(finding('high', `Successful login from ${e.src || e.user} after repeated failures`, 'Possible compromised credentials: reset the password and review what was done.'));
  const changes = events.filter(e => e.kind === 'change');
  if (changes.length) alerts.push(finding(successAfter.length ? 'high' : 'medium', `${changes.length} configuration change(s) by ${[...new Set(changes.map(c => c.user || '?'))].join(', ')}`, 'Compare with change tickets; unexpected changes after a suspicious login are an incident.'));
  for (const e of events.filter(x => x.mnemonic === 'PORT_SECURITY-2-PSECURE_VIOLATION' || x.mnemonic === 'SPANTREE-2-BLOCK_BPDUGUARD')) alerts.push(finding('medium', `${e.note}: ${e.msg.slice(0, 120)}`, 'Someone plugged an unexpected device into the network.'));
  for (const e of events.filter(x => x.mnemonic === 'DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT' || x.mnemonic === 'SW_DAI-4-DHCP_SNOOPING_DENY')) alerts.push(finding('high', `${e.note}: ${e.msg.slice(0, 120)}`, 'Possible man-in-the-middle on the LAN.'));
  const denies = events.filter(e => e.acl && e.action === 'denied');
  const bySrc = new Map(); for (const d of denies) bySrc.set(d.src, (bySrc.get(d.src) || 0) + d.packets);
  const ports = new Map(); for (const d of denies) { const s = ports.get(d.src) || new Set(); s.add(d.dport); ports.set(d.src, s); }
  for (const [src, s] of ports) if (s.size >= 5) alerts.push(finding('high', `Port scan: ${src} hit ${s.size} different ports`, 'Denied by ACL; consider blocking upstream.'));
  const flaps = new Map(); for (const e of events.filter(x => x.kind === 'link')) { const k = (e.msg.match(/Interface (\S+)/) || [])[1] || '?'; flaps.set(k, (flaps.get(k) || 0) + 1); }
  for (const [k, n] of flaps) if (n >= 4) alerts.push(finding('low', `Interface ${k} changed state ${n} times`, 'Flapping link: cabling, duplex mismatch or someone unplugging it.'));
  if (events.some(e => e.mnemonic === 'SYS-5-RESTART' || e.mnemonic === 'SYS-5-RELOAD')) alerts.push(finding('medium', 'Device restarted', 'Check whether the restart was planned.'));
  const bySev = SEVN.map((n, i) => [n, events.filter(e => e.severity === i).length]).filter(x => x[1]);
  return { events, alerts: alerts.sort((a, b) => SEV[b.sev] - SEV[a.sev]), bySev, topDenied: [...bySrc].sort((a, b) => b[1] - a[1]).slice(0, 10) };
}

// ----------------------------------------------------- blocklist export
export function toWildcard(prefix) { return [0, 1, 2, 3].map(i => 255 - ((0xffffffff << (32 - prefix)) >>> (24 - 8 * i) & 255)).join('.'); }
export function toMask(prefix) { return [0, 1, 2, 3].map(i => (0xffffffff << (32 - prefix)) >>> (24 - 8 * i) & 255).join('.'); }
export function exportBlocklist(entries, format, name = 'SENTINEL-BLOCK') {
  const list = entries.map(e => { const [ip, p] = e.value.split('/'); return { ...e, ip, prefix: p ? Number(p) : (ip.includes(':') ? 128 : 32), v6: ip.includes(':') }; });
  const v4 = list.filter(x => !x.v6), v6 = list.filter(x => x.v6);
  const c = x => x.comment ? ` ${x.comment}` : '';
  switch (format) {
    case 'ios': return [`! Sentinel brain decisions, ${new Date().toISOString().slice(0, 16)}Z`, `ip access-list extended ${name}`,
      ...v4.map((x, i) => ` ${(i + 1) * 10} deny ip ${x.prefix === 32 ? 'host ' + x.ip : x.ip + ' ' + toWildcard(x.prefix)} any log`), ` ${(v4.length + 1) * 10} permit ip any any`,
      ...(v6.length ? [`ipv6 access-list ${name}-V6`, ...v6.map(x => ` deny ipv6 ${x.prefix === 128 ? 'host ' + x.ip : x.ip + '/' + x.prefix} any log`), ' permit ipv6 any any'] : []),
      '!', `interface <outside-interface>`, ` ip access-group ${name} in`].join('\n');
    case 'asa': return [`object-group network ${name}`, ...list.map(x => x.v6 ? ` network-object ${x.ip}/${x.prefix}` : x.prefix === 32 ? ` network-object host ${x.ip}` : ` network-object ${x.ip} ${toMask(x.prefix)}`),
      `access-list OUTSIDE_IN line 1 extended deny ip object-group ${name} any log`, 'access-group OUTSIDE_IN in interface outside'].join('\n');
    case 'iptables': return ['# Sentinel brain decisions', `iptables -N ${name} 2>/dev/null || iptables -F ${name}`, ...v4.map(x => `iptables -A ${name} -s ${x.ip}/${x.prefix} -j DROP  #${c(x)}`), `iptables -C INPUT -j ${name} 2>/dev/null || iptables -I INPUT -j ${name}`,
      ...(v6.length ? [`ip6tables -N ${name} 2>/dev/null || ip6tables -F ${name}`, ...v6.map(x => `ip6tables -A ${name} -s ${x.ip}/${x.prefix} -j DROP`), `ip6tables -C INPUT -j ${name} 2>/dev/null || ip6tables -I INPUT -j ${name}`] : [])].join('\n');
    case 'nftables': return ['table inet sentinel {', '  set blocked4 { type ipv4_addr; flags interval; elements = { ' + v4.map(x => `${x.ip}/${x.prefix}`).join(', ') + ' } }',
      ...(v6.length ? ['  set blocked6 { type ipv6_addr; flags interval; elements = { ' + v6.map(x => `${x.ip}/${x.prefix}`).join(', ') + ' } }'] : []),
      '  chain input { type filter hook input priority -10; policy accept;', '    ip saddr @blocked4 counter drop', ...(v6.length ? ['    ip6 saddr @blocked6 counter drop'] : []), '  }', '}'].join('\n');
    case 'nginx': return ['# include in the server {} block', ...list.map(x => `deny ${x.ip}${x.prefix === (x.v6 ? 128 : 32) ? '' : '/' + x.prefix};${c(x) ? '  #' + c(x) : ''}`)].join('\n');
    case 'cloudflare': return `(ip.src in {${list.map(x => x.prefix === (x.v6 ? 128 : 32) ? x.ip : `${x.ip}/${x.prefix}`).join(' ')}})`;
    default: return list.map(x => `${x.ip}/${x.prefix}`).join('\n');
  }
}

// ----------------------------------------------------- subnet calculator
const ip2n = ip => ip.split('.').reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;
const n2ip = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');
export function subnetInfo(input) {
  const s = String(input || '').trim();
  let m = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s*(?:\/\s*(\d{1,2})|\s+(\d{1,3}(?:\.\d{1,3}){3}))?$/);
  if (!m || m[1].split('.').some(o => Number(o) > 255)) throw new Error('enter an IPv4 address with /prefix or a dotted mask, e.g. 198.51.100.0/24');
  let prefix = 32;
  if (m[2] !== undefined) prefix = Number(m[2]);
  else if (m[3]) { const mask = ip2n(m[3]); const inv = (~mask) >>> 0; if ((inv & (inv + 1)) !== 0) throw new Error('mask is not contiguous'); prefix = 32 - Math.log2(inv + 1); }
  if (prefix > 32) throw new Error('prefix must be 0-32');
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const ip = ip2n(m[1]), net = (ip & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0;
  const size = 2 ** (32 - prefix);
  const usable = prefix >= 31 ? size : size - 2;
  const first = prefix >= 31 ? net : net + 1, last = prefix >= 31 ? bc : bc - 1;
  const o1 = net >>> 24;
  const kind = [[ip2n('10.0.0.0'), 8, 'private (RFC 1918)'], [ip2n('172.16.0.0'), 12, 'private (RFC 1918)'], [ip2n('192.168.0.0'), 16, 'private (RFC 1918)'], [ip2n('127.0.0.0'), 8, 'loopback'], [ip2n('169.254.0.0'), 16, 'link-local'],
    [ip2n('100.64.0.0'), 10, 'carrier-grade NAT (RFC 6598)'], [ip2n('192.0.2.0'), 24, 'documentation TEST-NET-1 (RFC 5737)'], [ip2n('198.51.100.0'), 24, 'documentation TEST-NET-2 (RFC 5737)'], [ip2n('203.0.113.0'), 24, 'documentation TEST-NET-3 (RFC 5737)'],
    [ip2n('198.18.0.0'), 15, 'benchmarking (RFC 2544)'], [ip2n('224.0.0.0'), 4, 'multicast']].find(([b, p]) => ((ip & ((0xffffffff << (32 - p)) >>> 0)) >>> 0) === b);
  return { input: s, address: n2ip(ip), prefix, mask: n2ip(mask), wildcard: n2ip((~mask) >>> 0), network: n2ip(net), broadcast: prefix >= 31 ? '—' : n2ip(bc), first: n2ip(first), last: n2ip(last), size, usable,
    cidr: `${n2ip(net)}/${prefix}`, class: o1 < 128 ? 'A' : o1 < 192 ? 'B' : o1 < 224 ? 'C' : o1 < 240 ? 'D (multicast)' : 'E', scope: kind ? kind[2] : 'public',
    contains: other => { try { const o = ip2n(other.trim()); return ((o & mask) >>> 0) === net; } catch { return false; } } };
}

// ----------------------------------------------------------- hashes
const HASH_TYPES = [
  [/^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$/, 'bcrypt', 'strong (slow, salted)'], [/^\$argon2(id|i|d)\$/, 'Argon2', 'strong (slow, salted)'], [/^\$y\$/, 'yescrypt', 'strong (Linux /etc/shadow)'],
  [/^\$6\$/, 'sha512crypt', 'acceptable (Linux /etc/shadow)'], [/^\$5\$/, 'sha256crypt', 'acceptable'], [/^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$/, 'md5crypt (also Cisco type 5)', 'weak: crackable on GPUs'],
  [/^\$8\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}$/, 'Cisco type 8 (PBKDF2-SHA256)', 'good'], [/^\$9\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}$/, 'Cisco type 9 (scrypt)', 'strong'],
  [/^pbkdf2_sha256\$\d+\$/, 'Django PBKDF2-SHA256', 'good'], [/^pbkdf2\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/, 'PBKDF2-SHA256 (Sentinel format)', 'good'], [/^\*[0-9A-F]{40}$/, 'MySQL 4.1+ (double SHA-1)', 'weak: unsalted'],
  [/^[0-9a-f]{128}$/i, 'SHA-512 (or SHA3-512)', 'fast hash: fine for files, wrong for passwords'], [/^[0-9a-f]{96}$/i, 'SHA-384', 'fast hash'], [/^[0-9a-f]{64}$/i, 'SHA-256 (or SHA3-256)', 'fast hash: fine for files, wrong for passwords'],
  [/^[0-9a-f]{56}$/i, 'SHA-224', 'fast hash'], [/^[0-9a-f]{40}$/i, 'SHA-1', 'broken for collisions; wrong for passwords'], [/^[0-9a-f]{32}$/i, 'MD5 or NTLM', 'broken: crackable instantly'],
  [/^\d{2}[0-9A-F]{4,}$/, 'Cisco type 7', 'reversible: not a hash at all'], [/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/, 'JWT (signed token, not a hash)', 'decode it in the decoder'],
];
export function identifyHash(h) {
  const s = String(h || '').trim();
  const out = HASH_TYPES.filter(([re]) => re.test(s)).map(([, name, note]) => ({ name, note }));
  if (out.some(x => x.name === 'Cisco type 7') && !/^\d{2}([0-9A-F]{2})+$/.test(s)) return out.filter(x => x.name !== 'Cisco type 7');
  return out;
}
// MD5 (RFC 1321), for IOC hashing; WebCrypto has no MD5.
export function md5(str) {
  const bytes = typeof str === 'string' ? new TextEncoder().encode(str) : str;
  const K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0);
  const S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
  const len = bytes.length, total = (((len + 8) >> 6) + 1) * 64;
  const buf = new Uint8Array(total); buf.set(bytes); buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, (len * 8) >>> 0, true); dv.setUint32(total - 4, Math.floor(len / 0x20000000), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  for (let o = 0; o < total; o += 64) {
    let A = a0, B = b0, Cc = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & Cc) | (~B & D); g = i; } else if (i < 32) { F = (D & B) | (~D & Cc); g = (5 * i + 1) % 16; } else if (i < 48) { F = B ^ Cc ^ D; g = (3 * i + 5) % 16; } else { F = Cc ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + K[i] + dv.getUint32(o + g * 4, true)) >>> 0;
      A = D; D = Cc; Cc = B; B = (B + ((F << S[i]) | (F >>> (32 - S[i])))) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + Cc) >>> 0; d0 = (d0 + D) >>> 0;
  }
  return [a0, b0, c0, d0].map(x => [0, 8, 16, 24].map(s => ((x >>> s) & 255).toString(16).padStart(2, '0')).join('')).join('');
}

// ----------------------------------------------------------- report writer
export function incidentReport({ incident, actions, events, alerts, run, analyst = 'SOC analyst', attackName = x => x }) {
  const i = incident;
  const evs = events.filter(e => i.sources.includes(e.src));
  const cnt = v => evs.filter(e => e.verdict === v).length;
  const comp = evs.filter(e => e.compromised);
  const iso = t => new Date(t).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const acts = actions.filter(a => a.incident === i.id && a.kind !== 'expired');
  const attacks = [...new Set(evs.map(e => e.attack).filter(Boolean))].map(attackName);
  const paths = [...new Set(evs.map(e => e.method + ' ' + e.path.split('?')[0]))].slice(0, 12);
  const rules = [...new Set(evs.flatMap(e => e.rules || []))];
  return `# Incident report: ${i.id}, ${i.title}

| | |
|---|---|
| Severity | ${i.tier} |
| Status | ${i.status} |
| Confidence | ${i.confidence.toFixed(3)} |
| Opened | ${iso(i.opened)} |
| Last update | ${iso(i.updated)} |
| Run | ${run.id} (protection ${run.mode === 'monitor' ? 'OFF' : 'ON'}) |
| Prepared by | ${analyst} |

## 1. Executive summary

Between ${evs[0] ? iso(evs[0].ts) : '-'} and ${evs.length ? iso(evs[evs.length - 1].ts) : '-'}, ${i.sources.length} source address${i.sources.length === 1 ? '' : 'es'} sent ${evs.length} requests to the NovaGear shop${attacks.length ? ` (${attacks.join(', ')})` : ''}. Sentinel blocked ${cnt('blocked')} on signatures, dropped ${cnt('dropped')} and challenged ${cnt('challenged')} after brain decisions; ${cnt('allowed')} reached the application and **${comp.length} succeeded**. The response brain took ${acts.length} action${acts.length === 1 ? '' : 's'} without human input${acts.some(a => a.needs_approval) ? ' and asked a human to approve a wider block' : ''}.

## 2. Timeline

| Time (UTC) | Event |
|---|---|
${[...(evs[0] ? [[evs[0].ts, `First request: \`${evs[0].method} ${evs[0].path.slice(0, 80)}\` from ${evs[0].src} → ${evs[0].verdict}`]] : []),
    ...acts.map(a => [a.ts, `Brain: **${a.kind}** ${a.target} (${a.tier}, confidence ${a.confidence}). ${a.reason}`]),
    ...alerts.filter(a => a.incident === i.id).map(a => [a.ts, `Alert to SOC head: ${a.title}`]),
    ...comp.map(e => [e.ts, `**Application compromised:** ${e.compromised} (\`${e.method} ${e.path.slice(0, 80)}\`)`]),
    ...(evs.length ? [[evs[evs.length - 1].ts, 'Last request from these sources']] : [])].sort((a, b) => a[0] - b[0]).map(([t, x]) => `| ${iso(t).slice(11, 19)} | ${x.replace(/\|/g, '\\|')} |`).join('\n')}

## 3. Affected assets

${paths.map(p => `- \`${p}\``).join('\n') || '- none recorded'}

## 4. Indicators of compromise

| Type | Value |
|---|---|
${i.sources.map(s => `| IP address | ${s} |`).join('\n')}
${i.fps.map(f => `| Client fingerprint | ${f} |`).join('\n')}
${[...new Set(evs.map(e => e.ua).filter(Boolean))].slice(0, 6).map(u => `| User agent | ${u.replace(/\|/g, '\\|')} |`).join('\n')}

## 5. Detection

- Engine rules matched: ${rules.join(', ') || 'none (behavioural detection only)'}
- Brain evidence:
${acts.filter(a => (a.evidence || []).length).map(a => `  - ${a.kind} ${a.target}: ${a.evidence.join('; ')}`).join('\n') || '  - none'}

## 6. Containment and response

${acts.map(a => `- ${iso(a.ts)}: ${a.kind} **${a.target}**${a.expires ? `, expires ${iso(a.expires)}` : ''}${a.needs_approval ? ' (awaiting human approval)' : ''}`).join('\n') || '- no actions'}

## 7. Recommendations

${[comp.length ? '- Treat the application as compromised for the affected endpoints: rotate credentials and secrets, review data accessed, and add a rule for the missed payload.' : '- No request succeeded; no remediation of the application is required.',
    acts.some(a => a.kind === 'recommend-block-net' && !a.approved) ? '- Review and approve or reject the pending network block.' : '',
    i.sources.length > 1 ? '- Share the indicators above with upstream providers and threat-intel platforms (STIX export).' : '- Add the source address to the perimeter blocklist (see Analyst toolkit → Blocklist export).',
    '- Keep the event log, packet capture and this report as evidence.'].filter(Boolean).join('\n')}
`;
}
