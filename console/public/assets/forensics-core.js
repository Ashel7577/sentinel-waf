// Forensics engine: in-dashboard investigation of a run, no external tools.
// The detection techniques are reimplemented here as original code, informed
// by how well-known open-source tools categorise attacks (sqlmap's SQLi
// technique classes and DBMS error fingerprints, Nikto's probe categories):
// the techniques and signatures are facts; the implementation is ours.
//
//   classifyPayload(value, location)  attack family, technique, DBMS, severity
//   classifyRecon(path)               recon probe category
//   attributeTool(ua, families)       likely tool behind a request
//   safeguardChain(event)             what each defence layer did, in order
//   rootCause(event)                  why a breached request got through + fix
//   sha256hex(str)                    sync SHA-256 (evidence hash chain)
//   buildChain(events)                tamper-evident chain over the event log
//   verifyChain(records)              detect any edit, insert or reorder
//   responseMetrics(events, actions)  time-to-detect, time-to-contain, dwell
//   investigate(ip, data)             full forensic case for one source

// ----------------------------------------------- SHA-256 (sync, RFC 6234)
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
const rotr = (x, n) => (x >>> n) | (x << (32 - n));
export function sha256hex(input) {
  const msg = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const l = msg.length, bitLen = l * 8;
  const withOne = l + 1;
  const total = (((withOne + 8) + 63) & ~63);
  const buf = new Uint8Array(total);
  buf.set(msg); buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 4, bitLen >>> 0);
  dv.setUint32(total - 8, Math.floor(bitLen / 0x100000000));
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a, h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let o = 0; o < total; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) { const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3); const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10); w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0; }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25), ch = (e & f) ^ (~e & g), t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22), maj = (a & b) ^ (a & c) ^ (b & c), t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map(x => (x >>> 0).toString(16).padStart(8, '0')).join('');
}

// ------------------------------------------------- payload classification
// DBMS fingerprints from the error string a backend leaks (what sqlmap keys on).
const DBMS_ERR = [
  [/you have an error in your sql syntax|mysql_fetch|mysqli?|mariadb/i, 'MySQL / MariaDB'],
  [/pg_sleep|postgresql|pg_query|syntax error at or near/i, 'PostgreSQL'],
  [/microsoft sql|odbc sql server|unclosed quotation|conversion failed|incorrect syntax near|sys\.databases/i, 'Microsoft SQL Server'],
  [/\bORA-\d{5}|oracle error|quoted string not properly/i, 'Oracle'],
  [/sqlite_|sqlite3|unrecognized token/i, 'SQLite'],
];
export function dbmsFromError(text) { const t = String(text || ''); for (const [re, name] of DBMS_ERR) if (re.test(t)) return name; return ''; }

// SQLi technique, named as the five sqlmap recognises.
function sqliTechnique(v) {
  const s = v.toLowerCase();
  if (/\bunion\b[\s\S]*\bselect\b/.test(s)) return 'UNION query';
  if (/\border\s+by\s+\d+/.test(s)) return 'UNION query (column-count enumeration)';
  if (/\b(sleep|benchmark|pg_sleep|waitfor\s+delay|dbms_pipe)\b/.test(s)) return 'time-based blind';
  if (/\b(extractvalue|updatexml|convert\s*\(|cast\s*\(|floor\s*\(\s*rand|exp\s*\()/.test(s)) return 'error-based';
  if (/;\s*(select|insert|update|delete|drop|exec)/.test(s)) return 'stacked queries';
  if (/('|\b)\s*(or|and)\s*('?\s*\d|'[^']*'\s*=\s*'|\d+\s*=\s*\d)/.test(s) || /\b(or|and)\s+1\s*=\s*1\b/.test(s)) return 'boolean-based blind';
  return 'generic / probe';
}
function xssVector(v) {
  const s = v.toLowerCase();
  if (/<\s*script/.test(s)) return 'script tag';
  if (/<\s*svg/.test(s)) return 'SVG';
  if (/<\s*img|<\s*iframe/.test(s)) return 'HTML element';
  if (/on\w+\s*=/.test(s)) return 'event handler';
  if (/javascript\s*:/.test(s)) return 'javascript: URI';
  return 'generic';
}
const FAMILY = [
  ['log4shell', 'Log4Shell (JNDI)', v => /\$\{jndi:|\$\{\$\{|\$\{(?:lower|upper|env|sys|date|java):/i.test(v)],
  ['cmdi', 'OS command injection', v => /[;|&`]\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|ls|ping|nslookup|powershell)\b|\$\((?:[^)]*\b(?:id|curl|wget|cat)\b)|`[^`]*\b(?:id|curl|cat)\b/i.test(v)],
  ['sqli', 'SQL injection', v => /\bunion\b[\s\S]*\bselect\b|\bselect\b[\s\S]*\bfrom\b|'\s*(?:or|and|union|;|--|\|\|)|\b(?:or|and)\b\s*(?:'?\s*\d+\s*=|'[^']*'\s*=|\d+\s*>|true\b)|\b(?:sleep|benchmark|pg_sleep|dbms_pipe)\s*\(|\bwaitfor\s+delay\b|\b(?:extractvalue|updatexml|load_file)\s*\(|;\s*(?:select|insert|update|delete|drop|exec)\b/i.test(v)],
  ['xss', 'Cross-site scripting', v => /<\s*script|<\s*svg|<\s*iframe|<\s*img[^>]*\bon\w+\s*=|\bon(?:error|load|click|mouseover|focus|toggle)\s*=|javascript\s*:|\b(?:alert|prompt|confirm)\s*\(/i.test(v)],
  ['ssrf', 'SSRF', v => /169\.254\.169\.254|metadata\.google|\blocalhost\b|127\.0\.0\.1|\bfile:\/\/|\b(?:gopher|dict|ldap):\/\/|\[::1\]|0\.0\.0\.0/i.test(v)],
  ['traversal', 'Path traversal', v => /\.\.[\/\\]|%2e%2e|\.\.%2f|%252e%252e|\.\.%5c|\/etc\/passwd|\/etc\/shadow|boot\.ini|win\.ini|\/proc\/self/i.test(v)],
  ['ssti', 'Template injection', v => /\{\{\s*[\w.\[\]'()*+\-\/ ]+\s*\}\}|\$\{\s*[\d\s*+\/\-]+\s*\}|<%=?[\s\S]*%>|#\{[\s\S]*\}|__class__|__globals__/i.test(v)],
  ['xxe', 'XXE', v => /<!entity|<!doctype[^>]+system/i.test(v)],
  ['nosqli', 'NoSQL injection', v => /\$ne\b|\$gt\b|\$where\b|\$regex\b|\$in\b|\$nin\b/i.test(v)],
  ['rce', 'Remote code execution', v => /\(\)\s*\{\s*:|system\s*\(|passthru\s*\(|shell_exec\s*\(|\beval\s*\(|Runtime\.getRuntime/i.test(v)],
];
export function classifyPayload(value, location = '') {
  const v = String(value || '');
  for (const [id, name, test] of FAMILY) {
    if (!test(v)) continue;
    const out = { family: id, familyName: name, location, payload: v.length > 160 ? v.slice(0, 160) + '…' : v, technique: '', severity: 'high' };
    if (id === 'sqli') out.technique = sqliTechnique(v);
    else if (id === 'xss') out.technique = xssVector(v);
    else if (id === 'traversal') out.technique = /%2e|%2f|%5c/i.test(v) ? 'encoded ../' : 'plain ../';
    else if (id === 'ssrf') out.technique = /169\.254\.169\.254|metadata/i.test(v) ? 'cloud metadata' : /file:|gopher:|dict:/i.test(v) ? 'non-HTTP scheme' : 'loopback / internal';
    return out;
  }
  return null;
}

// ------------------------------------------------- recon categorisation (Nikto-style classes)
const RECON = [
  [/\.(git|svn|hg|bzr)(\/|$)/i, 'Exposed version control'],
  [/\.(env|ht(access|passwd)|ds_store|aws\/credentials|npmrc)/i, 'Config / secret file'],
  [/\.(bak|old|sql|zip|tar|gz|rar|7z|swp|save|orig|~)(\?|$)/i, 'Backup / archive'],
  [/(phpmyadmin|adminer|pma|dbadmin)/i, 'Database admin panel'],
  [/(wp-admin|wp-login|administrator|\/admin(\/|$)|\/manager|\/console)/i, 'Admin panel'],
  [/(server-status|server-info|actuator|\/metrics|\/debug|phpinfo|info\.php)/i, 'Server status / debug'],
  [/(id_rsa|id_dsa|\.pem|\.key|\.ppk|authorized_keys)/i, 'Private key / credential'],
  [/(cgi-bin|\.cgi|\.pl)(\?|$)/i, 'CGI script'],
  [/(web\.config|\.config|settings\.py|wp-config|config\.php)/i, 'Application configuration'],
  [/\/(test|old|new|backup|tmp|temp|dev|staging)(\/|$)/i, 'Development / temp path'],
];
export function classifyRecon(path) { const p = String(path || '').split('?')[0]; for (const [re, cat] of RECON) if (re.test(p)) return cat; return 'Other probe'; }

// ------------------------------------------------- tool attribution
const TOOLS = [
  [/sqlmap/i, 'sqlmap (SQL injection)'], [/nikto/i, 'Nikto (web scanner)'], [/nmap|masscan/i, 'nmap / masscan'],
  [/dirb|dirsearch|gobuster|feroxbuster|ffuf/i, 'directory brute-forcer'], [/nuclei/i, 'Nuclei'], [/zap|zaproxy/i, 'OWASP ZAP'],
  [/burp|burpsuite/i, 'Burp Suite'], [/commix/i, 'commix (command injection)'], [/hydra|medusa|patator/i, 'Hydra / Medusa (brute force)'],
  [/wpscan/i, 'WPScan'], [/sqlninja/i, 'sqlninja'], [/havij/i, 'Havij'], [/python-requests|go-http|curl|wget|libwww|scrapy/i, 'script / library client'],
  [/log4j-scan|log4shell/i, 'log4j-scan'], [/xsstrike|dalfox/i, 'XSStrike / Dalfox'], [/openbullet|sentry\s*mba/i, 'OpenBullet / Sentry MBA (stuffing)'],
];
export function attributeTool(ua, families = []) {
  const u = String(ua || '');
  for (const [re, name] of TOOLS) if (re.test(u)) return { tool: name, from: 'user agent', confidence: 0.9 };
  const fam = new Set(families);
  if (fam.size >= 3) return { tool: 'multi-vector scanner', from: 'payload variety', confidence: 0.5 };
  if (fam.has('sqli')) return { tool: 'automated SQL injection tool', from: 'payload pattern', confidence: 0.5 };
  if (!u || u.length < 12) return { tool: 'non-browser client (no/odd user agent)', from: 'user agent', confidence: 0.4 };
  return { tool: 'unidentified', from: '', confidence: 0.2 };
}

// ------------------------------------------------- per-request safeguard chain
export function safeguardChain(e) {
  const steps = [];
  const edge = ['Cloudflare edge', 'TLS termination, network DDoS protection and managed rules', e.cf_edge ? 'stopped here (managed rule)' : 'passed'];
  steps.push({ layer: 'Edge', detail: edge[1], result: e.verdict === 'dropped' ? 'passed (source already blocked)' : 'passed', ok: true });
  steps.push({ layer: 'Brain enforcement', detail: 'checks whether the source, fingerprint or account is under an action', result: e.verdict === 'dropped' ? 'DROPPED — source was already blocked' : e.verdict === 'challenged' ? 'CHALLENGED — client must pass a check' : 'no active action for this client', ok: e.verdict === 'dropped' || e.verdict === 'challenged', acted: e.verdict === 'dropped' || e.verdict === 'challenged' });
  if (e.verdict !== 'dropped' && e.verdict !== 'challenged') {
    steps.push({ layer: 'Normalisation', detail: 'URL / entity / unicode decoding and dual-parse checks so encoded payloads cannot hide', result: 'decoded and inspected', ok: true });
    const blocked = e.verdict === 'blocked';
    steps.push({ layer: 'Signature engine', detail: 'SQLi/XSS/cmdi/traversal analysers and extended rules, anomaly score ' + (e.score || 0), result: blocked ? `BLOCKED — matched ${(e.cats || []).join(', ') || 'rules'} (${(e.rules || []).join(', ')})` : e.would_block ? 'would block (protection off)' : 'no signature matched', ok: blocked, acted: blocked });
    if (!blocked && !e.would_block) steps.push({ layer: 'Application', detail: 'the request reached NovaGear', result: e.compromised ? `COMPROMISED — ${e.compromised}` : `handled, HTTP ${e.status}`, ok: !e.compromised, breach: Boolean(e.compromised) });
  }
  return steps;
}

// ------------------------------------------------- root cause for a breach
export function rootCause(e) {
  if (!e.compromised) return null;
  const cls = classifyPayload(decodeURIComponent((e.path || '').split('?')[1] || e.path || ''), 'request');
  const fam = cls ? cls.familyName : 'the attack';
  const fixes = {
    sqli: 'Use parameterised queries; the id parameter is concatenated into SQL. Add a signature for this payload shape.',
    cmdi: 'Never pass input to a shell; call the program with an argument array. Validate the host parameter.',
    traversal: 'Map downloads to ids, canonicalise the path and confirm it stays in the base directory.',
    ssrf: 'Allowlist destinations and block private/link-local ranges after DNS resolution.',
    ssti: 'Pass user input as template data, never as the template.',
    xss: 'Encode output for its context and set a strict Content-Security-Policy.',
    log4shell: 'Patch the logging library and block outbound LDAP/RMI from the server.',
  };
  return {
    what: `${fam} reached the application and succeeded: ${e.compromised}`,
    why: e.would_block ? 'Protection was OFF for this run, so the engine detected the attack but did not block it.' : 'No signature matched this exact payload, so it was allowed through. This is a detection gap.',
    technique: cls ? `${cls.familyName}${cls.technique ? ' — ' + cls.technique : ''}` : 'unclassified',
    fix: (e.would_block ? 'Turn protection on. ' : '') + (cls && fixes[cls.family] ? fixes[cls.family] : 'Add a rule for this payload and fix the underlying code.'),
  };
}

// ------------------------------------------------- evidence hash chain
export function canonical(e) {
  return JSON.stringify([e.seq, e.ts, e.src, e.fp, e.method, e.path, e.status, e.verdict, e.score || 0, (e.rules || []).join(','), e.compromised || '']);
}
export function buildChain(events) {
  let prev = '0'.repeat(64);
  return events.map(e => { const hash = sha256hex(prev + '|' + canonical(e)); const rec = { seq: e.seq, prev, hash }; prev = hash; return rec; });
}
export function verifyChain(events, records) {
  if (events.length !== records.length) return { ok: false, brokenAt: Math.min(events.length, records.length), reason: 'record count does not match the event log' };
  let prev = '0'.repeat(64);
  for (let i = 0; i < events.length; i++) {
    const expect = sha256hex(prev + '|' + canonical(events[i]));
    if (records[i].prev !== prev) return { ok: false, brokenAt: i, reason: `record ${i} does not link to the previous hash` };
    if (records[i].hash !== expect) return { ok: false, brokenAt: i, reason: `event ${events[i].seq} was altered, inserted or reordered` };
    prev = records[i].hash;
  }
  return { ok: true, length: events.length, head: records.length ? records[records.length - 1].hash : '' };
}

// ------------------------------------------------- response-time metrics
export function responseMetrics(events, actions) {
  const bySrc = new Map();
  for (const e of events) { if (e.role === 'user') continue; const r = bySrc.get(e.src) || { first: e.ts, firstStop: null, hostile: [] }; r.first = Math.min(r.first, e.ts); if (e.verdict !== 'allowed' && r.firstStop == null) r.firstStop = e.ts; bySrc.set(e.src, r); }
  const acts = actions.filter(a => a.kind !== 'expired');
  const detect = [];
  for (const [src, r] of bySrc) { const act = acts.find(a => a.target === src); if (act) detect.push((act.ts - r.first) / 1000); }
  const contain = [];
  const contained = acts.filter(a => a.kind === 'contained');
  for (const c of contained) { const inc = c.incident; const firstHostile = Math.min(...events.filter(e => e.role !== 'user').map(e => e.ts).concat(acts.filter(a => a.incident === inc).map(a => a.ts))); if (isFinite(firstHostile)) contain.push((c.ts - firstHostile) / 1000); }
  const breaches = events.filter(e => e.compromised);
  const avg = a => a.length ? a.reduce((n, x) => n + x, 0) / a.length : null;
  return {
    firstBlockMs: acts.find(a => a.kind === 'block-ip') ? acts.find(a => a.kind === 'block-ip').ts - (events[0] ? events[0].ts : 0) : null,
    timeToDetect: avg(detect), fastestDetect: detect.length ? Math.min(...detect) : null,
    timeToContain: avg(contain),
    decisions: acts.length, sourcesActioned: new Set(acts.map(a => a.target)).size,
    breaches: breaches.length,
    accuracy: (() => { const att = events.filter(e => e.role !== 'user'); const users = events.filter(e => e.role === 'user'); const stopped = att.filter(e => e.verdict !== 'allowed' || e.would_block).length; const fp = users.filter(e => e.verdict !== 'allowed').length; return { attacks: att.length, detected: stopped, missed: att.filter(e => e.compromised).length, users: users.length, falsePositives: fp, detectRate: att.length ? stopped / att.length : null, fpRate: users.length ? fp / users.length : null }; })(),
  };
}

// ------------------------------------------------- full investigation of one source
export function investigate(ip, data) {
  const { events = [], actions = [], brain = {}, attackName = x => x } = data || {};
  const evs = events.filter(e => e.src === ip).sort((a, b) => a.ts - b.ts);
  if (!evs.length) return { ip, found: false };
  const acts = actions.filter(a => a.target === ip && a.kind !== 'expired');
  const families = new Map(), recon = new Map(), techniques = new Map();
  let firstHit = null, firstStop = null;
  const payloads = [];
  for (const e of evs) {
    const qs = (e.path || '').split('?').slice(1).join('?');
    const val = safeDecode(qs || (e.path || ''));
    const cls = classifyPayload(val, e.path && e.path.includes('?') ? e.path.split('?')[0] : e.path);
    if (cls) { families.set(cls.familyName, (families.get(cls.familyName) || 0) + 1); if (cls.technique) techniques.set(cls.familyName + ': ' + cls.technique, (techniques.get(cls.familyName + ': ' + cls.technique) || 0) + 1); if (payloads.length < 12) payloads.push({ ts: e.ts, ...cls, verdict: e.verdict }); if (firstHit == null) firstHit = e.ts; }
    if (e.probe || e.status === 404) recon.set(classifyRecon(e.path), (recon.get(classifyRecon(e.path)) || 0) + 1);
    if (e.verdict !== 'allowed' && firstStop == null) firstStop = e.ts;
  }
  const ua = evs.map(e => e.ua).find(Boolean) || '';
  const attribution = attributeTool(ua, [...new Set(evs.flatMap(e => e.cats || []))]);
  const breaches = evs.filter(e => e.compromised).map(e => ({ ts: e.ts, path: e.path, ...rootCause(e) }));
  const inc = (brain.incidents || []).find(i => i.sources.includes(ip));
  const c = v => evs.filter(e => e.verdict === v).length;
  return {
    ip, found: true, requests: evs.length, ua, attribution,
    window: { first: evs[0].ts, last: evs[evs.length - 1].ts, firstHit, firstStop },
    timeToBlock: acts.find(a => /block/.test(a.kind)) && firstHit != null ? (acts.find(a => /block/.test(a.kind)).ts - (firstStop || firstHit)) : null,
    verdicts: { blocked: c('blocked'), dropped: c('dropped'), challenged: c('challenged'), allowed: c('allowed') },
    families: [...families.entries()].sort((a, b) => b[1] - a[1]),
    techniques: [...techniques.entries()].sort((a, b) => b[1] - a[1]),
    recon: [...recon.entries()].sort((a, b) => b[1] - a[1]),
    payloads, breaches, actions: acts, incident: inc ? inc.id : '',
    enforced: brain.blocked_ip && brain.blocked_ip[ip] ? 'blocked' : brain.rate_limited && brain.rate_limited[ip] ? 'rate-limited' : 'none',
    attackNames: [...new Set(evs.map(e => e.attack).filter(Boolean))].map(attackName),
  };
}
function safeDecode(s) { try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch { return String(s); } }
