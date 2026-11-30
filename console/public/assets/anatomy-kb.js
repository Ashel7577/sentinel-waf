// Reference data for the Attack anatomy view, one entry per attack in
// attacks.js: the standards mapping (OWASP Top 10:2025, CWE, CAPEC), the
// vulnerable code pattern the NovaGear shop imitates next to its fix, which
// Sentinel layers can stop it, and what remains a risk. CAPEC ids are given
// only where the mapping is exact.

export const LAYERS = {
  brain: { name: 'Brain enforcement', short: 'brain', desc: 'An earlier decision (block, challenge, rate limit, protected account) refuses the request before it is inspected.', color: '#db2777' },
  'virtual-patch': { name: 'Virtual patch', short: 'patch', desc: 'A positive-security rule the brain derived from learned benign traffic: the parameter must keep its normal shape.', color: '#a78bfa' },
  ownership: { name: 'Ownership check', short: 'BOLA', desc: 'The session asks for a private object it was never shown.', color: '#38bdf8' },
  signatures: { name: 'Signature engine', short: 'signatures', desc: 'Decoding, the SQL / HTML / shell analysers and the rule file score the request; 5 or more blocks it.', color: '#f43f5e' },
  origin: { name: 'Reached the shop', short: 'origin', desc: 'Nothing refused the request; the application answered it.', color: '#2f8f5b' },
};

export const OWASP25 = {
  A01: 'A01:2025 Broken Access Control', A02: 'A02:2025 Security Misconfiguration', A03: 'A03:2025 Software Supply Chain Failures',
  A05: 'A05:2025 Injection', A06: 'A06:2025 Insecure Design', A07: 'A07:2025 Authentication Failures',
};

export const KB = {
  recon: {
    owasp: 'A02', cwe: ['CWE-538'], capec: [],
    lang: 'nginx',
    vuln: `# The deploy copies the whole project into the web root
location / {
    root /srv/novagear;          # .env, .git/ and backup.sql are in here
    autoindex on;
}`,
    fix: `location / {
    root /srv/novagear/public;   # build output only
}
location ~ /\\.(?!well-known) { deny all; }   # never serve dotfiles`,
    layers: ['signatures', 'brain'],
    detect: 'The scanner user agent matches rule 9011, and every probe of a missing or sensitive path adds evidence (p = 0.04 each). Probing alone is capped at confidence 0.65, so recon earns a watchlist, never a block.',
    residual: 'A careful scanner with a browser user agent probing slowly only reaches the watchlist; what protects the files is not deploying them.',
  },
  sqli: {
    owasp: 'A05', cwe: ['CWE-89'], capec: ['CAPEC-66'],
    lang: 'js',
    vuln: `// GET /api/products?id=3
const rows = await db.query(
  "SELECT id, name, price FROM products WHERE id = " + req.query.id
);`,
    fix: `const id = Number.parseInt(req.query.id, 10);
if (!Number.isInteger(id)) return res.status(400).end();
const rows = await db.query(
  "SELECT id, name, price FROM products WHERE id = ?", [id]
);`,
    layers: ['signatures', 'virtual-patch', 'brain'],
    detect: 'The SQL tokenizer reads the value the way the database would (strings, comments, operators), so a tautology or UNION is caught whatever its encoding. After two signature blocks on ?id, the brain patches the parameter: it has only ever been an integer in benign traffic.',
    residual: 'None for this parameter once patched: the patch refuses every non-integer, including payloads no signature knows.',
  },
  xss: {
    owasp: 'A05', cwe: ['CWE-79'], capec: ['CAPEC-591'],
    lang: 'js',
    vuln: `// GET /search?q=...
res.send(\`<h1>Results for "\${req.query.q}"</h1>\`);`,
    fix: `res.send(\`<h1>Results for "\${escapeHtml(req.query.q)}"</h1>\`);
// plus: Content-Security-Policy: script-src 'self'`,
    layers: ['signatures', 'brain'],
    detect: 'The XSS analyser parses tags, event-handler attributes and javascript: URIs after HTML-entity and percent decoding.',
    residual: 'Free text has no learnable shape, so no virtual patch: output encoding and a CSP are the real fix.',
  },
  'xss-stored': {
    owasp: 'A05', cwe: ['CWE-79'], capec: ['CAPEC-592'],
    lang: 'js',
    vuln: `// POST /product/3/review
await db.reviews.insert({ text: req.body.text });
// later, on every product page:
html += \`<div>\${review.text}</div>\`;`,
    fix: `html += \`<div>\${escapeHtml(review.text)}</div>\`;   // encode on output
// optionally sanitise on input with an allow-list (DOMPurify)`,
    layers: ['signatures', 'brain'],
    detect: 'The form body is inspected field by field; the script is refused before it is ever stored.',
    residual: 'Anything stored before Sentinel was deployed is not re-checked: fix the rendering.',
  },
  cmdi: {
    owasp: 'A05', cwe: ['CWE-78'], capec: ['CAPEC-88'],
    lang: 'js',
    vuln: `// GET /api/ping?host=api.novagear.shop
exec("ping -c 3 " + req.query.host, (err, out) => res.send(out));`,
    fix: `if (!/^[a-z0-9.-]{1,253}$/i.test(req.query.host)) return res.status(400).end();
execFile("ping", ["-c", "3", req.query.host], (err, out) => res.send(out));`,
    layers: ['signatures', 'virtual-patch', 'brain'],
    detect: 'The shell analyser tokenizes the value like sh does: separators, substitutions and redirections. OS command injection is the most common weakness among the vulnerabilities CISA added to KEV in 2025.',
    residual: 'None for ?host once patched: it has only ever held a host name.',
  },
  traversal: {
    owasp: 'A01', cwe: ['CWE-22'], capec: ['CAPEC-126'],
    lang: 'js',
    vuln: `// GET /download?file=invoice-1004.pdf
res.sendFile("/srv/invoices/" + req.query.file);`,
    fix: `const name = path.basename(req.query.file);
if (!/^invoice-\\d+\\.pdf$/.test(name)) return res.status(400).end();
res.sendFile(name, { root: "/srv/invoices" });`,
    layers: ['signatures', 'virtual-patch', 'brain'],
    detect: 'Decoding is repeated up to four times (%252f becomes %2f, then /) and overlong UTF-8 is folded, so the traversal analyser sees the path the file system will.',
    residual: 'Only a few benign downloads have been learned, so the brain asks a human to approve this patch instead of applying it alone (the guardrail).',
  },
  ssrf: {
    owasp: 'A01', cwe: ['CWE-918'], capec: ['CAPEC-664'],
    lang: 'js',
    vuln: `// GET /api/stock?url=https://supplier.example/sku/3
const r = await fetch(req.query.url);
res.send(await r.text());`,
    fix: `const u = new URL(req.query.url);
if (!SUPPLIERS.has(u.hostname)) return res.status(400).end();
// resolve and refuse private / link-local addresses, no redirects
const r = await fetch(u, { redirect: "error" });`,
    layers: ['signatures', 'brain'],
    detect: 'Rules 9007, 9008 and 9021 recognise cloud metadata addresses, loopback in every notation and non-HTTP schemes. OWASP 2025 folds SSRF into Broken Access Control.',
    residual: 'A DNS name that resolves to an internal address only at fetch time (rebinding) needs the fix in the application.',
  },
  log4shell: {
    owasp: 'A03', cwe: ['CWE-917'], capec: [],
    lang: 'java',
    vuln: `// log4j-core 2.14.1
log.info("User-Agent: {}", request.getHeader("User-Agent"));
// the logger resolves \${jndi:...} lookups inside the message`,
    fix: `// upgrade log4j-core to 2.17.1 or later (lookups removed)
// and keep an SBOM so the next vulnerable dependency is found quickly`,
    layers: ['signatures', 'brain'],
    detect: 'Rule 9001 matches lookup syntax after decoding, including the nested ${lower:j} forms. It runs on every header, not just parameters.',
    residual: 'A supply-chain flaw: the WAF buys time, the upgrade removes the hole.',
  },
  ssti: {
    owasp: 'A05', cwe: ['CWE-1336'], capec: [],
    lang: 'python',
    vuln: `# GET /preview?tpl=Hello {{name}}
return Template(request.args["tpl"]).render(name=user.name)`,
    fix: `# the template is fixed; only data is user supplied
return render_template("welcome.txt", name=request.args["name"])
# if users must write templates: a SandboxedEnvironment`,
    layers: ['signatures', 'brain'],
    detect: 'Rules 9002, 9003 and 9019 recognise arithmetic probes and object traversal for Jinja2, Twig, Freemarker and EL.',
    residual: 'Template syntax varies by engine; never render user input as a template.',
  },
  xxe: {
    owasp: 'A02', cwe: ['CWE-611'], capec: [],
    lang: 'java',
    vuln: `DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
Document d = f.newDocumentBuilder().parse(request.getInputStream());`,
    fix: `f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
f.setExpandEntityReferences(false);`,
    layers: ['signatures', 'brain'],
    detect: 'Rule 9006 inspects the raw XML body, because DOCTYPE and ENTITY declarations live outside the elements a parser would hand over.',
    residual: 'None once the parser refuses DOCTYPE declarations.',
  },
  nosqli: {
    owasp: 'A05', cwe: ['CWE-943'], capec: [],
    lang: 'js',
    vuln: `// POST /login  {"email": "...", "password": "..."}
const user = await users.findOne({ email: req.body.email, password: req.body.password });`,
    fix: `const { email, password } = req.body;
if (typeof email !== "string" || typeof password !== "string") return res.status(400).end();
const user = await users.findOne({ email });
if (!user || !(await bcrypt.compare(password, user.hash))) return res.status(401).end();`,
    layers: ['signatures', 'brain'],
    detect: 'Rule 9009 inspects JSON keys, not only values: an operator such as $ne in a key is refused.',
    residual: 'None once the handler insists on strings.',
  },
  upload: {
    owasp: 'A06', cwe: ['CWE-434'], capec: ['CAPEC-650'],
    lang: 'js',
    vuln: `// POST /upload (multipart)
fs.writeFileSync("/srv/www/uploads/" + file.originalname, file.buffer);`,
    fix: `const type = await fileTypeFromBuffer(file.buffer);      // check the bytes
if (!["image/png", "image/jpeg"].includes(type?.mime)) return res.status(400).end();
fs.writeFileSync(\`/srv/blobs/\${crypto.randomUUID()}\`, file.buffer); // not web-served`,
    layers: ['signatures', 'brain'],
    detect: 'Rule 9017 checks the multipart filename exactly as sent (double extensions included); code rules inspect the file content.',
    residual: 'Polyglot files can pass content checks: store uploads outside the web root.',
  },
  redirect: {
    owasp: 'A01', cwe: ['CWE-601'], capec: [],
    lang: 'js',
    vuln: `// GET /go?url=/shop/cart
res.redirect(req.query.url);`,
    fix: `const u = new URL(req.query.url, "https://novagear.shop");
if (u.origin !== "https://novagear.shop") return res.redirect("/shop/");
res.redirect(u.pathname + u.search);`,
    layers: ['virtual-patch', 'brain'],
    detect: 'No signature covers this: an external URL is a normal value. What gives it away is the response: the shop redirected off-site. The brain patches ?url to a same-site relative path, the only shape benign traffic ever used.',
    residual: 'The first request gets through, because nothing about the request itself is malicious. Every later one, from any source, is refused by the patch.',
  },
  bruteforce: {
    owasp: 'A07', cwe: ['CWE-307'], capec: ['CAPEC-49'],
    lang: 'js',
    vuln: `// POST /login: no attempt counter, no lockout, no MFA
if (await check(email, password)) return issueSession(email);
return res.status(401).end();`,
    fix: `if (await limiter.isLocked(email)) return res.status(429).end();
if (!(await check(email, password))) { await limiter.fail(email); return res.status(401).end(); }
// and MFA for privileged accounts`,
    layers: ['brain'],
    detect: 'No single request is malicious. The brain counts failed logins per account (p = 0.12 each): after about 10 it protects the account (every login for it must pass a challenge) and, because all failures come from one source, blocks that source.',
    residual: 'The attacker gets roughly 10 guesses per hour; MFA makes even a correct guess useless.',
  },
  stuffing: {
    owasp: 'A07', cwe: ['CWE-307'], capec: ['CAPEC-600'],
    lang: 'js',
    vuln: `// Same login, but each attempt comes from a different address with a
// different leaked email:password pair, so per-IP limits never trigger.`,
    fix: `// breached-password check at sign-up and login (k-anonymity range API)
// MFA, plus bot management on /login`,
    layers: ['brain'],
    detect: 'Scored per client fingerprint across addresses: many failed logins, many sources, 90% or more failing. The brain challenges the fingerprint and recommends a /24 block, which needs a human because it is wider than one address.',
    residual: 'A bot that rotates its header shape as well defeats the fingerprint; breached-password checks and MFA remain the fix.',
  },
  flood: {
    owasp: '', cwe: ['CWE-770'], capec: ['CAPEC-125'],
    lang: 'js',
    vuln: `// GET /search?q=...: every call runs an unindexed LIKE query
const rows = await db.query("SELECT * FROM products WHERE name LIKE ?", ['%' + q + '%']);`,
    fix: `// cache results, add a full-text index, and rate-limit per client
app.use("/search", rateLimit({ windowMs: 10_000, max: 20 }));`,
    layers: ['brain'],
    detect: 'More than 20 requests in 10 s from one address adds p = 0.06 per extra request, and a burst on one path adds 0.30: a rate limit at confidence 0.70, a block at 0.90.',
    residual: 'Volumetric (layer 3/4) floods are absorbed by the network provider, not by a WAF.',
  },
  ddos: {
    owasp: '', cwe: ['CWE-770'], capec: ['CAPEC-125'],
    lang: 'js',
    vuln: `// The same home page, hit by 24 addresses at once: per-IP limits see
// each address as only moderately busy.`,
    fix: `// cache the page at the edge; challenge clients that share one fingerprint`,
    layers: ['brain'],
    detect: 'Requests are also counted per client fingerprint across sources; five or more fast sources with one fingerprint is a botnet shape, and that fingerprint is challenged. Real browsers have other fingerprints and are untouched.',
    residual: 'A botnet that randomises its header shape needs volumetric protection upstream.',
  },
  scraping: {
    owasp: '', cwe: ['CWE-799'], capec: [],
    lang: 'js',
    vuln: `// GET /api/products?id=1..12: public, unlimited, sequential ids`,
    fix: `// rate-limit catalogue reads; serve prices to signed-in sessions;
// non-sequential public ids`,
    layers: ['brain'],
    detect: 'More than 10 catalogue reads in 60 s covering 6 or more items, with 80% of the traffic being catalogue reads, scores it; ids in increasing order add 0.30.',
    residual: 'A slow scraper spread over many addresses looks like customers; this limits the cost, it does not hide public prices.',
  },
};
