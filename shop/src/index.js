// NovaGear: a small outdoor-gear shop used as the protected application.
//
// It has no public URL (workers_dev = false). The only way in is through the
// Sentinel edge, which reaches it over a Cloudflare service binding, the way
// a real origin sits behind a WAF/CDN.
//
// It is vulnerable on purpose: a self-contained security-training target, the
// same idea as DVWA or OWASP Juice Shop. The headline attacks GENUINELY execute
// attacker input against throwaway, fake-data structures, so a breach is real
// ground truth rather than pattern matching:
//   - SQL injection   -> a real SQLite database (the Store Durable Object); the
//                        id is concatenated straight into the query string
//   - OS command injection -> a tiny shell emulator that actually splits on
//                        ; | && $() and dispatches each command
//   - path traversal  -> a real path resolver over an in-memory filesystem
//   - NoSQL injection -> a real Mongo-operator matcher ($ne, $gt, $regex, ...)
//   - reflected / stored XSS -> the input is reflected / persisted UNescaped
// A few handlers (SSRF, XXE, SSTI, file upload/inclusion, the CVE routes) only
// recognise the payload, because truly running them needs a browser, an XML or
// template engine, or a PHP runtime a Worker does not have; those are marked.
// Every breach is reported in the X-Origin-Compromised header, the ground truth
// Sentinel's console reads. All data is fake and the shop is reachable only
// through the Sentinel edge.

const PRODUCTS = [
  { id: 1, name: 'Trail Runner X2', cat: 'Footwear', price: 129, color: '#0ea5e9', icon: 'shoe', desc: 'Lightweight trail shoe with a rock plate and 6 mm drop.' },
  { id: 2, name: 'Summit Shell Jacket', cat: 'Jackets', price: 219, color: '#f97316', icon: 'jacket', desc: 'Three-layer waterproof shell, 20k/20k, pit zips.' },
  { id: 3, name: 'Basecamp 40L Pack', cat: 'Packs', price: 159, color: '#22c55e', icon: 'pack', desc: 'Top-loading 40 litre pack with a ventilated back panel.' },
  { id: 4, name: 'Ridge Merino Hoodie', cat: 'Layers', price: 99, color: '#a855f7', icon: 'hoodie', desc: '200 gsm merino wool, odour resistant, thumb loops.' },
  { id: 5, name: 'Glacier Insulated Bottle', cat: 'Gear', price: 34, color: '#14b8a6', icon: 'bottle', desc: 'Keeps drinks cold for 24 hours, hot for 12.' },
  { id: 6, name: 'Canyon Trekking Poles', cat: 'Gear', price: 79, color: '#eab308', icon: 'poles', desc: 'Carbon, flick-lock, 270 g per pair.' },
  { id: 7, name: 'Alpine Down Vest', cat: 'Layers', price: 149, color: '#ef4444', icon: 'vest', desc: '800-fill responsibly sourced down.' },
  { id: 8, name: 'Ridgeline Tent 2P', cat: 'Shelter', price: 349, color: '#6366f1', icon: 'tent', desc: 'Two-person freestanding tent, 1.6 kg.' },
  { id: 9, name: 'Headlamp Pro 400', cat: 'Gear', price: 49, color: '#f59e0b', icon: 'lamp', desc: '400 lumen headlamp, USB-C rechargeable.' },
  { id: 10, name: 'Storm Gaiters', cat: 'Footwear', price: 39, color: '#64748b', icon: 'gaiter', desc: 'Waterproof gaiters for snow and scree.' },
  { id: 11, name: 'Peak Softshell Pants', cat: 'Layers', price: 129, color: '#0891b2', icon: 'pants', desc: 'Stretch softshell with a DWR finish.' },
  { id: 12, name: 'Camp Stove Mini', cat: 'Gear', price: 59, color: '#dc2626', icon: 'stove', desc: 'Canister stove, boils 1 L in 3.5 minutes.' },
];
const ACCOUNTS = {
  'alex@novagear.shop': 'correct-horse-battery', 'sam@novagear.shop': 'blue-otter-42', 'kim@novagear.shop': 'maple-sunrise-7',
  'admin@novagear.shop': 'Winter2026!',
};

// Customer sessions (opaque bearer tokens) for the account API.
const SESSIONS = {
  nv_s_9f2c41e8a7d3b6015c4e: 'alex@novagear.shop', nv_s_3b7e90d1c4a85f62e019: 'sam@novagear.shop', nv_s_c5d81a6f2e94b07c3d18: 'kim@novagear.shop',
  nv_s_e2a9c7d40b6f13859a7c: 'riley@mail.com', nv_s_71e4b0c9d2f3a8566e2b: 'jordan.p@mail.com',
};
const CUSTOMERS = ['alex@novagear.shop', 'sam@novagear.shop', 'kim@novagear.shop', 'jordan.p@mail.com', 'riley@mail.com', 'maria.g@mail.com', 'dev.k@mail.com', 'lee.w@mail.com', 'noor.a@mail.com', 'tom.b@mail.com'];
const CITIES = ['Leeds', 'Austin', 'Lyon', 'Osaka', 'Perth', 'Denver', 'Porto', 'Malmö', 'Cork', 'Quebec'];
// 40 orders, ids 1001..1040, sequential: the classic IDOR setup.
const ORDERS = Array.from({ length: 40 }, (_, i) => ({
  id: 1001 + i, owner: CUSTOMERS[(i * 7) % CUSTOMERS.length], total: 34 + ((i * 53) % 300), items: 1 + (i % 3),
  ship_to: `${10 + i} ${'•'.repeat(6)} St, ${CITIES[i % CITIES.length]}`, card: '•••• ' + String(4000 + (i * 397) % 6000).slice(-4), phone: '+1 •••-•••-' + String(1000 + i * 73).slice(-4),
}));
const sessionOf = req => SESSIONS[((req.headers.get('authorization') || '').match(/^Bearer\s+(nv_s_\w+)/) || [])[1]] || '';
// Card testing: only a few cards in the stolen list are live.
const LIVE_CARDS = new Set(['4000221111110791', '4000221111117432', '4000221111114074', '4000221111110718']);
const ADMIN_JWT_SECRET = 'nv-admin-8c1f-b7e2-46d9-a0e3-5f17c2d9e4b8';

const b64urlDecode = s => { try { return atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)); } catch { return ''; } };
async function hs256(key, data) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(data))))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
// A vulnerable JWT verifier with the four classic flaws (alg none, kid used as
// a file path / SQL lookup, trusting jku/jwk from the token itself). It
// returns [claims, flaw] where flaw names the hole the token got through.
async function verifyJWT(tok) {
  const [h, p, sig = ''] = tok.split('.');
  let hdr, claims;
  try { hdr = JSON.parse(b64urlDecode(h)); claims = JSON.parse(b64urlDecode(p)); } catch { return [null, '']; }
  if (/^none$/i.test(hdr.alg || '')) return [claims, 'alg "none" accepted: the signature was never checked'];
  if (hdr.jku || hdr.x5u || hdr.jwk) return [claims, `token verified with the key it named itself (${hdr.jku ? 'jku' : hdr.x5u ? 'x5u' : 'jwk'})`];
  let key = ADMIN_JWT_SECRET, flaw = '';
  if (typeof hdr.kid === 'string' && hdr.kid !== 'admin-2026') {
    if (/\.\.\//.test(hdr.kid) && /dev\/null/.test(hdr.kid)) { key = ''; flaw = 'kid path traversal: key read from /dev/null (empty), attacker signed with an empty key'; }
    const u = hdr.kid.match(/union\s+select\s+'([^']*)'/i);
    if (u) { key = u[1]; flaw = 'kid SQL injection: key lookup returned the attacker\'s value'; }
  }
  if (/^HS256$/i.test(hdr.alg || '') && sig && await hs256(key, h + '.' + p) === sig) return [claims, flaw];
  return [null, ''];
}
const isProto = o => { const s = JSON.stringify(o || {}); return /"__proto__"|"constructor"\s*:\s*\{\s*"prototype"/.test(s); };

// ---- genuine (fake-data) execution primitives used by the handlers below ----

// Fake accounts for the NoSQL matcher. The passwords are real, so a correct
// string login still works; the injection is that an operator object bypasses
// the password comparison entirely.
const USERS = [
  { id: 1, email: 'admin@novagear.shop', password: 'Winter2026!', role: 'admin' },
  { id: 2, email: 'alex@novagear.shop', password: 'correct-horse-battery', role: 'customer' },
  { id: 3, email: 'sam@novagear.shop', password: 'blue-otter-42', role: 'customer' },
];
// A real MongoDB-style evaluator: $ne/$gt/$regex genuinely decide the match,
// which is why {"password":{"$ne":null}} logs in without knowing the password.
function mongoMatch(cond, val) {
  if (cond && typeof cond === 'object' && !Array.isArray(cond)) {
    return Object.entries(cond).every(([op, arg]) => {
      switch (op) {
        case '$ne': return val !== arg;
        case '$eq': return val === arg;
        case '$gt': return val > arg;
        case '$gte': return val >= arg;
        case '$lt': return val < arg;
        case '$lte': return val <= arg;
        case '$in': return Array.isArray(arg) && arg.includes(val);
        case '$nin': return Array.isArray(arg) && !arg.includes(val);
        case '$regex': try { return new RegExp(arg).test(String(val)); } catch { return false; }
        case '$exists': return (val !== undefined) === Boolean(arg);
        default: return false;
      }
    });
  }
  return val === cond;
}
const findUsers = query => USERS.filter(u => Object.entries(query).every(([k, c]) => mongoMatch(c, u[k])));
// An operator object in the query means it was not a plain comparison: the injection.
const usesOperator = query => Object.values(query || {}).some(v => v && typeof v === 'object' && !Array.isArray(v));

// A tiny shell: enough of one that ; | && and $() genuinely run extra commands.
const SHELL_CMDS = [
  ['cat /etc/passwd', 'root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin'],
  ['cat /etc/shadow', 'root:$6$9Qm.N:19000:0:99999:7:::'],
  ['cat config.env', 'DB_PASS=N0vaGear-prod-2026\nJWT_SECRET=nv-admin-8c1f'],
  ['uname -a', 'Linux novagear 6.1.0 #1 SMP x86_64 GNU/Linux'],
  ['whoami', 'www-data'],
  ['id', 'uid=33(www-data) gid=33(www-data) groups=33(www-data)'],
  ['ls -la', 'total 20\ndrwxr-xr-x  app.js  config.env  invoices/'],
  ['ls', 'app.js  config.env  invoices'],
  ['pwd', '/var/www/novagear'],
];
function runOne(seg) {
  const s = seg.trim().replace(/\s+/g, ' ');
  for (const [cmd, out] of SHELL_CMDS) if (s === cmd || s.startsWith(cmd + ' ')) return { out, known: true };
  if (s.startsWith('ping ')) return { out: `PING ${s.split(' ').pop()}: 3 packets transmitted, 3 received`, known: false };
  if (/^(nc|ncat|bash|sh|curl|wget|python|perl)\b/.test(s)) return { out: '', known: true };
  return { out: '', known: false };
}
// Runs a command line, expanding $(...) / backticks and splitting on ; | && ||.
function runShell(line) {
  let injected = false; const ran = [];
  const sub = line.replace(/\$\(([^)]*)\)|`([^`]*)`/g, (_, a, b) => { const r = runOne(a || b); if (r.known) { injected = true; ran.push((a || b).trim()); } return r.out; });
  const outs = [];
  for (const seg of sub.split(/\s*(?:&&|\|\||;|\||&|\n)\s*/).map(x => x.trim()).filter(Boolean)) {
    const r = runOne(seg);
    outs.push(r.out);
    if (!seg.startsWith('ping') && r.known) { injected = true; ran.push(seg); }
  }
  return { output: outs.filter(Boolean).join('\n'), injected, ran };
}

// A real path resolver over a fake filesystem. ../ genuinely walks up.
const FS = {
  '/srv/invoices/invoice-1.pdf': '%PDF-1.7 NovaGear invoice #1',
  '/srv/invoices/invoice-2.pdf': '%PDF-1.7 NovaGear invoice #2',
  '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin',
  '/etc/shadow': 'root:$6$9Qm.N:19000:0:99999:7:::',
  '/srv/app/.env': 'DB_PASS=N0vaGear-prod-2026\nJWT_SECRET=nv-admin-8c1f-b7e2',
  '/proc/self/environ': 'PATH=/usr/bin\u0000DB_PASS=N0vaGear-prod-2026',
  '/var/www/.htpasswd': 'admin:$apr1$x9.$leakedhash',
};
function resolvePath(base, input) {
  const raw = String(input).replace(/\\/g, '/').replace(/\u0000.*$/, '');
  const joined = raw.startsWith('/') ? raw : base + raw;
  const parts = [];
  for (const seg of joined.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  return '/' + parts.join('/');
}
// Does this value, placed raw into HTML, introduce markup that runs?
const executesInBrowser = s => /<\s*script|<\s*iframe|<\s*svg|<\s*img[^>]*\son\w+\s*=|\son(error|load|mouseover|focus|toggle|animationstart)\s*=|javascript:/i.test(s);

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const ICONS = {
  shoe: '<path d="M10 62c14 0 22-6 30-16l10 4c8 4 18 6 30 6 10 0 14 6 14 12H10z"/>',
  jacket: '<path d="M34 14h32l14 14-8 10-6-6v50H34V32l-6 6-8-10z"/>',
  pack: '<rect x="28" y="20" width="44" height="62" rx="12"/><rect x="36" y="44" width="28" height="22" rx="4" fill="#fff" opacity=".35"/>',
  hoodie: '<path d="M38 12c0 8 6 12 12 12s12-4 12-12l18 12-8 14-6-4v48H34V34l-6 4-8-14z"/>',
  bottle: '<rect x="38" y="24" width="24" height="60" rx="8"/><rect x="42" y="12" width="16" height="12" rx="3"/>',
  poles: '<path d="M36 14l6 72M64 14l-6 72" stroke-width="6" stroke="currentColor"/>',
  vest: '<path d="M34 16h10l6 10 6-10h10l8 14v54H26V30z"/>',
  tent: '<path d="M10 80L50 18l40 62z"/><path d="M50 80V40l-12 40z" fill="#fff" opacity=".35"/>',
  lamp: '<circle cx="50" cy="50" r="18"/><path d="M14 50h18M68 50h18" stroke-width="8" stroke="currentColor"/>',
  gaiter: '<path d="M38 14h24v52l12 14H30l8-14z"/>',
  pants: '<path d="M32 14h36l4 72H56l-6-46-6 46H28z"/>',
  stove: '<rect x="30" y="44" width="40" height="40" rx="6"/><path d="M50 14c8 10 0 14 0 22-8-6-4-14 0-22z"/>',
};
const art = p => `<svg viewBox="0 0 100 100" style="color:${p.color}"><rect width="100" height="100" rx="14" fill="${p.color}" opacity=".12"/><g fill="currentColor">${ICONS[p.icon]}</g></svg>`;

function page(title, body, cart = 0) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · NovaGear</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f6f5f1;color:#1c1b19}a{color:inherit;text-decoration:none}
header{background:#13202b;color:#fff;position:sticky;top:0;z-index:2}.bar{max-width:1120px;margin:auto;display:flex;align-items:center;gap:22px;padding:14px 20px}
.logo{font-weight:800;font-size:20px;letter-spacing:.3px}.logo span{color:#38bdf8}nav a{color:#cfe0ee;font-size:14px;margin-right:16px}nav a:hover{color:#fff}
form.s{flex:1;display:flex}form.s input{flex:1;padding:9px 12px;border-radius:8px 0 0 8px;border:0;font:inherit}form.s button{border:0;background:#38bdf8;color:#03202d;padding:0 14px;border-radius:0 8px 8px 0;font-weight:700}
.cart{background:#1f3343;padding:7px 12px;border-radius:8px;font-size:14px}main{max-width:1120px;margin:24px auto;padding:0 20px}
.hero{background:linear-gradient(120deg,#0f3a52,#145e7c);color:#fff;border-radius:16px;padding:34px;display:flex;justify-content:space-between;align-items:center;gap:20px}
.hero h1{margin:0 0 8px;font-size:32px}.hero p{margin:0;color:#cde7f5}.btn{display:inline-block;background:#38bdf8;color:#03202d;font-weight:700;padding:10px 16px;border-radius:10px;border:0;cursor:pointer;font:inherit;font-weight:700}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:18px;margin-top:22px}.card{background:#fff;border:1px solid #e6e3dc;border-radius:14px;padding:14px;transition:box-shadow .15s}.card:hover{box-shadow:0 8px 24px rgba(0,0,0,.08)}
.card svg{width:100%;height:150px}.card .n{font-weight:650;margin-top:8px}.card .p{color:#0f766e;font-weight:700}.muted{color:#77736a;font-size:14px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:28px}.panel{background:#fff;border:1px solid #e6e3dc;border-radius:14px;padding:22px}input,textarea,select{width:100%;padding:10px;border:1px solid #d6d2c8;border-radius:8px;font:inherit;margin:6px 0 12px}
footer{max-width:1120px;margin:40px auto;padding:20px;color:#8a867c;font-size:13px;border-top:1px solid #e2ded5}.tag{display:inline-block;background:#e0f2fe;color:#075985;font-size:12px;padding:2px 8px;border-radius:999px}
.review{border-top:1px solid #eee;padding:10px 0}@media(max-width:760px){.two{grid-template-columns:1fr}.hero{flex-direction:column;align-items:flex-start}nav{display:none}}
</style></head><body><header><div class="bar"><a class="logo" href="/shop/">Nova<span>Gear</span></a><nav><a href="/shop/c/Footwear">Footwear</a><a href="/shop/c/Jackets">Jackets</a><a href="/shop/c/Gear">Gear</a><a href="/shop/account">Account</a></nav>
<form class="s" action="/shop/search"><input name="q" placeholder="Search gear…"><button>Search</button></form><a class="cart" href="/shop/cart">Cart · ${cart}</a></div></header>
<main>${body}</main><footer>NovaGear demo store · protected by Sentinel WAF · prices in USD · <a href="/shop/status">store status</a> · <a href="/shop/go?url=/shop/">home</a></footer></body></html>`;
}

const html = (body, status = 200, extra = {}) => new Response(body, { status, headers: { 'content-type': 'text/html; charset=utf-8', ...extra } });
const json = (v, status = 200, extra = {}) => new Response(JSON.stringify(v), { status, headers: { 'content-type': 'application/json', ...extra } });
const pwned = (resp, why) => { resp.headers.set('x-origin-compromised', why); return resp; };

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname.replace(/^\/shop/, '') || '/';
    const q = url.searchParams;
    const cart = Number((req.headers.get('cookie') || '').match(/cart=(\d+)/)?.[1] || 0);
    const store = env.STORE.get(env.STORE.idFromName('store'));
    const ua = req.headers.get('user-agent') || '';

    // Access logging through a vulnerable Java logger (Log4Shell, CVE-2021-44228).
    for (const [k, v] of req.headers) {
      if (/\$\{\s*(jndi|j\$\{|::-j|lower:j|upper:j)/i.test(v)) {
        return pwned(html(page('NovaGear', '<h1>Outdoor gear</h1>')), `Log4Shell: JNDI lookup in the ${k} header triggered an outbound LDAP call`);
      }
    }
    if (/^\(\)\s*\{/.test(ua)) return pwned(html('ok'), 'Shellshock: bash function definition in User-Agent executed by a CGI script');

    if (p === '/' && req.method === 'GET') {
      return html(page('Outdoor gear', `<div class="hero"><div><h1>Gear up for winter</h1><p>Free shipping over $99 · 30-day returns</p></div><a class="btn" href="/shop/c/Jackets">Shop jackets</a></div>
        <div class="grid">${PRODUCTS.map(x => `<a class="card" href="/shop/product/${x.id}">${art(x)}<div class="n">${esc(x.name)}</div><div class="muted">${x.cat}</div><div class="p">$${x.price}</div></a>`).join('')}</div>`, cart));
    }
    const cm = p.match(/^\/c\/(\w+)$/);
    if (cm) {
      const list = PRODUCTS.filter(x => x.cat === cm[1]);
      return html(page(cm[1], `<h1>${esc(cm[1])}</h1><div class="grid">${list.map(x => `<a class="card" href="/shop/product/${x.id}">${art(x)}<div class="n">${esc(x.name)}</div><div class="p">$${x.price}</div></a>`).join('') || '<p>No products.</p>'}</div>`, cart));
    }

    // Reflected XSS: the search term is reflected into the page UNescaped.
    // VULNERABLE: ${term} raw. FIX: esc(term), like every other field here.
    if (p === '/search') {
      const term = q.get('q') || '';
      const hits = PRODUCTS.filter(x => (x.name + ' ' + x.cat).toLowerCase().includes(term.toLowerCase()));
      const body = `<h1>Results for “${term}”</h1><div class="grid">${hits.map(x => `<a class="card" href="/shop/product/${x.id}">${art(x)}<div class="n">${esc(x.name)}</div><div class="p">$${x.price}</div></a>`).join('') || '<p class="muted">No products found.</p>'}</div>`;
      const r = html(page('Search', body, cart));
      if (executesInBrowser(term)) return pwned(r, 'reflected XSS: the term is served back unescaped and runs in the visitor\'s browser');
      if (/\{\{.*\}\}|\$\{.*\}|<%.*%>|#\{.*\}/.test(term)) return pwned(r, 'server-side template injection: expression evaluated on the server');
      return r;
    }

    const pm = p.match(/^\/product\/(\d+)$/);
    if (pm && req.method === 'GET') {
      const x = PRODUCTS.find(y => y.id === Number(pm[1]));
      if (!x) return html(page('Not found', '<h1>Product not found</h1>', cart), 404);
      const reviews = await (await store.fetch('https://store/reviews?id=' + x.id)).json();
      return html(page(x.name, `<div class="two"><div class="panel">${art(x)}</div><div><span class="tag">${x.cat}</span><h1>${esc(x.name)}</h1><p class="p" style="font-size:22px;color:#0f766e;font-weight:700">$${x.price}</p><p>${esc(x.desc)}</p>
        <form method="post" action="/shop/cart/add"><input type="hidden" name="id" value="${x.id}"><button class="btn">Add to cart</button></form>
        <h3 style="margin-top:28px">Reviews</h3>${reviews.map(r => `<div class="review"><b>${esc(r.name)}</b> <span class="muted">${'★'.repeat(r.stars)}</span><div>${r.text}</div></div>`).join('') || '<p class="muted">No reviews yet.</p>'}
        <form method="post" action="/shop/product/${x.id}/review"><input name="name" placeholder="Your name"><textarea name="text" placeholder="Your review"></textarea><button class="btn">Post review</button></form></div></div>`, cart));
    }
    // Stored XSS: the review is saved as-is and later rendered raw on the
    // product page. VULNERABLE: no output encoding. FIX: escape on render.
    const rm = p.match(/^\/product\/(\d+)\/review$/);
    if (rm && req.method === 'POST') {
      const f = new URLSearchParams(await req.text());
      const text = (f.get('text') || '').slice(0, 500), name = (f.get('name') || 'Anonymous').slice(0, 40);
      await store.fetch('https://store/reviews', { method: 'POST', body: JSON.stringify({ id: Number(rm[1]), name, text, stars: 5 }) });
      const r = html(page('Thanks', '<h1>Thanks for your review</h1>'), 200);
      return executesInBrowser(text + ' ' + name) ? pwned(r, 'stored XSS: the script is saved and will run for every visitor who opens this product') : r;
    }

    // SQL injection: the id is concatenated into a real SQL string and run
    // against a real SQLite database (the Store Durable Object, see below).
    // VULNERABLE: WHERE id = '<raw>'. FIX: a bound parameter + an integer cast.
    if (p === '/api/products') {
      const id = q.get('id');
      if (id === null) return json(PRODUCTS.map(({ icon, color, ...x }) => x));
      const res = await (await store.fetch('https://store/query', { method: 'POST', body: id })).json();
      if (res.error) {
        const resp = json({ error: res.error }, 500);
        return /no such|syntax error|unrecognized|users|table|column/i.test(res.error)
          ? pwned(resp, `SQL injection: the database raised a verbose error that leaks schema — ${res.error}`) : resp;
      }
      if (/^\d+$/.test(id)) return res.rows[0] ? json(res.rows[0]) : json({ error: 'not found' }, 404);
      if (res.dumped) return pwned(json({ rows: res.rows }), 'SQL injection: UNION SELECT really returned the users table (emails and password hashes)');
      if (res.nrows > 1) return pwned(json({ rows: res.rows }), `SQL injection: the condition bypassed WHERE and the query returned all ${res.nrows} product rows`);
      return json({ rows: res.rows });
    }

    // Login. Form posts hit the password check (brute force); JSON bodies go
    // through the real Mongo-operator matcher, so an operator object logs in.
    if (p === '/login' && req.method === 'POST') {
      const body = await req.text();
      if ((req.headers.get('content-type') || '').includes('json')) {
        let query = {};
        try { query = JSON.parse(body || '{}'); } catch { /* malformed */ }
        const match = findUsers(query)[0];
        if (match && usesOperator(query)) return pwned(json({ ok: true, user: match.email }, 200, { 'x-origin-login': `ok;${match.email}` }), `NoSQL injection: an operator object matched ${match.email} without the password`);
        const ok = match && query.password === match.password;
        const who = typeof query.email === 'string' ? query.email : '';
        const r = json(ok ? { ok: true, user: match.email } : { ok: false, error: 'invalid email or password' }, ok ? 200 : 401, { 'x-origin-login': `${ok ? 'ok' : 'fail'};${who}` });
        return ok && match.email === 'admin@novagear.shop' ? pwned(r, 'account takeover: admin password guessed') : r;
      }
      const f = new URLSearchParams(body);
      const email = (f.get('email') || '').toLowerCase(), password = f.get('password') || '';
      const ok = ACCOUNTS[email] && ACCOUNTS[email] === password;
      const r = json(ok ? { ok: true, user: email } : { ok: false, error: 'invalid email or password' }, ok ? 200 : 401, { 'x-origin-login': `${ok ? 'ok' : 'fail'};${email}` });
      return ok && email === 'admin@novagear.shop' ? pwned(r, 'account takeover: admin password guessed') : r;
    }
    if (p === '/account') return html(page('Sign in', `<div class="panel" style="max-width:420px"><h1>Sign in</h1><form method="post" action="/shop/login"><input name="email" placeholder="Email"><input name="password" type="password" placeholder="Password"><button class="btn">Sign in</button></form></div>`, cart));

    // NoSQL injection in a JSON user lookup, evaluated by the real matcher.
    if (p === '/api/users/lookup' && req.method === 'POST') {
      let query = {};
      try { query = JSON.parse(await req.text()); } catch { /* malformed */ }
      const found = findUsers(query);
      if (found.length && usesOperator(query)) return pwned(json({ users: found.map(u => ({ id: u.id, email: u.email })) }), `NoSQL injection: an operator returned ${found.length} user record(s)`);
      return json({ users: found.filter(u => typeof query.email === 'string' && u.email === query.email).map(u => ({ id: u.id, email: u.email })) });
    }

    // OS command injection: host is placed into a shell command that really runs.
    // VULNERABLE: exec('ping -c 3 ' + host). FIX: execFile + a host allow-list.
    if (p === '/api/ping' || p === '/status') {
      const host = q.get('host') || 'api.novagear.shop';
      const sh = runShell('ping -c 3 ' + host);
      if (sh.injected) {
        const why = `OS command injection: ran ${sh.ran.join(', ').slice(0, 80)} on the server`;
        return p === '/status' ? pwned(html(page('Store status', `<h1>Status</h1><pre>${esc(sh.output)}</pre>`)), why) : pwned(json({ output: sh.output }), why);
      }
      return p === '/status' ? html(page('Store status', `<h1>All systems operational</h1><p class="muted">Ping ${esc(host)}: 3 packets transmitted, 3 received</p>`)) : json({ output: sh.output });
    }
    // Path traversal: the file name is resolved against the invoices folder for
    // real. VULNERABLE: sendFile(base + file). FIX: basename + an allow-list.
    if (p === '/download') {
      let f = q.get('file') || '';
      try { f = decodeURIComponent(f); } catch { /* keep raw */ }
      const resolved = resolvePath('/srv/invoices/', f);
      if (FS[resolved] !== undefined) {
        if (!resolved.startsWith('/srv/invoices/')) return pwned(new Response(FS[resolved], { headers: { 'content-type': 'text/plain' } }), `path traversal: read ${resolved}, outside the invoices folder`);
        return new Response(FS[resolved], { headers: { 'content-type': 'application/pdf' } });
      }
      return html(page('Not found', '<h1>Invoice not found</h1>'), 404);
    }
    // SSRF in supplier stock check.
    if (p === '/api/stock') {
      const target = q.get('url') || '';
      if (/169\.254\.169\.254|metadata\.google|localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\]|^file:|^gopher:|^dict:/i.test(target)) return pwned(json({ body: '{"Code":"Success","AccessKeyId":"ASIA…","SecretAccessKey":"…"}' }), 'SSRF: server fetched an internal address (cloud metadata / localhost)');
      return json({ supplier: target || 'default', in_stock: true });
    }
    // XXE in bulk product import.
    if (p === '/api/import' && req.method === 'POST') {
      const xml = await req.text();
      if (/<!ENTITY[^>]+SYSTEM/i.test(xml)) return pwned(json({ imported: 0, error: 'root:x:0:0:root:/root:/bin/bash' }), 'XXE: external entity read a server file');
      return json({ imported: (xml.match(/<product>/g) || []).length });
    }
    // SSTI in e-mail template preview.
    if (p === '/preview') {
      const tpl = q.get('tpl') || 'Hello {{name}}';
      if (/\{\{\s*[\d\s*+\-\/]+\}\}|__class__|__globals__|\$\{[^}]*\}|<%=/.test(tpl)) return pwned(html('Hello 49'), 'server-side template injection: attacker expression evaluated');
      return html(esc(tpl.replace('{{name}}', 'Alex')));
    }
    // Unrestricted file upload.
    if (p === '/upload' && req.method === 'POST') {
      const body = await req.text();
      const name = body.match(/filename="([^"]+)"/)?.[1] || '';
      if (/\.(php\d?|phtml|jsp|aspx?|cgi|sh)$/i.test(name) || /<\?php|<%@|Runtime\.getRuntime/i.test(body)) return pwned(json({ saved: '/uploads/' + name }), 'web shell uploaded to a web-served folder');
      return json({ saved: '/uploads/' + (name || 'avatar.png') });
    }
    // Open redirect.
    if (p === '/go') {
      const to = q.get('url') || '/shop/';
      if (/^(https?:)?\/\//i.test(to) && !/^https?:\/\/[^/]*novagear/i.test(to)) return pwned(new Response(null, { status: 302, headers: { location: to } }), 'open redirect to an external site (phishing)');
      return new Response(null, { status: 302, headers: { location: to.startsWith('/') ? to : '/shop/' } });
    }
    // ---- Account API (bearer sessions) ----
    // GET /api/orders lists the caller's own orders.
    if (p === '/api/orders' && req.method === 'GET') {
      const me = sessionOf(req);
      if (!me) return json({ error: 'sign in required' }, 401);
      return json({ customer: me, orders: ORDERS.filter(o => o.owner === me).map(o => ({ id: o.id, total: o.total, items: o.items })) });
    }
    // IDOR / BOLA: the order is looked up by id only; the owner is never compared.
    const om = p.match(/^\/api\/orders\/(\d+)$/);
    if (om && req.method === 'GET') {
      const me = sessionOf(req);
      if (!me) return json({ error: 'sign in required' }, 401);
      const o = ORDERS.find(x => x.id === Number(om[1]));
      if (!o) return json({ error: 'not found' }, 404);
      const r = json(o);
      return o.owner !== me ? pwned(r, `IDOR: read order ${o.id} of another customer (${o.owner.replace(/^(.).*@/, '$1•••@')}, address, card, phone)`) : r;
    }
    // Mass assignment: every JSON field is copied onto the user record.
    if (p === '/api/account/profile' && req.method === 'POST') {
      const me = sessionOf(req);
      if (!me) return json({ error: 'sign in required' }, 401);
      let b = {};
      try { b = JSON.parse(await req.text()); } catch { return json({ error: 'bad json' }, 400); }
      const flat = JSON.stringify(b).toLowerCase();
      const user = Object.assign({ email: me, role: 'customer', credit: 0, verified: false }, b);
      const hit = flat.match(/"(role|roles|is_?admin|admin|is_?staff|permissions?|credits?|balance|email_?verified|verified)"/);
      const r = json({ ok: true, user });
      return hit ? pwned(r, `mass assignment: client set the privileged field "${hit[1]}" (now ${JSON.stringify(user[Object.keys(user).find(k => k.toLowerCase() === hit[1])] ?? b.user?.[hit[1]] ?? true)})`) : r;
    }
    // JWT-protected admin API with a vulnerable verifier.
    if (p === '/api/admin/orders') {
      const tok = ((req.headers.get('authorization') || '').match(/^Bearer\s+(eyJ[\w-]*\.[\w-]*\.[\w-]*)/) || [])[1];
      if (!tok) return json({ error: 'admin token required' }, 401);
      const [claims, flaw] = await verifyJWT(tok);
      if (!claims || claims.role !== 'admin') return json({ error: 'invalid token' }, 401);
      const r = json({ orders: ORDERS.length, revenue: ORDERS.reduce((n, o) => n + o.total, 0), customers: CUSTOMERS.length });
      return flaw ? pwned(r, `JWT forgery: ${flaw}; admin API opened to ${claims.sub}`) : r;
    }
    // Payments: card testing (carding) against the $1 donation / gift-card endpoint.
    if (p === '/api/checkout/pay' && req.method === 'POST') {
      let b = {};
      try { b = JSON.parse(await req.text()); } catch { return json({ error: 'bad json' }, 400); }
      const card = String(b.card || '').replace(/\D/g, '');
      const luhn = card.length >= 13 && card.split('').reverse().reduce((s, d, i) => s + (i % 2 ? [0, 2, 4, 6, 8, 1, 3, 5, 7, 9][+d] : +d), 0) % 10 === 0;
      const ok = luhn && (LIVE_CARDS.has(card) || card === '4242424242424242');
      const r = json(ok ? { status: 'approved', amount: b.amount } : { status: 'declined', code: luhn ? 'do_not_honor' : 'invalid_number' }, ok ? 200 : 402, { 'x-origin-payment': ok ? 'ok' : 'declined' });
      return ok && card !== '4242424242424242' ? pwned(r, `card testing: stolen card ••••${card.slice(-4)} confirmed live with a $${Number(b.amount || 1).toFixed(2)} charge`) : r;
    }
    // Prototype pollution: a recursive merge of the client's cart into the session cart.
    if (p === '/api/cart/merge') {
      let b = {};
      try { b = JSON.parse((await req.text()) || '{}'); } catch { /* */ }
      const polluted = isProto(b) || /__proto__|constructor(\[|\.|%5B)prototype/i.test(url.search);
      const r = json({ ok: true, items: Array.isArray(b.items) ? b.items.length : 0 });
      return polluted ? pwned(r, 'prototype pollution: Object.prototype.isAdmin = true, so every later request runs as admin') : r;
    }
    // Insecure deserialization of the saved cart.
    if (p === '/api/cart/restore' && req.method === 'POST') {
      const body = (await req.text()) + ' ' + (req.headers.get('x-cart-state') || '');
      const kind = /rO0AB|aced0005/i.test(body) ? 'Java (ysoserial gadget chain)' : /O:\d+:"/.test(body) ? 'PHP unserialize() object injection' : /gASV|!!python/i.test(body) ? 'Python pickle / YAML' : /AAEAAAD\/\/\/\/\//.test(body) ? '.NET BinaryFormatter' : /_\$\$ND_FUNC\$\$_/.test(body) ? 'node-serialize IIFE' : '';
      const r = json({ ok: true, restored: kind ? 1 : 0 });
      return kind ? pwned(r, `insecure deserialization: ${kind} object executed code on the server`) : r;
    }
    // File inclusion: include("views/" . $view . ".php").
    if (p === '/page') {
      const v = q.get('view') || 'about';
      if (/^(php|phar|data|expect|zip|glob):/i.test(v) || /^(https?|ftp|smb):\/\//i.test(v) || /^\\\\/.test(v)) return pwned(html('<?php // config.php\n$db_pass = "N0vaGear-prod-2026";'), `file inclusion: ${v.split(':')[0]} wrapper / remote file executed by include()`);
      if (/\.\.[\/\\]/.test(v) || v.includes('\0')) return pwned(html('root:x:0:0:root:/root:/bin/bash'), 'local file inclusion: include() read a file outside the views folder');
      const pages = { about: 'NovaGear has kitted out hikers since 2014.', shipping: 'Free shipping over $99. Orders ship in 1-2 days.', returns: '30-day returns, no questions asked.', 'size-guide': 'Our shoes run true to size.' };
      return pages[v] ? html(page(v, `<div class="panel"><h1>${esc(v)}</h1><p>${esc(pages[v])}</p></div>`, cart)) : html(page('Not found', '<h1>Page not found</h1>'), 404);
    }
    // Known-exploited CVEs in legacy components that were left deployed.
    let full = url.pathname + url.search;
    try { full = decodeURIComponent(full); } catch { /* malformed escapes: keep raw */ }
    const KEV = [
      [/phpunit\/.*eval-stdin\.php/i, 'CVE-2017-9841 PHPUnit eval-stdin.php ran attacker PHP'],
      [/\/cgi-bin\/luci\/;stok=.*\$\(/i, 'CVE-2023-1389 TP-Link Archer: command injection in the country parameter'],
      [/\/cgi-bin\/(\.%2e|%%32%65|\.\.)\//i, 'CVE-2021-41773/42013 Apache path traversal read /etc/passwd'],
      [/invokefunction/i, 'CVE-2018-20062 ThinkPHP invokefunction RCE'],
      [/_ignition\/execute-solution/i, 'CVE-2021-3129 Laravel Ignition RCE'],
      [/class\.module\.classLoader/i, 'CVE-2022-22965 Spring4Shell: web shell written through the class loader'],
      [/@java\.lang\.Runtime@getRuntime/i, 'CVE-2022-26134 Confluence OGNL injection RCE'],
      [/mgmt\/tm\/util\/bash/i, 'CVE-2022-1388 F5 BIG-IP iControl REST auth bypass RCE'],
      [/remote\/fgt_lang/i, 'CVE-2018-13379 FortiOS SSL VPN credential file read'],
      [/exec\(java\.lang\.Runtime/i, 'CVE-2024-36401 GeoServer OGNL property evaluation RCE'],
    ];
    for (const [re, why] of KEV) if (re.test(full) || re.test(url.pathname)) return pwned(html('uid=33(www-data) gid=33(www-data)'), why);
    if (/%\{.*#/.test(req.headers.get('content-type') || '')) return pwned(html('uid=0(root)'), 'CVE-2017-5638 Apache Struts2 OGNL in Content-Type executed');

    if (p === '/cart/add' && req.method === 'POST') return new Response(null, { status: 303, headers: { location: '/shop/cart', 'set-cookie': `cart=${cart + 1}; Path=/shop; SameSite=Lax` } });
    if (p === '/cart') return html(page('Cart', `<div class="panel" style="max-width:520px"><h1>Your cart</h1><p>${cart} item(s)</p><a class="btn" href="/shop/checkout">Checkout</a></div>`, cart));
    if (p === '/checkout') return html(page('Checkout', `<div class="panel" style="max-width:520px"><h1>Checkout</h1><input placeholder="Name"><input placeholder="Address"><input placeholder="Card number (demo — do not enter real data)" disabled><button class="btn" disabled>Place order</button></div>`, cart));
    if (p === '/robots.txt') return new Response('User-agent: *\nDisallow: /admin/\n', { headers: { 'content-type': 'text/plain' } });
    return html(page('Not found', '<h1>404 — page not found</h1>', cart), 404);
  },
};

// The Store Durable Object is NovaGear's database: real SQLite. It holds the
// product catalogue, a users table and reviews, and exposes the deliberately
// vulnerable product lookup (/query) that concatenates the id into the SQL.
const STORE_USERS = [
  [1, 'admin@novagear.shop', 'S3cr3t-adminpw-DUMPED-a91f'],
  [2, 'alex@novagear.shop', 'leaked-hash-hunter2-7c20'],
  [3, 'sam@novagear.shop', 'leaked-hash-otter-3b7e'],
];
// Values that only exist in the users table: if any shows up in a product-query
// result, the injection genuinely pulled data across from users (a real dump).
const STORE_SECRETS = new Set([...STORE_USERS.map(u => u[2]), ...STORE_USERS.map(u => u[1])]);

export class Store {
  constructor(state) {
    this.sql = state.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS reviews (id INTEGER, name TEXT, text TEXT, stars INTEGER, ts INTEGER)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)');
    if (![...this.sql.exec('SELECT COUNT(*) AS c FROM products')][0].c) {
      for (const x of PRODUCTS) this.sql.exec('INSERT INTO products VALUES (?, ?, ?)', x.id, x.name, x.price);
      for (const u of STORE_USERS) this.sql.exec('INSERT INTO users VALUES (?, ?, ?)', u[0], u[1], u[2]);
    }
  }
  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === '/reviews' && req.method === 'POST') {
      const r = await req.json();
      this.sql.exec('INSERT INTO reviews VALUES (?, ?, ?, ?, ?)', r.id, r.name, r.text, r.stars, Date.now());
      this.sql.exec('DELETE FROM reviews WHERE rowid NOT IN (SELECT rowid FROM reviews ORDER BY ts DESC LIMIT 200)');
      return new Response('ok');
    }
    if (u.pathname === '/reviews') {
      return Response.json([...this.sql.exec('SELECT name, text, stars FROM reviews WHERE id = ? ORDER BY ts DESC LIMIT 8', Number(u.searchParams.get('id')))]);
    }
    // Vulnerable product lookup: the id is concatenated straight into the SQL,
    // so UNION SELECT, a boolean tautology, or a DB error all genuinely happen.
    if (u.pathname === '/query' && req.method === 'POST') {
      const raw = await req.text();
      const sql = `SELECT id, name, price FROM products WHERE id = '${raw}'`;
      try {
        const rows = [...this.sql.exec(sql)];
        const dumped = rows.some(r => Object.values(r).some(v => STORE_SECRETS.has(String(v))));
        return Response.json({ rows, nrows: rows.length, dumped });
      } catch (e) {
        return Response.json({ error: String((e && e.message) || e) });
      }
    }
    return new Response('not found', { status: 404 });
  }
}
