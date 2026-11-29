// Sentinel edge: a Cloudflare Worker that puts the real Sentinel engine
// (Go, compiled to WebAssembly) in front of a demo shop, runs the autonomous
// brain on every verdict, and streams events, decisions and SOC alerts to
// the console over WebSockets. Every number the console shows is counted
// from the events this file records; nothing is preset.

import './wasm_exec.js';
import wasmModule from './sentinel.wasm';
import { pcapng } from '../public/assets/packet.js';

const DEMO_USER = 'demo', DEMO_PASS = 'sentinel-demo';
const SESSION_HOURS = 8;
const MAX_EVENTS_MEM = 6000;
const RUN_LOCK_MS = 150_000;
// Address ranges the attack runner may claim (RFC 5737 documentation + RFC 2544 benchmark).
const SIM_RANGES = [/^192\.0\.2\.\d+$/, /^198\.51\.100\.\d+$/, /^203\.0\.113\.\d+$/, /^198\.18\.\d+\.\d+$/, /^198\.19\.\d+\.\d+$/];
const SENSITIVE = /(^|\/)(\.env|\.git|\.svn|\.htaccess|wp-admin|wp-login|phpmyadmin|backup|\.bak|\.sql|server-status|actuator|admin\.php|config\.php|\.DS_Store|id_rsa)/i;

let booted = null;
function boot() {
  if (!booted) {
    booted = (async () => {
      const go = new globalThis.Go();
      const inst = await WebAssembly.instantiate(wasmModule, go.importObject);
      go.run(inst);
    })();
  }
  return booted;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === '/shop' || url.pathname.startsWith('/shop/') || url.pathname.startsWith('/api/')) {
      return env.CORE.get(env.CORE.idFromName('core')).fetch(req);
    }
    return env.ASSETS.fetch(req);
  },
};

// ---------- small helpers ----------
const json = (v, status = 200, headers = {}) => new Response(JSON.stringify(v), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } });
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64url = s => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = s => atob(s.replace(/-/g, '+').replace(/_/g, '/'));
function fnv(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0).toString(16).padStart(8, '0');
}
function rid() { const a = new Uint8Array(12); crypto.getRandomValues(a); return [...a].map(x => x.toString(16).padStart(2, '0')).join(''); }
function stamp(ts) { return new Date(ts).toISOString().replace('T', ' ').slice(0, 19) + ' UTC'; }

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data))).replace(/=+$/, '');
}
async function pbkdf2(pass, salt, iter) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256));
}
async function hashPassword(pass) {
  const salt = new Uint8Array(16); crypto.getRandomValues(salt);
  return `pbkdf2$100000$${b64(salt)}$${await pbkdf2(pass, salt, 100000)}`;
}
async function checkPassword(pass, stored) {
  if (!stored) return false;
  const [kind, iter, salt, want] = stored.split('$');
  if (kind !== 'pbkdf2') return false;
  const got = await pbkdf2(pass, unb64(salt), Number(iter));
  if (got.length !== want.length) return false;
  let d = 0; for (let i = 0; i < got.length; i++) d |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return d === 0;
}

// ---------- demo shop (the protected application) ----------
const PRODUCTS = [
  { id: 1, name: 'Trail Runner X2', price: 129 }, { id: 2, name: 'Summit Shell Jacket', price: 219 },
  { id: 3, name: 'Basecamp 40L Pack', price: 159 }, { id: 4, name: 'Ridge Merino Hoodie', price: 99 },
  { id: 5, name: 'Glacier Insulated Bottle', price: 34 }, { id: 6, name: 'Canyon Trekking Poles', price: 79 },
];
const SHOP_ACCOUNTS = { 'alex@novagear.shop': 'correct-horse-battery', 'sam@novagear.shop': 'blue-otter-42', 'kim@novagear.shop': 'maple-sunrise-7' };

function shopPage(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · NovaGear</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#f7f7f5;color:#1d1d1b}header{background:#14324a;color:#fff;padding:14px 24px;display:flex;gap:24px;align-items:center}header b{font-size:18px}header a{color:#cfe3f2;text-decoration:none}main{max-width:960px;margin:24px auto;padding:0 16px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:16px}.card{background:#fff;border:1px solid #e2e2de;border-radius:8px;padding:16px}.note{font-size:12px;color:#777;margin-top:32px}</style></head>
<body><header><b>NovaGear</b><a href="/shop/">Shop</a><a href="/shop/search?q=jacket">Search</a><a href="/shop/cart">Cart</a><a href="/shop/login">Sign in</a></header><main>${body}
<p class="note">Demo application protected by Sentinel. Every request to /shop is inspected by the Sentinel engine before it gets here.</p></main></body></html>`;
}

// Runs only for requests Sentinel allowed. It is deliberately vulnerable so a
// missed attack is visible: such requests are flagged "compromised".
function shopApp(method, path, body, headers) {
  const u = new URL('http://shop' + path);
  const p = u.pathname;
  const html = (s, status = 200) => ({ status, ctype: 'text/html', body: s });
  const js = (v, status = 200) => ({ status, ctype: 'application/json', body: JSON.stringify(v) });
  if (p === '/' && method === 'GET') {
    return html(shopPage('Outdoor gear', `<h1>Outdoor gear</h1><div class="grid">${PRODUCTS.map(x => `<div class="card"><a href="/shop/product/${x.id}">${esc(x.name)}</a><p>$${x.price}</p></div>`).join('')}</div>`));
  }
  if (p === '/search') {
    const q = u.searchParams.get('q') || '';
    const hits = PRODUCTS.filter(x => x.name.toLowerCase().includes(q.toLowerCase()));
    return html(shopPage('Search', `<h1>Results for “${esc(q)}”</h1><div class="grid">${hits.map(x => `<div class="card">${esc(x.name)}<p>$${x.price}</p></div>`).join('') || '<p>No products found.</p>'}</div>`));
  }
  const pm = p.match(/^\/product\/(\d+)$/);
  if (pm) {
    const x = PRODUCTS.find(y => y.id === Number(pm[1]));
    return x ? html(shopPage(x.name, `<h1>${esc(x.name)}</h1><p>$${x.price}</p><button>Add to cart</button>`)) : html(shopPage('Not found', '<h1>Not found</h1>'), 404);
  }
  if (p === '/api/products') {
    const id = u.searchParams.get('id') || '';
    if (/^\d+$/.test(id)) {
      const x = PRODUCTS.find(y => y.id === Number(id));
      return x ? js(x) : js({ error: 'not found' }, 404);
    }
    // String-concatenated SQL in the backend: anything non-numeric that gets here hits the database.
    if (/union|select|or\s+['"\d]|sleep|benchmark|--|#|\/\*/i.test(id)) {
      return { ...js({ rows: [{ id: 1, email: 'alex@novagear.shop', password_hash: '$2b$12$…' }], note: 'SQL injection reached the database' }, 200), compromised: 'SQL injection reached the database' };
    }
    return js({ error: `SQL syntax error near '${id.slice(0, 40)}'` }, 500);
  }
  if (p === '/api/ping') {
    const host = u.searchParams.get('host') || '';
    if (/[;|&`$]/.test(host)) return { ...js({ output: 'uid=33(www-data) gid=33(www-data)' }), compromised: 'command injection executed on the server' };
    return js({ output: `PING ${host}: 3 packets transmitted, 3 received` });
  }
  if (p === '/download') {
    const f = u.searchParams.get('file') || '';
    if (f.includes('..')) return { ...html('root:x:0:0:root:/root:/bin/bash\n', 200), compromised: 'path traversal read a system file' };
    return f === 'catalog.pdf' ? html('%PDF-1.7 catalog') : html(shopPage('Not found', '<h1>Not found</h1>'), 404);
  }
  if (p === '/login' && method === 'GET') {
    return html(shopPage('Sign in', '<h1>Sign in</h1><form method="post"><input name="email" placeholder="email"><input name="password" type="password" placeholder="password"><button>Sign in</button></form>'));
  }
  if (p === '/login' && method === 'POST') {
    let email = '', password = '';
    try {
      if ((headers['content-type'] || '').includes('json')) ({ email = '', password = '' } = JSON.parse(body || '{}'));
      else { const f = new URLSearchParams(body); email = f.get('email') || ''; password = f.get('password') || ''; }
    } catch { /* malformed body counts as a failed login */ }
    const ok = SHOP_ACCOUNTS[email] && SHOP_ACCOUNTS[email] === password;
    return { ...js(ok ? { ok: true, user: email } : { ok: false, error: 'invalid email or password' }, ok ? 200 : 401), login: true, loginFailed: !ok };
  }
  if (p === '/cart' || p === '/about') return html(shopPage(p.slice(1), `<h1>${p === '/cart' ? 'Your cart is empty' : 'About NovaGear'}</h1>`));
  return html(shopPage('Not found', '<h1>404 — page not found</h1>'), 404);
}

function blockPage(title, detail, ref) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title><style>body{font-family:system-ui,sans-serif;background:#0b1118;color:#d7e0ea;display:grid;place-items:center;height:100vh;margin:0}div{max-width:520px;border:1px solid #263244;border-radius:10px;padding:28px;background:#101824}h1{font-size:20px;margin:0 0 8px;color:#fb7185}code{color:#7dd3fc}</style></head><body><div><h1>${esc(title)}</h1><p>${esc(detail)}</p><p>Reference <code>${esc(ref)}</code></p><p style="color:#7d8ba1;font-size:13px">Protected by Sentinel WAF</p></div></body></html>`;
}

// ---------- the Durable Object ----------
export class Core {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.sql = state.storage.sql;
    this.events = [];
    this.alerts = [];
    this.loginAttempts = new Map();
    state.blockConcurrencyWhile(async () => {
      this.sql.exec(`CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)`);
      this.sql.exec(`CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, run TEXT, ts INTEGER, j TEXT)`);
      this.sql.exec(`CREATE TABLE IF NOT EXISTS actions (run TEXT, id INTEGER, ts INTEGER, j TEXT)`);
      this.sql.exec(`CREATE TABLE IF NOT EXISTS alerts (run TEXT, ts INTEGER, j TEXT)`);
      this.sql.exec(`CREATE TABLE IF NOT EXISTS users (u TEXT PRIMARY KEY, hash TEXT, role TEXT, tier TEXT, org TEXT, created INTEGER, active INTEGER)`);
      this.sql.exec(`CREATE TABLE IF NOT EXISTS requests (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, name TEXT, email TEXT, org TEXT, tier TEXT, usecase TEXT, status TEXT)`);
      this.sql.exec(`CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, who TEXT, what TEXT)`);
      await boot();
      this.info = JSON.parse(globalThis.sentinelInfo());
      this.run = this.kv('run') ? JSON.parse(this.kv('run')) : null;
      if (!this.run) this.newRun('system', false);
      const snap = this.kv('brain');
      if (snap) globalThis.brainRestore(snap);
      this.seq = Number(this.kv('seq') || 0);
      for (const r of this.sql.exec(`SELECT j FROM events WHERE run = ? ORDER BY seq DESC LIMIT ?`, this.run.id, MAX_EVENTS_MEM)) this.events.unshift(JSON.parse(r.j));
      for (const r of this.sql.exec(`SELECT j FROM alerts WHERE run = ? ORDER BY ts`, this.run.id)) this.alerts.push(JSON.parse(r.j));
    });
  }

  kv(k, v) {
    if (v === undefined) { const r = [...this.sql.exec(`SELECT v FROM kv WHERE k = ?`, k)]; return r.length ? r[0].v : null; }
    this.sql.exec(`INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v);
  }

  newRun(by, active) {
    const now = Date.now();
    this.run = { id: 'R-' + new Date(now).toISOString().slice(0, 19).replace(/[-:T]/g, ''), token: rid(), started: now, by, active };
    this.kv('run', JSON.stringify(this.run));
    globalThis.brainReset();
    this.kv('brain', globalThis.brainSnapshot());
    this.events = [];
    this.alerts = [];
    // keep the five most recent runs
    const keep = [...this.sql.exec(`SELECT DISTINCT run FROM events ORDER BY run DESC LIMIT 5`)].map(r => r.run);
    if (keep.length === 5) {
      this.sql.exec(`DELETE FROM events WHERE run < ?`, keep[4]);
      this.sql.exec(`DELETE FROM actions WHERE run < ?`, keep[4]);
      this.sql.exec(`DELETE FROM alerts WHERE run < ?`, keep[4]);
    }
  }

  audit(who, what) { this.sql.exec(`INSERT INTO audit (ts, who, what) VALUES (?, ?, ?)`, Date.now(), who, what); this.broadcast({ t: 'audit', who, what, ts: Date.now() }, 'admin'); }

  // ---- sessions ----
  async session(req) {
    const c = req.headers.get('cookie') || '';
    const m = c.match(/(?:^|;\s*)sentinel_session=([^;]+)/);
    if (!m) return null;
    const [body, sig] = m[1].split('.');
    if (!body || !sig || sig !== await hmac(this.secret(), body)) return null;
    try {
      const s = JSON.parse(unb64url(body));
      if (s.exp < Date.now()) return null;
      if (s.r === 'analyst') {
        const u = [...this.sql.exec(`SELECT active, tier FROM users WHERE u = ?`, s.u)];
        if (!u.length || !u[0].active) return null;
        s.tier = u[0].tier;
      }
      return s;
    } catch { return null; }
  }
  secret() { return this.env.SESSION_SECRET || 'dev-only-secret-change-me'; }
  async cookie(sess) {
    const body = b64url(JSON.stringify(sess));
    return `sentinel_session=${body}.${await hmac(this.secret(), body)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_HOURS * 3600}`;
  }

  async fetch(req) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === '/shop' || p.startsWith('/shop/')) return this.shop(req, url);
    try {
      return await this.api(req, url, p);
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
  }

  async api(req, url, p) {
    const m = req.method;
    if (p === '/api/health') return json({ ok: true, engine: this.info, run: this.run.id });
    if (p === '/api/login' && m === 'POST') return this.login(req);
    if (p === '/api/logout') return json({ ok: true }, 200, { 'set-cookie': 'sentinel_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict' });
    if (p === '/api/request' && m === 'POST') return this.accessRequest(req);

    const s = await this.session(req);
    if (!s) return json({ error: 'login required' }, 401);
    const isAdmin = s.r === 'admin', canWrite = s.r !== 'demo';

    if (p === '/api/me') return json({ user: s.u, role: s.r, tier: s.tier || (isAdmin ? 'enterprise' : 'demo') });
    if (p === '/api/live') {
      if (req.headers.get('upgrade') !== 'websocket') return json({ error: 'websocket expected' }, 426);
      const pair = new WebSocketPair();
      this.state.acceptWebSocket(pair[1], [s.r, 'u:' + s.u]);
      pair[1].send(JSON.stringify(this.initMessage(s)));
      return new Response(null, { status: 101, webSocket: pair[0] });
    }
    if (p === '/api/run/start' && m === 'POST') {
      const now = Date.now();
      if (this.run.active && now - this.run.started < RUN_LOCK_MS && this.run.by !== s.u) {
        return json({ error: 'busy', message: `A live attack started by another viewer is running. Watch it now; you can launch again in ${Math.ceil((RUN_LOCK_MS - (now - this.run.started)) / 1000)} s.` }, 409);
      }
      this.newRun(s.u, true);
      this.audit(s.u, `started attack run ${this.run.id}`);
      this.broadcastInit();
      await this.state.storage.setAlarm(now + 5000);
      return json({ run: this.run.id, token: this.run.token });
    }
    if (p === '/api/run/stop' && m === 'POST') {
      this.run.active = false; this.kv('run', JSON.stringify(this.run));
      this.broadcast({ t: 'run', run: this.publicRun() });
      return json({ ok: true });
    }
    if (p === '/api/approve' && m === 'POST') {
      const { id } = await req.json();
      const acts = JSON.parse(globalThis.brainApprove(Number(id), Date.now(), `${s.u} (${s.r})`));
      if (!acts.length) return json({ error: 'nothing to approve' }, 400);
      this.audit(s.u, `approved brain recommendation #${id}`);
      await this.handleActions(acts);
      return json({ ok: true, actions: acts });
    }
    if (p === '/api/unblock' && m === 'POST') {
      if (!canWrite) return json({ error: 'the demo account is read-only for this action' }, 403);
      const { target } = await req.json();
      const acts = JSON.parse(globalThis.brainUnblock(String(target), Date.now(), s.u));
      this.audit(s.u, `unblocked ${target}`);
      await this.handleActions(acts);
      return json({ ok: true, actions: acts });
    }
    if (p === '/api/inspect' && m === 'POST') {
      const b = await req.json();
      const hs = Object.entries(b.headers || {}).map(([k, v]) => [k, String(v)]);
      const r = JSON.parse(globalThis.sentinelInspect(b.method || 'GET', 'http://shop.demo' + (b.path || '/'), JSON.stringify(hs), b.body || ''));
      return json(r);
    }
    if (p === '/api/event') {
      const seq = Number(url.searchParams.get('seq'));
      const r = [...this.sql.exec(`SELECT j FROM events WHERE seq = ?`, seq)];
      return r.length ? json(JSON.parse(r[0].j)) : json({ error: 'not found' }, 404);
    }
    if (p === '/api/events.jsonl') {
      const run = url.searchParams.get('run') || this.run.id;
      const lines = [...this.sql.exec(`SELECT j FROM events WHERE run = ? ORDER BY seq`, run)].map(r => r.j).join('\n');
      return new Response(lines + '\n', { headers: { 'content-type': 'application/x-ndjson', 'content-disposition': `attachment; filename="sentinel-${run}.jsonl"` } });
    }
    if (p === '/api/pcap') {
      const run = url.searchParams.get('run') || this.run.id;
      const seqs = (url.searchParams.get('seqs') || '').split(',').filter(Boolean).map(Number);
      let evs = [...this.sql.exec(`SELECT j FROM events WHERE run = ? ORDER BY seq`, run)].map(r => JSON.parse(r.j));
      if (seqs.length) evs = evs.filter(e => seqs.includes(e.seq));
      return new Response(pcapng(evs), { headers: { 'content-type': 'application/vnd.tcpdump.pcap', 'content-disposition': `attachment; filename="sentinel-${run}.pcapng"` } });
    }
    if (p === '/api/runs') {
      return json([...this.sql.exec(`SELECT run, COUNT(*) AS n, MIN(ts) AS start, MAX(ts) AS end FROM events GROUP BY run ORDER BY run DESC LIMIT 5`)]);
    }

    if (p.startsWith('/api/admin/')) {
      if (!isAdmin) return json({ error: 'admin only' }, 403);
      return this.admin(req, url, p, s);
    }
    return json({ error: 'not found' }, 404);
  }

  async login(req) {
    const ip = req.headers.get('cf-connecting-ip') || 'local';
    let b = {};
    try { b = await req.json(); } catch { /* empty */ }
    const user = String(b.user || '').trim().toLowerCase(), pass = String(b.pass || '');
    const portal = b.portal === 'admin' ? 'admin' : 'console';
    const now = Date.now();
    const key = ip + ':' + portal;
    const tries = (this.loginAttempts.get(key) || []).filter(t => now - t < 15 * 60_000);
    if (tries.length >= (portal === 'admin' ? 5 : 20)) return json({ error: 'Too many attempts. Try again in 15 minutes.' }, 429);
    let sess = null;
    if (portal === 'admin') {
      if (user === 'admin' && await checkPassword(pass, this.env.ADMIN_HASH)) sess = { u: 'admin', r: 'admin' };
    } else if (user === DEMO_USER && pass === DEMO_PASS) {
      sess = { u: 'demo', r: 'demo' };
    } else {
      const r = [...this.sql.exec(`SELECT hash, active, tier FROM users WHERE u = ?`, user)];
      if (r.length && r[0].active && await checkPassword(pass, r[0].hash)) sess = { u: user, r: 'analyst' };
    }
    if (!sess) {
      tries.push(now); this.loginAttempts.set(key, tries);
      if (portal === 'admin') this.audit('unknown', `failed admin login from ${ip}`);
      return json({ error: 'Invalid username or password' }, 401);
    }
    this.loginAttempts.delete(key);
    sess.exp = now + SESSION_HOURS * 3600_000;
    if (portal === 'admin') this.audit('admin', `admin signed in from ${ip}`);
    return json({ ok: true, role: sess.r }, 200, { 'set-cookie': await this.cookie(sess) });
  }

  async accessRequest(req) {
    const b = await req.json().catch(() => ({}));
    const clean = (v, n) => String(v || '').slice(0, n).trim();
    const row = { name: clean(b.name, 80), email: clean(b.email, 120), org: clean(b.org, 120), tier: ['free', 'pro', 'enterprise'].includes(b.tier) ? b.tier : 'pro', usecase: clean(b.usecase, 600) };
    if (!row.name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(row.email)) return json({ error: 'name and a valid email are required' }, 400);
    this.sql.exec(`INSERT INTO requests (ts, name, email, org, tier, usecase, status) VALUES (?, ?, ?, ?, ?, ?, 'pending')`, Date.now(), row.name, row.email, row.org, row.tier, row.usecase);
    this.broadcast({ t: 'request', row }, 'admin');
    return json({ ok: true });
  }

  async admin(req, url, p, s) {
    const m = req.method;
    if (p === '/api/admin/overview') {
      return json({
        users: [...this.sql.exec(`SELECT u, role, tier, org, created, active FROM users ORDER BY created DESC`)],
        requests: [...this.sql.exec(`SELECT * FROM requests ORDER BY id DESC LIMIT 100`)],
        audit: [...this.sql.exec(`SELECT * FROM audit ORDER BY id DESC LIMIT 100`)],
        runs: [...this.sql.exec(`SELECT run, COUNT(*) AS n, MIN(ts) AS start, MAX(ts) AS end FROM events GROUP BY run ORDER BY run DESC LIMIT 5`)],
        brain: JSON.parse(globalThis.brainSnapshot()),
        run: this.publicRun(), engine: this.info,
        telegram: Boolean(this.env.TG_TOKEN && this.env.TG_CHAT),
      });
    }
    if (p === '/api/admin/user' && m === 'POST') {
      const b = await req.json();
      const u = String(b.user || '').trim().toLowerCase();
      if (!/^[a-z0-9._@-]{3,64}$/.test(u) || u === 'admin' || u === DEMO_USER) return json({ error: 'invalid username' }, 400);
      if (String(b.pass || '').length < 10) return json({ error: 'password must be at least 10 characters' }, 400);
      this.sql.exec(`INSERT INTO users (u, hash, role, tier, org, created, active) VALUES (?, ?, 'analyst', ?, ?, ?, 1) ON CONFLICT(u) DO UPDATE SET hash = excluded.hash, tier = excluded.tier, org = excluded.org, active = 1`,
        u, await hashPassword(String(b.pass)), ['free', 'pro', 'enterprise'].includes(b.tier) ? b.tier : 'pro', String(b.org || '').slice(0, 120), Date.now());
      this.audit(s.u, `created or updated user ${u} (${b.tier})`);
      return json({ ok: true });
    }
    if (p === '/api/admin/user/active' && m === 'POST') {
      const b = await req.json();
      this.sql.exec(`UPDATE users SET active = ? WHERE u = ?`, b.active ? 1 : 0, String(b.user));
      this.audit(s.u, `${b.active ? 'reactivated' : 'revoked'} user ${b.user}`);
      return json({ ok: true });
    }
    if (p === '/api/admin/request' && m === 'POST') {
      const b = await req.json();
      const status = b.status === 'approved' ? 'approved' : 'declined';
      this.sql.exec(`UPDATE requests SET status = ? WHERE id = ?`, status, Number(b.id));
      this.audit(s.u, `${status} access request #${b.id}`);
      return json({ ok: true });
    }
    if (p === '/api/admin/monitor' && m === 'POST') {
      const b = await req.json();
      globalThis.brainMonitor(Boolean(b.on));
      this.kv('brain', globalThis.brainSnapshot());
      this.audit(s.u, `brain ${b.on ? 'switched to monitor-only' : 'switched to autonomous'} mode`);
      this.broadcast({ t: 'brain', brain: this.brainSlim() });
      return json({ ok: true });
    }
    if (p === '/api/admin/reset' && m === 'POST') {
      this.newRun(s.u, false);
      this.audit(s.u, 'reset the live demo');
      this.broadcastInit();
      return json({ ok: true });
    }
    return json({ error: 'not found' }, 404);
  }

  // ---- the sensor ----
  async shop(req, url) {
    const now = Date.now();
    const sim = this.run && req.headers.get('x-sim-run') === this.run.token;
    let src = req.headers.get('cf-connecting-ip') || '127.0.0.1';
    let role = 'external';
    let ua = req.headers.get('user-agent') || '';
    if (sim) {
      const claimed = req.headers.get('x-sim-source') || '';
      if (SIM_RANGES.some(r => r.test(claimed))) src = claimed;
      ua = req.headers.get('x-sim-ua') || ua;
      role = ['attacker', 'user'].includes(req.headers.get('x-sim-role')) ? req.headers.get('x-sim-role') : 'attacker';
    }
    const path = (url.pathname.slice(5) || '/') + url.search;
    const method = req.method;
    let body = '';
    if (!['GET', 'HEAD'].includes(method)) body = (await req.text()).slice(0, 65536);

    const skip = /^(cf-|x-sim-|x-forwarded-|x-real-ip|cdn-loop|true-client-ip)/i;
    const hs = [['Host', 'shop.demo']];
    const hmap = {};
    for (const [k, v] of req.headers) {
      if (skip.test(k) || k === 'host') continue;
      const val = k === 'user-agent' ? ua : v;
      hs.push([k, val]); hmap[k] = val;
    }
    if (!hmap['user-agent'] && ua) { hs.push(['user-agent', ua]); hmap['user-agent'] = ua; }
    const fp = 'fp-' + fnv(['accept', 'accept-language', 'cache-control', 'x-requested-with'].map(k => hmap[k] || '-').join('|'));

    const ev = {
      seq: ++this.seq, run: this.run.id, ts: now, src, fp, role, method, path: path.slice(0, 400), ua: ua.slice(0, 200),
      verdict: 'allowed', status: 200, score: 0, rules: [], cats: [], findings: [],
    };
    const raw = `${method} ${path} HTTP/1.1\r\n` + hs.map(([k, v]) => `${k.replace(/(^|-)\w/g, c => c.toUpperCase())}: ${v}`).join('\r\n') + '\r\n\r\n' + body;
    ev.raw = raw.slice(0, 4096);
    ev.len = raw.length;

    const enforce = JSON.parse(globalThis.brainEnforce(src, fp, now));
    let resp;
    const ref = `${this.run.id}-${ev.seq}`;
    if (enforce.verdict === 'drop') {
      ev.verdict = 'dropped'; ev.status = 403; ev.reason = enforce.reason;
      resp = new Response(blockPage('Access denied by Sentinel', 'Your address has been blocked by the autonomous response engine.', ref), { status: 403, headers: { 'content-type': 'text/html' } });
    } else if (enforce.verdict === 'challenge' && !(req.headers.get('cookie') || '').includes(`sentinel_ok=${fnv(fp + this.run.token)}`)) {
      ev.verdict = 'challenged'; ev.status = 429; ev.reason = enforce.reason;
      const page = `<!doctype html><title>Checking your browser</title><p>Checking your browser…</p><script>setTimeout(()=>{document.cookie='sentinel_ok=${fnv(fp + this.run.token)}; path=/shop; secure; samesite=strict';location.reload()},1500)</script>`;
      resp = new Response(page, { status: 429, headers: { 'content-type': 'text/html' } });
    } else {
      const r = JSON.parse(globalThis.sentinelInspect(method, 'http://shop.demo' + path, JSON.stringify(hs), body));
      ev.score = r.score;
      ev.findings = (r.findings || []).slice(0, 8).map(f => ({ id: f.rule_id, cat: f.category, msg: f.message, loc: f.location, name: f.name || '', sample: f.sample || '' }));
      ev.rules = [...new Set(ev.findings.map(f => f.id))];
      ev.cats = [...new Set(ev.findings.map(f => f.cat))];
      if (r.blocked) {
        ev.verdict = 'blocked'; ev.status = 403;
        resp = new Response(blockPage('Request blocked by Sentinel', `Matched ${ev.cats.join(', ')} (anomaly score ${r.score}).`, ref), { status: 403, headers: { 'content-type': 'text/html' } });
      } else {
        const out = shopApp(method, path, body, hmap);
        ev.status = out.status;
        if (out.login) { ev.login = true; ev.login_failed = out.loginFailed; }
        if (out.compromised) ev.compromised = out.compromised;
        resp = new Response(out.body, { status: out.status, headers: { 'content-type': out.ctype } });
      }
    }
    ev.probe = ev.status === 404 || SENSITIVE.test(url.pathname);
    const rb = await resp.clone().text();
    ev.resp = `HTTP/1.1 ${ev.status} ${statusText(ev.status)}\r\nContent-Type: ${resp.headers.get('content-type')}\r\nContent-Length: ${rb.length}\r\nServer: sentinel-edge\r\n\r\n${rb.slice(0, 600)}`;

    this.sql.exec(`INSERT INTO events (seq, run, ts, j) VALUES (?, ?, ?, ?)`, ev.seq, ev.run, ev.ts, JSON.stringify(ev));
    const slim = slimEvent(ev);
    this.events.push(slim);
    if (this.events.length > MAX_EVENTS_MEM) this.events.shift();
    this.broadcast({ t: 'ev', ev: slim });
    if (ev.compromised) this.alert({ tier: 'P1', kind: 'waf-miss', title: `WAF miss: ${ev.compromised}`, ts: now, lines: [`Source     ${src}`, `Request    ${method} ${path.slice(0, 120)}`, `Result     ${ev.compromised}`, `Action     brain will act on this source's other evidence; rule review needed`] });

    const acts = JSON.parse(globalThis.brainObserve(JSON.stringify({ seq: ev.seq, ts: now, src, fp, method, path: ev.path, status: ev.status, verdict: ev.verdict, score: ev.score, rules: ev.rules, cats: ev.cats, login: ev.login, login_failed: ev.login_failed, probe: ev.probe })));
    if (acts.length) await this.handleActions(acts);
    if (ev.seq % 25 === 0 || acts.length) { this.kv('brain', globalThis.brainSnapshot()); this.kv('seq', String(this.seq)); }
    else this.kv('seq', String(this.seq));
    resp.headers.set('x-sentinel-verdict', ev.verdict);
    resp.headers.set('x-sentinel-ref', ref);
    return resp;
  }

  async handleActions(acts) {
    for (const a of acts) {
      this.sql.exec(`INSERT INTO actions (run, id, ts, j) VALUES (?, ?, ?, ?)`, this.run.id, a.id, a.ts, JSON.stringify(a));
      this.broadcast({ t: 'act', a });
    }
    this.kv('brain', globalThis.brainSnapshot());
    this.broadcast({ t: 'brain', brain: this.brainSlim() });
    for (const a of acts) {
      if (['block-ip', 'challenge-fp', 'recommend-block-net', 'block-net', 'contained', 'watch'].includes(a.kind)) this.alert(this.alertFor(a));
    }
    if (acts.some(a => a.kind !== 'expired')) await this.state.storage.setAlarm(Date.now() + 5000);
  }

  // Alert text is filled from the incident's own events.
  alertFor(a) {
    const brain = JSON.parse(globalThis.brainSnapshot());
    const inc = (brain.incidents || []).find(i => i.id === a.incident) || { id: a.incident, title: a.reason, sources: [] };
    const evs = this.events.filter(e => inc.sources && inc.sources.includes(e.src));
    const count = v => evs.filter(e => e.verdict === v).length;
    const reached = evs.filter(e => e.verdict === 'allowed').length;
    const since = evs.filter(e => e.ts > a.ts && e.verdict === 'allowed').length;
    const verb = { 'block-ip': `BLOCKED ${a.target} for 1 h`, 'challenge-fp': `CHALLENGE on client fingerprint ${a.target}`, 'recommend-block-net': `RECOMMENDS blocking ${a.target}: needs your approval`, 'block-net': `BLOCKED network ${a.target} (approved)`, contained: 'CONTAINED: attack stopped', watch: `WATCHLIST ${a.target}` }[a.kind];
    return {
      tier: a.tier, kind: a.kind, ts: a.ts, incident: inc.id, action: a.id, needsApproval: a.needs_approval || false,
      title: `[${a.tier}] ${inc.id} ${inc.title}: ${verb}`,
      lines: [
        `Time       ${stamp(a.ts)}`,
        `Sources    ${(inc.sources || []).slice(0, 4).join(', ')}${(inc.sources || []).length > 4 ? ` +${inc.sources.length - 4} more` : ''}`,
        `Evidence   ${(a.evidence || []).join('; ')}`,
        `Confidence ${a.confidence.toFixed(3)}`,
        `So far     ${evs.length} requests: ${count('blocked')} blocked inline, ${count('dropped')} dropped, ${count('challenged')} challenged, ${reached} reached the app`,
        a.kind === 'contained' ? `Verified   ${since} requests from these sources reached the app after the last action` : `Reason     ${a.reason}`,
      ],
    };
  }

  alert(al) {
    this.alerts.push(al);
    this.sql.exec(`INSERT INTO alerts (run, ts, j) VALUES (?, ?, ?)`, this.run.id, al.ts, JSON.stringify(al));
    this.broadcast({ t: 'alert', alert: al });
    if (this.env.TG_TOKEN && this.env.TG_CHAT && ['P1', 'P2'].includes(al.tier)) {
      const text = [al.title, ...al.lines].join('\n');
      this.state.waitUntil(fetch(`https://api.telegram.org/bot${this.env.TG_TOKEN}/sendMessage`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ chat_id: this.env.TG_CHAT, text: '```\n' + text + '\n```', parse_mode: 'MarkdownV2' }),
      }).catch(() => {}));
    }
  }

  async alarm() {
    const acts = JSON.parse(globalThis.brainTick(Date.now()));
    if (acts.length) await this.handleActions(acts);
    const brain = JSON.parse(globalThis.brainSnapshot());
    const open = (brain.incidents || []).some(i => i.status === 'open');
    if (this.run.active && Date.now() - this.run.started > 10 * 60_000) { this.run.active = false; this.kv('run', JSON.stringify(this.run)); }
    if (open || this.run.active) await this.state.storage.setAlarm(Date.now() + 5000);
  }

  brainSlim() {
    const b = JSON.parse(globalThis.brainSnapshot());
    return { incidents: b.incidents || [], blocked_ip: b.blocked_ip, blocked_net: b.blocked_net, challenged: b.challenged, monitor: b.monitor, watch: Object.entries(b.sources || {}).filter(([, v]) => v.watched).map(([k]) => k) };
  }

  publicRun() { return { id: this.run.id, started: this.run.started, by: this.run.by === 'admin' ? 'admin' : (this.run.by === 'system' ? 'system' : 'a viewer'), active: this.run.active }; }

  initMessage(s) {
    const msg = {
      t: 'init', me: { user: s.u, role: s.r }, run: this.publicRun(), engine: this.info,
      events: this.events, actions: [...this.sql.exec(`SELECT j FROM actions WHERE run = ? ORDER BY id`, this.run.id)].map(r => JSON.parse(r.j)),
      alerts: this.alerts, brain: this.brainSlim(), policy: POLICY,
    };
    return msg;
  }

  broadcastInit() {
    for (const ws of this.state.getWebSockets()) {
      const [role, user] = this.state.getTags(ws);
      try { ws.send(JSON.stringify(this.initMessage({ u: (user || '').slice(2), r: role }))); } catch { /* closed */ }
    }
  }

  broadcast(msg, onlyRole) {
    const data = JSON.stringify(msg);
    for (const ws of this.state.getWebSockets(onlyRole)) { try { ws.send(data); } catch { /* closed */ } }
  }

  webSocketMessage(ws, msg) { if (msg === 'ping') ws.send('{"t":"pong"}'); }
  webSocketClose(ws, code) { try { ws.close(code, 'bye'); } catch { /* already closed */ } }
}

// Mirrors internal/brain constants so the console can show the arithmetic.
const POLICY = {
  weights: [
    ['Request blocked inline by signatures', 0.35], ['Each attack family beyond the first', 0.30], ['Source already on the watchlist', 0.40],
    ['Attack-tool user agent', 0.30], ['One probe of a missing or sensitive path', 0.04], ['One failed login (per fingerprint)', 0.03],
    ['Each extra source sharing a fingerprint', 0.04], ['90% or more of logins fail', 0.30], ['Shares a fingerprint with a blocked actor', 0.60],
  ],
  thresholds: [['Block source (P1)', 0.90], ['Challenge / rate-limit (P2)', 0.70], ['Watchlist (P3)', 0.40], ['Recon alone is capped at', 0.65]],
  window_s: 60, block_ttl_min: 60, quiet_close_s: 45,
};

function slimEvent(e) {
  const { raw, resp, ...rest } = e;
  return rest;
}

function statusText(s) {
  return { 200: 'OK', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 429: 'Too Many Requests', 500: 'Internal Server Error' }[s] || '';
}
