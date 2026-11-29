# Sentinel edge and SOC console

A Cloudflare Worker that runs the Sentinel engine and the autonomous response brain (Go, compiled to WebAssembly) in front of a demo shop. A Durable Object holds the event log and the brain's state, and pushes every event, decision and alert to the console over a WebSocket.

```
src/worker.js          routing, sessions, demo shop, sensor, brain wiring, alerts, admin API
src/sentinel.wasm      built from ../cmd/sentinel-wasm (engine + brain); not committed
public/index.html      analyst sign-in
public/app.html        SOC console (live attack, incidents, brain, alerts, analyser, hunt, lab, report, evidence, plans)
public/admin.html      owner portal (users, plans, access requests, brain mode, demo reset, audit log)
public/assets/attack.js  the four-stage attack plan, shared by the console and scripts/run-attack.mjs
public/assets/packet.js  pcapng writer and packet framing, shared by the Worker and the analyser
```

## Run locally

```bash
bash scripts/build.sh                                    # Go -> WebAssembly
node scripts/hash-password.mjs '<admin password>'        # put the output in .dev.vars as ADMIN_HASH="..."
echo 'SESSION_SECRET="<random 64 hex>"' >> .dev.vars
npx wrangler dev
node scripts/run-attack.mjs http://127.0.0.1:8787 '<admin password>' 1 --assert
```

## Deploy

```bash
npx wrangler deploy
node scripts/hash-password.mjs '<admin password>' | npx wrangler secret put ADMIN_HASH
openssl rand -hex 32 | npx wrangler secret put SESSION_SECRET
# optional: P1/P2 alerts to Telegram
npx wrangler secret put TG_TOKEN
npx wrangler secret put TG_CHAT
```

Accounts: `demo` / `sentinel-demo` (read-only analyst), `admin` at `/admin.html` (password from `ADMIN_HASH`), subscribers created by the admin. Passwords are PBKDF2-SHA256 with 100,000 rounds; sessions are HMAC-signed, HttpOnly, Secure, SameSite=Strict cookies. Admin sign-in is limited to 5 attempts per 15 minutes per address.

Photos: Unsplash (Unsplash License), colour-graded for the dark theme.
