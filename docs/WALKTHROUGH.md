# How Sentinel works: a walkthrough

The console runs at https://sentinel-soc.natziai.workers.dev (sign in as `demo` / `sentinel-demo`). The screenshots on this page were taken from the recorded attack run in [`docs/v1`](v1): 405 real requests, replayed into the console locally. The "reconnecting" chip at the top of each screenshot is there only because they were captured without the live feed.

## 1. An attack happens

In the **Attack lab**, pick attacks (for example the *Injection suite*), choose **Protection ON** or **OFF**, and launch.

- Each request goes through Sentinel's engine at the edge before it reaches the NovaGear shop.
- The brain watches the verdicts and acts on its own. It blocks a source at confidence 0.90, and challenges or rate-limits at 0.70.
- Every decision is pushed to the SOC head's alert feed in the same second.

With protection OFF, the same attacks breach the shop. That comparison is the point of the demo.

## 2. Investigate it: Forensics

![Forensics](v1.2/1-forensics.png)

The top panel measures how the defence performed in this run:

| Metric | Value |
|---|---|
| First block | 17.7 s after the run started |
| Mean time to detect | 8.6 s |
| Detection rate | 94.5% |
| False positives | 0% |
| Breaches | 0 |

Clicking an attacking source reconstructs what it did:

- **Attributed tool:** Nikto, from its user agent.
- **Attack techniques:** SQL injection broken down into sqlmap's technique classes (UNION, boolean-blind, time-based, error-based).
- **Recon targets:** grouped the way Nikto does (exposed `.git`, backup files, config files, admin panels).
- **Safeguard chain:** which defence layer stopped a request and why.
- **Root cause and fix:** for anything that got through.

**Evidence integrity** re-hashes every event into a SHA-256 chain, so an edited, deleted or reordered record shows up as broken.

## 3. Ask the assistant

![Security assistant](v1.2/2-assistant.png)

- "What happened in this run?" gives a summary counted from the event log.
- "Why was 203.0.113.77 blocked?" gives that source's requests, the rules that matched and its block expiry. "Investigate 203.0.113.77" opens the forensic case, including the brain's evidence and confidence.
- General questions such as "Is Cisco type 7 secure?" get an answer from the curated knowledge base.
- Commands such as "analyse this url ...", "audit my cisco config" or "export a blocklist" open the matching tool.
- If nothing matches well, it says it does not know rather than guess.

## 4. Use the analyst toolkit

Every tool runs in the browser. Nothing you paste is uploaded.

**E-mail header analyser.** Paste a suspicious e-mail's headers to get SPF / DKIM / DMARC results, the relay path to the origin IP, and spoofing signs (Reply-To and display-name mismatches, phishing-kit mailers).

![E-mail header analyser](v1.2/3-email-headers.png)

**Cisco config auditor.** Paste `show running-config` to get 27 hardening checks, each with the exact fix. Type 7 passwords in the config are decoded to show why they are unsafe.

![Cisco config auditor](v1.2/4-cisco-audit.png)

**Phishing URL analyser.** Paste a link to see who really owns the site, plus look-alike domains, brand-in-subdomain tricks, IP hosts and off-site redirects. Nothing is fetched.

![Phishing URL analyser](v1.2/5-phishing-url.png)

**Blocklist export.** The brain's live decisions become configuration for the rest of the network: a Cisco IOS ACL, ASA, iptables, nftables, nginx or Cloudflare rule.

![Blocklist export](v1.2/6-blocklist-acl.png)

## How it fits together

1. **Request path:** Internet → Cloudflare edge → Sentinel Worker (brain check, then signature engine) → private service binding → NovaGear shop.
2. **Event log:** every request becomes one event. The console, brain, cases, forensics, exports and assistant all read that one log, so their numbers agree.
3. **Source:**
   - engine: `internal/waf` and `internal/detect`
   - brain: `internal/brain`
   - edge and console: `console/`
   - shop: `shop/`
   - analyst tools: `console/public/assets/*-core.js`
4. **Tests:** Go tests for the engine and brain, 31 console tests (`node --test console/test`), and a CI job that runs every attack against the edge on each push.
