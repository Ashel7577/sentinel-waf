# Sentinel WAF: user handbook

Sentinel is a web application firewall with an autonomous response brain. The **engine** inspects every request the way your backend would parse it. The **brain** correlates what the engine sees and decides, without a human, to block an address, challenge a client or protect an account. The **SOC console** shows every request, decision and alert as it happens.

This handbook covers three ways to use it:

1. [Try the live demo](#1-try-the-live-demo) in your browser, with nothing to install.
2. [Run Sentinel on your own machine](#3-run-sentinel-on-your-own-machine) in front of any web app (Windows, macOS, Linux; x86-64 or ARM64).
3. [Deploy your own console](#4-deploy-your-own-console-on-cloudflare) on Cloudflare's free plan.

Every screenshot was taken from the live system on 30 November 2026, while real attack runs were in progress.

---

## 1. Try the live demo

Open **https://sentinel-soc.natziai.workers.dev** and sign in with `demo` / `sentinel-demo`.

![Sign-in page](handbook/01-sign-in.png)

The demo account can launch attack runs and read every view. Cases and settings are read-only.

### What you are looking at

```
 your browser ──► Cloudflare edge ──► Sentinel engine ──► response brain ──► NovaGear shop
 (attack lab)     (managed rules)     (Go → WebAssembly)   (Go → WebAssembly)  (separate Worker,
                                                                               no public address)
```

NovaGear is a deliberately vulnerable shop whose attacks really execute against fake data (see [Safety](#7-safety-and-data-handling)). It has no public address and Sentinel reaches it over a private service binding, the way a WAF sits in front of an origin server. Eight simulated shoppers browse it during every run, so you can check that real users are never blocked.

---

## 2. The attack lab, step by step

The attack lab is the heart of the demo. It follows four numbered steps.

### Step 1: choose an attack

The list on the left groups 18 attacks by type: recon, injection, known CVEs, account attacks, availability and business logic. Type in the box to filter by attack or tool name. Clicking an attack selects it; the **+** button adds it to a combined run. Presets such as **Full kill chain** and **Injection suite** select several attacks at once.

The panel on the right explains the selected attack: **how it works**, **what happens if it succeeds**, and **how Sentinel defends against it**. You can expand *Sample requests* to see real requests it sends.

### Step 2: set protection

| Setting | What happens |
|---|---|
| **Protection ON** | The engine blocks matching requests with HTTP 403. The brain blocks sources, challenges bots and protects accounts. The shop stays safe. |
| **Protection OFF** | Monitor-only. The engine still inspects every request and records what it *would* block, but everything is forwarded, so the shop is breached. Protection is restored automatically when the run ends. |

![SQL injection selected, protection OFF](handbook/02-lab-ready-off.png)

### Step 3: run

The run button names the attack and the protection setting, and turns red when protection is OFF. A run takes about 30 seconds.

### Step 4: watch the defence pipeline

Five stages fill in live while the attack runs:

| Stage | What it counts |
|---|---|
| 01 Attacker | Requests sent and the number of source addresses |
| 02 Cloudflare edge | Requests answered by Cloudflare's managed rules before they reached Sentinel |
| 03 Sentinel engine | Signature hits, and how many were blocked inline (or *would* have been, with protection OFF) |
| 04 Response brain | Decisions taken, and the requests dropped or challenged because of them |
| 05 NovaGear shop | Requests that reached the app, and how many **breached** it |

**Protection OFF:** the engine flags all 21 SQL injection requests (amber) but can only watch. Every request reaches the shop, and 7 of them breach it (red).

![Protection OFF, attack running](handbook/03-lab-running-off.png)
![Protection OFF, the shop is breached](handbook/04-lab-breached-off.png)

**Protection ON, same attack:** the engine blocks the first 5 requests inline, the brain blocks the source address, and the remaining 16 requests are dropped. The shop is never reached: 21 of 21 requests are stopped.

![Protection ON, attack running](handbook/05-lab-running-on.png)
![Protection ON, every request stopped](handbook/06-lab-stopped-on.png)

### Request trace

The **Request trace** panel follows a single request through all five stages: what arrived, which rules matched, the verdict, what the brain decided and why (with its confidence), and what the shop did. Use ◀ ▶ to step through the run one request at a time, and **latest** to return to live.

### Protection OFF vs ON

After you have run an attack once in each mode, the **Protection OFF vs ON** panel shows both results side by side. The attack list on the left also shows the latest result of each mode as a badge, for example `OFF · 7 breached` and `ON · 21/21 stopped`. These results are stored in your browser only.

### Live feed, results, traffic, brain decisions

Below the pipeline, the KPI row and the tabs show the full detail:

- **Live feed:** every request with its outcome (BLOCKED, DROPPED, CHALLENGED, GOT IN, BREACHED). You can filter by attack and outcome, and payloads are decoded so they are readable.
- **Results:** per-attack counts, the first stop, and the brain's first action.
- **Traffic:** requests per second by verdict, with brain actions marked on the timeline.
- **Brain decisions:** every decision, with tier, target, confidence and reason.
- **Try it yourself:** `curl` commands that attack the demo from your own IP address. Keep attacking and the brain blocks you for an hour.

The phone panel on the right shows P1 to P3 alerts the moment the brain decides.

![Live feed and KPIs](handbook/07-lab-live-feed.png)

A combined run with the **Full kill chain** preset (recon, SQL injection, credential stuffing, Log4Shell, command injection), protection ON:

![Full kill chain, protection ON](handbook/08-lab-killchain-on.png)

The lab also works on a phone:

<img src="handbook/31-lab-phone.png" alt="Attack lab on a phone" width="300">

---

## 3. Every view in the console

Every view reads the same event log, so the numbers agree everywhere and can be recomputed from the JSONL export.

### Operations

**Attack anatomy.** Replays an attack one request at a time: what was sent, which rule caught it, what the brain decided and why, and the code fix that removes the vulnerability.
![Attack anatomy](handbook/09-anatomy.png)

**Incidents.** The incidents the brain opened and closed, with tier, confidence, sources, traffic and actions. Click an incident to see its decisions (including the confidence arithmetic), matched rules and targeted paths.
![Incidents](handbook/10-incidents.png)

**Response brain.** Evidence weights, thresholds, guardrails, pending approvals, active enforcement with rollback, and the full decision log. Some actions, such as blocking a whole network or a virtual patch learned from too little traffic, are deliberately held for a human to approve.
![Response brain](handbook/11-brain.png)

**SOC alerts.** Every alert by tier (P1 = act now) and the delivery channels. P1 and P2 alerts can also go to Telegram.
![SOC alerts](handbook/12-alerts.png)

**Security assistant.** Ask about the run in plain English, for example "What happened in this run?", "Why was 203.0.113.21 blocked?", "Tell me about INC-0002" or "What is rule 9021?". Answers come from the event log or a curated knowledge base. When nothing matches, it says it does not know.
![Security assistant](handbook/13-assistant.png)

**Cases.** One case per incident, with status, assignee, a task checklist and notes.
![Cases](handbook/14-cases.png)

### Investigate

**Analyst toolkit.** Nine tools that run entirely in your browser: phishing URL analyser, e-mail header analyser, Cisco config auditor, type 7 decoder, syslog analyser, blocklist export (Cisco IOS ACL, ASA, iptables, nginx, Cloudflare), subnet calculator, hash tools and report writer. Nothing you paste is uploaded.
![Analyst toolkit](handbook/15-toolkit.png)

**Forensics.** Response performance (first block, mean time to detect and contain, detection and false-positive rates) and a per-source investigation: attributed tool, techniques, the safeguard layer that stopped each request, root cause and fix, and SHA-256 hash-chain verification of the evidence.
![Forensics](handbook/16-forensics.png)

**Protocol analyser.** A packet list with Wireshark-style display filters (`ip.src == 203.0.113.21`), a protocol tree, a hex view, *Follow HTTP stream*, and pcapng export.
![Protocol analyser](handbook/17-analyser.png)

**Traffic statistics.** Protocol hierarchy, conversations, endpoints, HTTP breakdowns, an IO graph and expert info.
![Traffic statistics](handbook/18-stats.png)

**Network logs (Zeek).** `http.log`, `conn.log` and `notice.log` in Zeek's field layout, downloadable as TSV.
![Zeek logs](handbook/19-zeek-logs.png)

**Threat hunt.** Field queries such as `verdict:allowed path:/login | count by src`.
![Threat hunt](handbook/20-hunt.png)

**Decoder.** Recipe-based decoding (URL, Base64, hex, HTML entities, Unicode, JWT), a *magic* auto-decode, the engine's own normaliser, and a block/allow verdict.
![Decoder](handbook/21-decoder.png)

### Detection and intel

**Detections & Sigma.** The engine's rule catalogue with how often each rule fired in this run, plus the brain's detections written as Sigma rules.
![Detections and Sigma](handbook/22-detections.png)

**Rule lab.** Send any request through the same engine that guards the shop, without touching the shop or the event log. Use it to test a payload, or to check that a legitimate request is not blocked.
![Rule lab](handbook/23-rule-lab.png)

**ATT&CK coverage.** The MITRE ATT&CK techniques the lab exercised: green if every attempt was stopped, red if any breached the shop.
![ATT&CK coverage](handbook/24-attack-matrix.png)

**Threat intel & IOCs.** IPs, networks, user agents and fingerprints seen in hostile traffic, exportable as CSV or STIX 2.1.
![Threat intel](handbook/25-intel.png)

### Reporting and platform

**Run report.** A printable report of the current run. Use the browser's *Save as PDF*.
![Run report](handbook/26-report.png)

**Evidence & export.** The event log (JSONL) and pcapng for the current and recent runs.
![Evidence and export](handbook/27-evidence.png)

**Security architecture.** Trust boundaries, the request path, a NIST CSF 2.0 controls matrix and the known gaps.
![Security architecture](handbook/28-architecture.png)

**Downloads & plans** and **How this demo works.** What is real, what is simulated and why, and the known gaps. For example, there is no open-redirect signature yet, so that attack can succeed even with protection ON.
![Downloads and plans](handbook/29-downloads.png)
![How this demo works](handbook/30-about.png)

### A typical investigation

1. **Attack lab:** run an attack, or watch traffic from someone else's run.
2. An alert arrives on the phone panel and as a desktop notification.
3. **Security assistant:** "What happened in this run?"
4. **Incidents → Cases:** the brain has already opened a case. Work its checklist.
5. **Protocol analyser:** filter on the attacker's address and use *Follow HTTP stream*.
6. **Analyst toolkit → Blocklist export:** push the brain's blocks to your perimeter devices.
7. **Threat intel:** export the IOCs as STIX 2.1 or CSV.
8. **Run report:** write it up, then close the case.

---

## 4. Run Sentinel on your own machine

The Go engine runs as a reverse proxy in front of any web application. It is a single static binary with no dependencies and no installer.

### Download

Go to **[Releases](https://github.com/Ashel7577/sentinel-waf/releases/latest)** and download the archive for your system:

| System | File |
|---|---|
| Windows (most PCs) | `sentinel-waf_<version>_windows_amd64.zip` |
| Windows on ARM | `sentinel-waf_<version>_windows_arm64.zip` |
| macOS, Apple silicon | `sentinel-waf_<version>_darwin_arm64.tar.gz` |
| macOS, Intel | `sentinel-waf_<version>_darwin_amd64.tar.gz` |
| Linux x86-64 | `sentinel-waf_<version>_linux_amd64.tar.gz` |
| Linux ARM64 (Raspberry Pi 4/5, Graviton) | `sentinel-waf_<version>_linux_arm64.tar.gz` |

Each archive contains three programs:

| Program | Purpose |
|---|---|
| `sentinel-waf` | The WAF: a reverse proxy, plus a live dashboard on `127.0.0.1:9090` |
| `sentinel-demo-target` | A safe practice backend. It shows the SQL, shell command or file path it *would* have run, but never runs anything. |
| `sentinel-report` | Verifies the tamper-evident evidence file and writes incident reports |

### Verify the download (recommended)

```bash
# Linux / macOS
sha256sum -c checksums.txt --ignore-missing
```

```powershell
# Windows PowerShell: compare with the line for your file in checksums.txt
Get-FileHash .\sentinel-waf_<version>_windows_amd64.zip -Algorithm SHA256
```

Releases are also signed with cosign (keyless) and carry SLSA build provenance: `gh attestation verify <file> --repo Ashel7577/sentinel-waf`.

### Five-minute trial with the practice backend

Open two terminals in the folder where you extracted the archive.

**Windows (PowerShell)**

```powershell
# terminal 1: the practice backend
.\sentinel-demo-target.exe -listen 127.0.0.1:8000
# terminal 2: Sentinel in front of it
.\sentinel-waf.exe -listen 127.0.0.1:8080 -upstream http://127.0.0.1:8000 -evidence evidence.jsonl
```

**macOS / Linux**

```bash
./sentinel-demo-target -listen 127.0.0.1:8000 &
./sentinel-waf -listen 127.0.0.1:8080 -upstream http://127.0.0.1:8000 -evidence evidence.jsonl
```

On macOS, if Gatekeeper blocks an unsigned binary, run `xattr -d com.apple.quarantine sentinel-*` once.

Now attack it, and send a normal request too:

```bash
curl -i "http://127.0.0.1:8080/search?q=1'%20UNION%20SELECT%20password%20FROM%20users--"   # 403 blocked
curl -i "http://127.0.0.1:8080/search?q=O'Reilly"                                          # 200 allowed
```

Open **http://127.0.0.1:9090** for the live dashboard. Then check and report on the evidence:

```bash
sentinel-report verify -evidence evidence.jsonl                     # fails if any record was edited, removed or reordered
sentinel-report report -evidence evidence.jsonl -out report.html    # incident report (.html or .md)
```

### Put it in front of your own app

Point `-upstream` at your application and send your traffic to Sentinel's `-listen` address. Start in **monitor mode** so nothing is blocked while you check for false positives:

```bash
sentinel-waf -listen :8080 -upstream http://127.0.0.1:3000 -monitor -log sentinel.jsonl
```

Once the log shows no false positives, remove `-monitor`.

| Flag | Default | Meaning |
|---|---|---|
| `-listen` | `:8080` | Address the proxy listens on |
| `-upstream` | `http://127.0.0.1:8000` | Your application |
| `-admin` | `127.0.0.1:9090` | Dashboard and metrics (keep this on localhost) |
| `-monitor` | off | Log and score, never block |
| `-threshold` | `5` | Anomaly score that blocks. One critical finding is enough. |
| `-paranoia` | `1` | 1 to 4. Higher is stricter but noisier. |
| `-rules` | built in | JSON rule file, hot-reloaded when it changes |
| `-rate` / `-burst` | off | Per-IP rate limit (requests/second and burst size) |
| `-trust-xff` | off | Use `X-Forwarded-For` for the client IP. Only enable this behind a proxy you trust. |
| `-log` / `-log-all` | stdout / findings only | JSON request log |
| `-evidence` | off | Tamper-evident hash-chained evidence file; also enables `/report` |

### Build from source instead

Requires Go 1.22 or newer:

```bash
git clone https://github.com/Ashel7577/sentinel-waf && cd sentinel-waf
go build -o bin/ ./cmd/...
```

---

## 5. Deploy your own console on Cloudflare

The SOC console, the response brain and the NovaGear shop run as two Cloudflare Workers with Durable Objects. They fit within Cloudflare's free plan for demo traffic.

1. Download `sentinel-console_<version>.zip` from the release and extract it. The WebAssembly engine is prebuilt, so you don't need Go.
2. Install [Node.js](https://nodejs.org) 18 or newer, then log in to Cloudflare:
   ```bash
   npx wrangler login
   ```
3. Deploy the shop first, because the console binds to it:
   ```bash
   cd sentinel-console/shop && npx wrangler deploy && cd ..
   ```
4. Deploy the console and set its secrets:
   ```bash
   npx wrangler deploy
   node scripts/hash-password.mjs '<your admin password>' | npx wrangler secret put ADMIN_HASH
   openssl rand -hex 32 | npx wrangler secret put SESSION_SECRET
   ```
   Optional: P1/P2 alerts to Telegram.
   ```bash
   npx wrangler secret put TG_TOKEN
   npx wrangler secret put TG_CHAT
   ```
5. Open the `workers.dev` URL that wrangler prints. Sign in as `demo` / `sentinel-demo`, or as the owner at `/admin.html` with your admin password.

---

## 6. Troubleshooting

| Problem | Fix |
|---|---|
| The console says *reconnecting* | The live connection dropped. It retries every 2 seconds, so wait a moment or reload. |
| **Run** is greyed out | Choose an attack first, or wait for the current run to finish. |
| An attack shows "stopped by Cloudflare" | Cloudflare's managed rules answered the request (for example Log4Shell) before Sentinel saw it. The lab counts these separately. |
| My own `curl` requests get 403 for everything | The brain blocked your IP for an hour because your requests looked like attacks. An admin can roll the block back in **Response brain**. |
| Open redirect succeeds with protection ON | Known gap: there is no open-redirect signature yet. It is listed under *How this demo works*. |
| `sentinel-waf` exits with "address already in use" | Another program is using that port. Pick another one with `-listen` or `-admin`. |
| A legitimate request is blocked | Reproduce it in the **Rule lab** or with `-monitor`, note the rule id, and lower `-paranoia` or adjust the rule file. |

## 7. Safety and data handling

- NovaGear is a genuinely vulnerable training target, in the spirit of DVWA or OWASP Juice Shop. Its headline attacks really execute, but only against throwaway structures filled with fake data: SQL injection runs on a real SQLite database, command injection on a small shell emulator, and path traversal on an in-memory filesystem. Nothing reaches a real shell or disk. The shop reports each successful exploit to the console, and that report is the ground truth behind **BREACHED**. It has no public address and can only be reached through Sentinel.
- Simulated attacker addresses come only from documentation ranges (RFC 5737 and RFC 2544).
- The analyst toolkit runs entirely in your browser. Configurations, logs and headers you paste are never uploaded.
- `sentinel-demo-target` is safe to run on any machine: it describes the query, command or file it *would* have used, and runs none of them.
- Report vulnerabilities in Sentinel itself as described in [SECURITY.md](../SECURITY.md).
