# Sentinel SOC console: analyst guide

The console is at https://sentinel-soc.natziai.workers.dev. Sign in with `demo` / `sentinel-demo` for read-only access. Subscribers get their own analyst accounts, and the owner uses `/admin.html`.

Every view reads one event log: one record per request that reached Sentinel, plus the brain's decisions and the alerts. Numbers therefore agree everywhere, and you can recompute any of them from the JSONL export.

## A typical investigation

1. **Attack lab:** launch one or more attacks, or watch traffic from someone else's run.
2. An alert arrives on the SOC head's phone panel and as a desktop notification. P1 means act now.
3. **Security assistant:** ask "what happened in this run?" or "why was 203.0.113.21 blocked?".
4. **Incidents → Cases:** the brain has already opened a case. Take it, set the assignee and status, and work the checklist.
5. **Protocol analyser:** filter `ip.src == 203.0.113.21`, open a request, then use *Follow HTTP stream* to see what was sent and what came back.
6. **Analyst toolkit → Blocklist export:** push the brain's blocks to perimeter devices (Cisco IOS ACL, ASA, iptables, nginx, Cloudflare).
7. **Threat intel:** export the IOCs as STIX 2.1 or CSV.
8. **Analyst toolkit → Report writer** (or the run report PDF): write it up, then close the case as resolved or false positive.

## Interview demo: five minutes

1. **Attack lab:** select the *Injection suite* and *Account takeover*, set **Protection OFF**, and launch. The shop gets breached (red BREACHED badges), and the Hydra attack takes over the admin account.
2. Launch the same attacks with **Protection ON**. Every attack is STOPPED, and alerts arrive on the SOC head's phone within a second of each brain decision.
3. **Forensics:**
   - The *Response performance* panel shows the speed (first block, mean time to detect) and the accuracy (detection rate, 0% false positives), all measured from the run.
   - Click the top attacking source. Sentinel attributes the tool (sqlmap or Nikto from its fingerprint) and breaks the payloads down by technique (UNION, boolean-blind, time-based, error-based).
   - The safeguard chain shows which layer stopped each request. *Evidence integrity* shows a verified SHA-256 hash chain.
4. **Security assistant:** ask "why was 203.0.113.21 blocked?" (the brain's evidence and confidence), then "investigate 203.0.113.33" (opens the forensic case).
5. **Analyst toolkit → Blocklist export:** turn the brain's blocks into a Cisco ACL for the perimeter router.

## Views

### Operations

| View | Purpose |
|---|---|
| Security assistant | Ask security questions or live questions about the run. Answers come from a curated knowledge base or the event log; when nothing matches it says it does not know. |
| Attack lab | Choose from 18 attacks and a protection setting (ON or OFF), then launch. Includes per-attack results, an attacker terminal, the SOC head's phone and brain decisions. |
| Incidents | The incidents the brain opened, each with its traffic, decisions (including the confidence arithmetic), matched rules and targeted paths. |
| Cases | One case per incident, with status, assignee, a task checklist and notes. The demo account can read cases; analysts can work them. |
| Response brain | Evidence weights, thresholds, guardrails, pending approvals, active enforcement with rollback, and the full decision log. |
| SOC alerts | Every alert by tier, plus delivery channels. |

### Investigate

| View | Purpose |
|---|---|
| Forensics | Response performance for the run (first block, mean time to detect and contain, detection and false-positive rates, breaches) and a per-source investigation: attributed tool, attack families and techniques (sqlmap-style SQLi classes), recon targets (Nikto-style categories), the safeguard chain layer by layer, root cause and fix for anything that succeeded, and SHA-256 hash-chain verification of the evidence. |
| Analyst toolkit | Nine tools: phishing URL analyser, e-mail header analyser, Cisco config auditor, type 7 decoder, syslog analyser, blocklist export, subnet calculator, hash tools, report writer. |
| Protocol analyser | Packet list with Wireshark-style display filters, a protocol tree, a hex view, *Follow HTTP stream*, and pcapng export (whole run or filtered). |
| Traffic statistics | Protocol hierarchy, conversations, endpoints, HTTP breakdowns, an IO graph and expert info. |
| Network logs | `http.log`, `conn.log` and `notice.log` in Zeek's field layout, downloadable as TSV. |
| Threat hunt | Field queries such as `verdict:allowed path:/login \| count by src`. |
| Decoder | Recipe-based decoding (URL, Base64, hex, HTML entities, Unicode, JWT), a *magic* auto-decode, the engine's own normaliser, and a block/allow verdict. |

### Detection & intel

| View | Purpose |
|---|---|
| Detections & Sigma | The 60-rule engine catalogue, showing how often each rule fired this run, and the brain's detections as Sigma rules, including correlation rules. |
| Rule lab | Send any request through the engine without touching the shop or the log. |
| ATT&CK coverage | Techniques exercised by the lab, coloured green (all stopped) or red (breached). |
| Threat intel & IOCs | IPs, networks, user agents and fingerprints from hostile traffic; CSV and STIX 2.1 export. |

### Reporting & platform

| View | Purpose |
|---|---|
| Run report | A printable report of the current run (save as PDF). |
| Evidence & export | Event log (JSONL) and pcapng for the current and recent runs. |
| Security architecture | Trust boundaries, the request path, a NIST CSF 2.0 controls matrix and known gaps. |

## Assistant: example questions

- "What happened in this run?" / "Who is blocked right now?" / "Did anything get through?"
- "Why was 203.0.113.33 blocked?" (answers with the brain's evidence and confidence)
- "What is rule 9021?" / "Tell me about INC-0002"
- "Investigate 203.0.113.33" (opens the forensic case)
- "Analyse this url ...", "Audit my Cisco config", "Decode this type 7 password", "Export a blocklist" (open the matching tool)
- "How do I spot a phishing e-mail?" / "What are SPF, DKIM and DMARC?"
- "Is Cisco type 7 password encryption secure?" / "How do I harden a Cisco router?"
- "What is the difference between brute force and credential stuffing?"
- "What are the phases of incident response?"

## Data handling

- The analyst toolkit runs entirely in the browser. Pasted configurations, logs, headers and files are never uploaded.
- Demo attacker addresses come from documentation ranges (RFC 5737 / RFC 2544). Your own `curl` requests use your real IP. If they look like attacks, the brain blocks that IP for an hour; analysts can roll it back from the Response brain view.
