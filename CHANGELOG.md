# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-01 · response inspection, API bodies, path canonicalizer and the learned scorer

### Added
- **Response inspection** (`internal/dlp`, `-response log|mask|block`): finds SQL error messages, `/etc/passwd`
  contents, private keys, cloud and API keys, Luhn-valid card numbers, stack traces and directory listings in
  upstream responses. `mask` redacts card numbers and secrets in place, and `block` replaces the response with a 502.
  New metric `waf_response_leaks_total`.
- **Path canonicalizer** (`internal/detect/canonpath.go`): folds look-alike dots and slashes and half-decoded
  separators, collapses `....//` runs, and resolves the path against a virtual root (rules 4007-4009). SecLists
  LFI detection went from 64.0% to 93.0% with no new false positives.
- **Base64 unwrap**: Base64 values that decode to printable text are analysed again.
- **GraphQL** (`internal/detect/graphql.go`): arguments are extracted and inspected, and query depth, alias
  batching, operation batching, directive overloading and introspection (paranoia 2) are scored (rules 6001-6005).
- **gRPC and gRPC-Web**: frames are unwrapped and protobuf strings are decoded without a schema.
- **Rules 9028 and 9029**: NoSQL operators, JavaScript conditions, `db.*` shell methods and `do{}while` delay
  loops in values, and SMTP / IMAP / POP3 command injection. Base64-decoded values also go through the rule file.
- **Learned scorer** (`internal/ml`, `cmd/sentinel-train`, `-ml`): character n-gram logistic regression trained
  on CSIC 2010 plus four public-domain novels, embedded as a 64 KB int8 model. It adds 2 or 3 points and never
  blocks on its own.
- **Framework parser harness** (`bench/frameworks`): echo apps in Flask, Express, PHP and Go net/http measure which
  structural tricks each framework accepts. The new `frameworks` CI job fails if a delivered trick gets past Sentinel.
- Fuzz targets for the GraphQL and gRPC parsers.

### Fixed
- Small text file uploads (up to 4 KB) now get the full analysis instead of rules only. Found by the framework
  harness: Go and Flask hand that content to the application.

## [0.3.0] - 2026-11-30 · attack anatomy, autonomous prevention and the new attack lab

### Added
- **Attack lab, rebuilt** (`console/public/assets/app.js`). Four numbered steps: choose an attack from a
  searchable list, set protection ON or OFF, run it, and watch a five-stage defence pipeline (attacker,
  Cloudflare edge, engine, brain, shop) fill in live. A request trace follows one request through every
  stage, and an OFF-vs-ON panel puts the latest result of each mode side by side.
- **User handbook** (`docs/HANDBOOK.md`): every console view with live screenshots, how to run the
  binaries on Windows, macOS and Linux, and how to deploy your own console on Cloudflare.
- **Release downloads**: `sentinel-demo-target` (a safe practice backend) ships with `sentinel-waf` and
  `sentinel-report` for six platforms, and every release attaches `sentinel-console_<tag>.zip` with the
  WebAssembly engine prebuilt, ready for `wrangler deploy`.
- **NovaGear is a genuinely vulnerable training target**: its headline attacks execute against
  throwaway, fake-data structures, so BREACHED is real ground truth.
- **Attack anatomy view** (`console/public/assets/anatomy.js`, `POST /api/anatomy`). It replays one attack
  request by request through the live pipeline in an isolated sandbox brain. For each request it shows the
  raw bytes, every decoding pass, the analysers that ran and each rule's score against the threshold, the
  shop's answer and the brain's decision with its evidence. It also shows detector confidence climbing
  towards the action thresholds, a defence-in-depth breakdown by layer, the vulnerable code next to the
  fix, OWASP Top 10:2025 / CWE / CAPEC mappings, and a fresh-attacker check that repeats the attack from an
  unseen address. Each call replays at most 20 requests (≤ 20 subrequests), and each viewer is limited to
  40 calls a minute.
- **Virtual patching** (`internal/brain/patch.go`). The brain learns each parameter's value class
  (integer, slug, e-mail, relative path) from benign traffic. When a parameter is attacked (two signature
  blocks, a reported compromise or an off-site redirect), it pins a positive-security patch for every
  source. It does this without a human only when all learned values fit and at least 12 were learned;
  otherwise it records a recommendation for approval.
- **Object ownership check** (`internal/brain/ownership.go`). For OWASP API1 BOLA, a session that reads a
  private object it was never shown is refused inline.
- **New brain detectors** (`internal/brain/behaviour2.go`): password spraying, card testing,
  private-object enumeration and open-redirect use. Every detector now reports a confidence gauge.
- **Engine explain API** (`waf.Engine.Explain`, `normalize.Trace`, `sentinelExplain` in WASM). It returns
  the per-input decode trace and findings, with a verdict identical to `Inspect`.
- **JWT analyser** (rules 9101-9104): `alg: none`, `kid` traversal or injection, self-named keys
  (`jku` / `x5u` / `jwk`), and signed algorithms with an empty signature.
- Rule-file rules 9022-9027: mass assignment, Spring4Shell, known-exploited (CISA KEV) endpoints,
  serialized objects, PHP stream wrappers and remote file inclusion.
- Shopper model: signed-in customers now read their own orders and invoices, open help pages and follow
  same-site redirects. The same benign model (a different seed) is the positive model's learned baseline.
- `console/scripts/run-anatomy.mjs`, run in CI: a fresh source repeating each attack must compromise nothing.

### Fixed
- `console/public/assets/explain.js` had been saved truncated, which broke the console's module graph.

## [0.2.0]

### Added
- **Autonomous evaluation engine** (`cmd/sentinel-autoeval`, `internal/redteam`): adaptive evasion search
  guided by the WAF's verdicts, backend oracle (`internal/testapp`), auto-tuning across paranoia levels,
  evidence chain, run history and a PDF-ready report. Runs in CI as a regression gate (fails on any bypass).
- High-resolution clock (`internal/hrclock`) for accurate microsecond latency on Windows.
- **Parser-differential guard** (`internal/parsediff`). Every request body is read the way several parsers
  would read it: Go's own standard library (identical to what a Go backend receives), a strict RFC reading,
  and the lenient behaviours other frameworks are known to have. All values from all readings are
  inspected, and requests whose meaning depends on the parser are scored (rule ids 7xxx): duplicate and
  case-variant JSON keys, trailing JSON documents, comment-style JSON, multiple or prefix multipart
  boundaries, parts after the closing delimiter, LF-only multipart, quoted-printable parts,
  filename/filename* conflicts, duplicate Content-Type headers, Content-Type/body mismatch, exotic
  charsets (ibm037, utf-16, utf-7), `;` parameter separators, and HTTP parameter pollution
  (comma-joined duplicates).
- **Evidence vault** (`-evidence file.jsonl`). Every blocked or flagged request is preserved with its full
  request, SHA-256 digests and verdict in an append-only SHA-256 hash chain; editing, deleting or
  reordering any record is detected. Cookie and Authorization values are stored only as digests.
- **Built-in analyst**: `/report` (HTML), `/report.md`, `/evidence` and `/verify` on the admin port, and the
  offline `sentinel-report verify|report` command. Reports name each technique with CWE, CAPEC and
  MITRE ATT&CK ids, explain how it works, show exactly which field and value were detected, why the
  request was blocked, how to fix the application, the raw request, the hashes and a reproduction command.
- **Attack lab** (`bench/compare/attacklab`): runs a campaign against a real Go application, Coraza + OWASP
  CRS and Sentinel side by side and writes an evidence pack (verified evidence chain, incident report,
  results table). Runs in CI on every push.
- Release engineering: SECURITY.md, threat model, goreleaser builds, keyless cosign signatures and SLSA
  build provenance on releases, OpenSSF Scorecard, Dependabot, native Go fuzzing in CI, CRS comparison at
  paranoia levels 1-4.

### Fixed
- Rule 3004 (reverse shell) missed `nc host port -e /bin/sh` when host and port come before `-e`, and its
  prefilter was case-sensitive. Found by the autonomous engine (12 confirmed bypasses); four regression
  payloads added.

## [0.1.0] - 2026-11-24

### Added
- Reverse-proxy WAF: SQL tokenizer evaluated in three quote contexts, XSS / command injection / traversal
  analysers, multi-pass normalization, Aho-Corasick rule prefilter, CRS-compatible anomaly scoring,
  rate limiting, Prometheus metrics, live dashboard, head-to-head benchmark against Coraza + CRS and
  GoTestWAF in CI.
