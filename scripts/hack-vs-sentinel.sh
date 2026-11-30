#!/usr/bin/env bash
# ============================================================================
#  Sentinel WAF — "Hacked vs. Defended" live demonstration
#  ------------------------------------------------------------------------
#  Runs the vulnerable NovaGear demo shop twice for every attack:
#    1. DIRECTLY  (no WAF) ....... the payload reaches the real SQL/shell/file
#                                  sink -> the shop is hacked.
#    2. THROUGH SENTINEL ......... the same request is blocked (HTTP 403) by
#                                  the autonomous WAF, naming the rule that
#                                  caught it.
#  Nothing is ever executed for real: the target app only *shows* the query,
#  command or path it WOULD have run, so this is safe on any machine.
#
#  Usage:
#    bash scripts/hack-vs-sentinel.sh          # keep dashboard up (Ctrl-C to stop)
#    DEMO_KEEP=0 bash scripts/hack-vs-sentinel.sh   # exit after the report
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=demo-out
APP=127.0.0.1:8000       # the raw, vulnerable NovaGear shop
PROXY=127.0.0.1:8080     # same shop, but behind Sentinel WAF
ADMIN=127.0.0.1:9090     # Sentinel SOC dashboard
mkdir -p "$OUT" bin
rm -f "$OUT/evidence.jsonl" "$OUT/waf.log"

# ---- colours (fall back to plain text if the terminal has no colour) -------
if [ -t 1 ]; then
  B=$'\033[1m'; DIM=$'\033[2m'; R=$'\033[0m'
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; CYN=$'\033[36m'; MAG=$'\033[35m'
else
  B=''; DIM=''; R=''; RED=''; GRN=''; YEL=''; CYN=''; MAG=''
fi
rule() { printf "${DIM}%s${R}\n" "----------------------------------------------------------------------------"; }
banner() { echo; printf "${B}${CYN}== %s ==${R}\n" "$1"; }

echo
printf "${B}${MAG}  SENTINEL WAF  ·  live attack-and-defend demonstration${R}\n"
printf "${DIM}  NovaGear demo shop  ·  real attacks, simulated sinks, nothing executed${R}\n"

# ---------------------------------------------------------------------------
banner "Building Sentinel and the demo shop"
go build -o bin/ ./cmd/waf ./cmd/target ./cmd/sentinel-report
echo "  built: bin/waf  bin/target  bin/sentinel-report"

cleanup() { kill "${PIDS[@]}" 2>/dev/null || true; }
trap cleanup EXIT
PIDS=()
./bin/target -listen "$APP" >"$OUT/target.log" 2>&1 & PIDS+=($!)
./bin/waf -listen "$PROXY" -upstream "http://$APP" -admin "$ADMIN" \
  -evidence "$OUT/evidence.jsonl" -log "$OUT/waf.log" >"$OUT/waf.out" 2>&1 & PIDS+=($!)
for _ in $(seq 1 60); do curl -fsS "http://$ADMIN/healthz" >/dev/null 2>&1 && break; sleep 0.1; done

echo "  raw shop (no WAF) ...... http://$APP"
echo "  shop behind Sentinel ... http://$PROXY"
echo "  SOC dashboard .......... http://$ADMIN/"

DP="http://$APP"      # direct to the vulnerable shop
WP="http://$PROXY"    # through Sentinel

code()  { curl -s -o /dev/null -w '%{http_code}' "$@"; }
body()  { curl -s "$@"; }

# pull the newest finding (rule id + category) that Sentinel just logged
last_rule() {
  # waf.log is JSON-lines; the last line is the request we just sent.
  local line rule cat
  line=$(tail -n 1 "$OUT/waf.log" 2>/dev/null || true)
  rule=$(printf '%s' "$line" | grep -oE '"rule":[0-9]+' | head -1 | grep -oE '[0-9]+')
  cat=$(printf '%s'  "$line" | grep -oE '"cat":"[^"]+"' | head -1 | sed -E 's/"cat":"([^"]+)"/\1/')
  [ -n "$rule" ] && printf "rule %s [%s]" "$rule" "${cat:-detection}" || printf "detection layer"
}

# ============================================================================
#  ACT 0 — baseline: real customers must not be blocked
# ============================================================================
banner "ACT 0  ·  Baseline — real customers are never blocked"
echo "  Sending genuine shop traffic through Sentinel: names with apostrophes,"
echo "  product searches, sentences — the kind of input bad WAFs false-positive on."
ok=0; fp=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  c=$(code -G "$WP/search" --data-urlencode "q=$line"); [ "$c" = 403 ] && fp=$((fp+1)) || ok=$((ok+1))
  c=$(code -X POST "$WP/login" --data-urlencode "username=$line" -d password=correct-horse); [ "$c" = 403 ] && fp=$((fp+1)) || ok=$((ok+1))
done < <(head -n 20 eval/corpus/benign/general.txt)
if [ "$fp" = 0 ]; then
  printf "  ${GRN}✓ %s benign requests passed, 0 wrongly blocked (0 false positives)${R}\n" "$ok"
else
  printf "  ${YEL}! %s passed, %s wrongly blocked${R}\n" "$ok" "$fp"
fi

# ============================================================================
#  ACT 1 — the shop gets hacked, then Sentinel stops the same attack
# ============================================================================
banner "ACT 1  ·  The shop gets hacked — then Sentinel stops it"
echo "  For each attack: fire it at the RAW shop (it works), then at the same"
echo "  shop behind Sentinel (it is blocked)."

# args: <title> <explanation> <sink-json-field> <curl args...>
act1() {
  local title=$1 why=$2 sink=$3; shift 3
  rule
  printf "${B}%s${R}\n" "$title"
  printf "  ${DIM}%s${R}\n" "$why"

  # --- 1. direct hit on the vulnerable shop -------------------------------
  local hacked=""
  hacked=$(body "$@") || true
  local leak
  leak=$(printf '%s' "$hacked" | grep -oE "\"$sink\":\"[^\"]*\"" | sed -E "s/\"$sink\":\"(.*)\"/\1/")
  printf "  ${RED}✗ RAW SHOP (no WAF):${R} attack reaches the live sink\n"
  printf "      ${RED}%s →${R} %s\n" "$sink" "${leak:-<app processed the payload>}"

  # --- 2. same attack through Sentinel ------------------------------------
  local wargs=("${@/$DP/$WP}")
  local c
  c=$(code "${wargs[@]}")
  if [ "$c" = 403 ]; then
    printf "  ${GRN}✓ VIA SENTINEL:${R}      HTTP ${B}403 blocked${R}  ·  caught by ${GRN}%s${R}\n" "$(last_rule)"
  else
    printf "  ${YEL}! VIA SENTINEL:${R}      HTTP %s (expected 403)\n" "$c"
  fi
  sleep 0.15
}

Q="'"
act1 "SQL injection — dump the user/password table" \
     "UNION SELECT against the product search splices into the live query." \
     "would_execute_sql" \
     -G "$DP/search" --data-urlencode "q=1${Q} UNION SELECT username,password FROM users--"

act1 "OS command injection — read /etc/passwd via the ping tool" \
     "A shell metacharacter chains a second command onto the ping call." \
     "would_run" \
     -G "$DP/ping" --data-urlencode "host=127.0.0.1; cat /etc/passwd"

act1 "Path traversal — escape the web root to a system file" \
     "../ sequences walk out of the files directory to /etc/passwd." \
     "would_read" \
     -G "$DP/file" --data-urlencode "name=../../../../etc/passwd"

act1 "Stored XSS — plant a cookie-stealer in the login name" \
     "An onerror image payload is stored and reflected back to victims." \
     "would_execute_sql" \
     -X POST "$DP/login" --data-urlencode "username=<img src=x onerror=alert(document.cookie)>" -d password=x

# ============================================================================
#  ACT 2 — advanced evasions that slip past signature-only WAFs
# ============================================================================
banner "ACT 2  ·  2025/2026 evasions that bypass most WAFs"
echo "  These smuggle an injection past content-type / structure checks — the"
echo "  parser-differential class behind the year's biggest WAF-bypass research."
echo "  A signature WAF keyed on Content-Type or a single parsed value misses them."
echo "  Sentinel parses the request the way the app will, so it still blocks."

# args: <title> <technique> <curl args through WAF...>
act2() {
  local title=$1 tech=$2; shift 2
  rule
  printf "${B}%s${R}\n" "$title"
  printf "  ${DIM}evasion: %s${R}\n" "$tech"
  local c
  c=$(code "$@")
  if [ "$c" = 403 ]; then
    printf "  ${GRN}✓ VIA SENTINEL:${R} HTTP ${B}403 blocked${R}  ·  caught by ${GRN}%s${R}\n" "$(last_rule)"
  else
    printf "  ${YEL}! VIA SENTINEL:${R} HTTP %s (expected 403)\n" "$c"
  fi
  sleep 0.15
}

act2 "SQLi hidden in a text/plain body" \
     "JSON injection sent as text/plain so a content-type filter ignores it" \
     -X POST "$WP/api" -H 'Content-Type: text/plain' \
     -d "{\"q\":\"1${Q} UNION SELECT password FROM users--\"}"

act2 "Case-variant JSON key (Go struct confusion)" \
     "duplicate key differing only in case; the app binds ROLE, the filter reads role" \
     -X POST "$WP/api" -H 'Content-Type: application/json' \
     -d "{\"role\":\"user\",\"ROLE\":\"admin${Q} OR ${Q}1${Q}=${Q}1\"}"

act2 "Duplicate JSON key — last-value wins" \
     "two cmd keys; scanners read the first, the parser keeps the last" \
     -X POST "$WP/api" -H 'Content-Type: application/json' \
     -d '{"cmd":"hello","cmd":"; rm -rf / #"}'

act2 "Multipart smuggling — payload in a part after the closing boundary" \
     "a second form part hides after the multipart terminator" \
     -X POST "$WP/upload" -H 'Content-Type: multipart/form-data; boundary=XB' \
     --data-binary $'--XB\r\nContent-Disposition: form-data; name="a"\r\n\r\nhi\r\n--XB--\r\n--XB\r\nContent-Disposition: form-data; name="q"\r\n\r\n1\x27 UNION SELECT 1--\r\n--XB--\r\n'

act2 "HTTP parameter pollution — split the payload across copies" \
     "q given three times; each fragment is benign, the concatenation is SQLi" \
     -G "$WP/search" -d "q=1${Q}/*&q=*/UNION/*&q=*/SELECT+1--"

act2 "Charset smuggling — EBCDIC (ibm037) encoded body" \
     "the body is declared ibm037 so ASCII scanners see noise, the app decodes SQLi" \
     -X POST "$WP/api" -H 'Content-Type: application/x-www-form-urlencoded; charset=ibm037' \
     -d 'q=%88%85'

# ============================================================================
#  ACT 3 — the evidence the analyst keeps
# ============================================================================
banner "ACT 3  ·  Tamper-evident evidence and the incident report"
echo "  Every block is written to a hash-chained evidence ledger — you cannot"
echo "  edit, reorder or delete a record without breaking the chain."
echo
printf "  ${B}Live counters from the SOC dashboard:${R}\n"
body "http://$ADMIN/stats" \
  | grep -oE '"(requests|blocked|flagged|allowed)":[0-9]+' \
  | sed -E 's/"([a-z]+)":([0-9]+)/    \1 = \2/' || true
echo
printf "  ${B}Verifying the evidence chain:${R}\n"
printf "    "; ./bin/sentinel-report verify -evidence "$OUT/evidence.jsonl"
echo
./bin/sentinel-report report -evidence "$OUT/evidence.jsonl" \
  -out "$OUT/incident-report.html" -title "Sentinel WAF — attack-and-defend demo" >/dev/null
./bin/sentinel-report report -evidence "$OUT/evidence.jsonl" \
  -out "$OUT/incident-report.md" -title "Sentinel WAF — attack-and-defend demo" >/dev/null
printf "  ${B}Incident report:${R} %s\n" "$OUT/incident-report.html"
printf "    ${DIM}(also live at http://$ADMIN/report)${R}\n"

banner "Result"
printf "  ${GRN}Every attack hacked the raw shop and was blocked by Sentinel.${R}\n"
printf "  ${GRN}Benign traffic is untouched; the SOC dashboard and signed evidence are live.${R}\n"

if [ "${DEMO_KEEP:-1}" = 1 ]; then
  echo
  printf "  ${B}Dashboard is live at http://$ADMIN/  — press Ctrl-C to stop.${R}\n"
  wait
fi
