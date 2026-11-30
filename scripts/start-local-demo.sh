#!/usr/bin/env bash
# ============================================================================
#  Start the full Sentinel visual demo locally: the NovaGear shop + the SOC
#  console, connected the way they are in production (service binding).
#
#    bash scripts/start-local-demo.sh
#
#  Then open  http://127.0.0.1:8787   and sign in:  demo / sentinel-demo
#  Press Ctrl-C here to stop both.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

NODE_DIR="/c/Users/hp/node"
export PATH="$NODE_DIR:$PATH"
WRANGLER="$NODE_DIR/node_modules/wrangler/bin/wrangler.js"
LOGS="${TMPDIR:-/tmp}/sentinel-demo"
mkdir -p "$LOGS"

if [ ! -f console/src/sentinel.wasm ]; then
  echo "sentinel.wasm missing - building the engine first..."
  bash console/scripts/build.sh
fi

PIDS=()
cleanup() { echo; echo "stopping..."; kill "${PIDS[@]}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

echo "==> starting NovaGear shop (origin) on :8788"
( cd shop && node "$WRANGLER" dev --port 8788 --local >"$LOGS/shop.log" 2>&1 ) & PIDS+=($!)
for _ in $(seq 1 120); do grep -q "Ready on" "$LOGS/shop.log" 2>/dev/null && break; sleep 0.5; done

echo "==> starting Sentinel edge + SOC console on :8787"
( cd console && node "$WRANGLER" dev --port 8787 --local >"$LOGS/console.log" 2>&1 ) & PIDS+=($!)
for _ in $(seq 1 120); do grep -q "Ready on" "$LOGS/console.log" 2>/dev/null && break; sleep 0.5; done

cat <<'EOF'

  ============================================================
   Sentinel demo is LIVE
  ------------------------------------------------------------
   Open:     http://127.0.0.1:8787
   Sign in:  demo  /  sentinel-demo

   Demo script:
    1. Attack lab -> pick attacks (SQLi, XSS, command injection...)
    2. Protection OFF -> Launch   : watch the shop get HACKED
    3. Protection ON  -> Launch   : watch Sentinel BLOCK every request
    4. Open Incidents / Evidence  : signed proof of each block
  ============================================================
   Ctrl-C to stop.
EOF
wait
