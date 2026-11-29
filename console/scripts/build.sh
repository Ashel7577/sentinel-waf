#!/usr/bin/env bash
# Builds the Sentinel engine + brain to WebAssembly for the Cloudflare Worker.
set -euo pipefail
cd "$(dirname "$0")/../.."
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o console/src/sentinel.wasm ./cmd/sentinel-wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" console/src/wasm_exec.js 2>/dev/null || cp "$(go env GOROOT)/misc/wasm/wasm_exec.js" console/src/wasm_exec.js
ls -l console/src/sentinel.wasm
node "$(dirname "$0")/catalog.mjs"
