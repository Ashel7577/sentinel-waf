#!/usr/bin/env bash
# Downloads the training data for the learned scorer (internal/ml):
#   - CSIC 2010 HTTP dataset (Spanish National Research Council), and
#   - four public-domain novels as extra benign English text.
# None of these overlap with eval/external, which is what the README numbers
# are measured on.
set -euo pipefail
cd "$(dirname "$0")/.."
out=eval/csic2010
mkdir -p "$out"
base=https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010
for f in normalTrafficTraining.txt normalTrafficTest.txt anomalousTrafficTest.txt; do
  [ -s "$out/$f" ] || curl -fsSL --retry 3 -m 300 -o "$out/$f" "$base/$f"
done
g=https://raw.githubusercontent.com/GITenberg
{
  curl -fsSL --retry 3 -m 180 "$g/Moby-Dick--Or-The-Whale_2701/master/2701.txt"
  curl -fsSL --retry 3 -m 180 "$g/A-Tale-of-Two-Cities_98/master/98.txt"
  curl -fsSL --retry 3 -m 180 "$g/Frankenstein_84/master/84.txt"
  curl -fsSL --retry 3 -m 180 "$g/Adventures-of-Huckleberry-Finn_76/master/76.txt"
} | tr -d '\r' | awk 'length($0) >= 20' | sort -u > "$out/prose-train.txt"
wc -l "$out"/*.txt
