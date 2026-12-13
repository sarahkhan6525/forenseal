#!/usr/bin/env bash
# Steganography benchmark on real NIST images (about 1 minute). For the viva, not the journal paper.
#   bash scripts/get-nist-images.sh      (once: downloads the NIST CFReDS test images)
#   bash scripts/bench-stego.sh          (or: bash scripts/bench-stego.sh ~/Desktop/my-photos)
# Results: bench-results/stego/STEGO-RESULTS.md, cases.csv, marks.csv
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || { echo "Run bash scripts/setup.sh first."; exit 1; }
cd backend
../.venv/bin/python -m bench.b4_stego "$@"
echo "Done. Open bench-results/stego/STEGO-RESULTS.md"
