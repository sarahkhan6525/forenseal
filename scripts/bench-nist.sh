#!/usr/bin/env bash
# Run the full custody pipeline on every NIST CFReDS file in test-images/nist/ and write
# the result tables (about 5-15 minutes, depending on the laptop).
#   bash scripts/get-nist-images.sh      (once: downloads the 31 NIST files)
#   bash scripts/bench-nist.sh           (BENCH_QUICK=1 bash scripts/bench-nist.sh for a short run)
# Results: bench-results/nist/NIST-RESULTS.md, nist_table.tex, nist_corpus.csv
#          bench-results/figures/fig8_nist_corpus.pdf|png
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || { echo "Run bash scripts/setup.sh first."; exit 1; }
[ -x bin/signer ] || { echo "Signer missing: run bash scripts/setup.sh"; exit 1; }
[ -d test-images/nist ] || { echo "No NIST files yet: run  bash scripts/get-nist-images.sh"; exit 1; }
.venv/bin/pip install --quiet -r backend/bench/requirements-bench.txt
cd backend
../.venv/bin/python -m bench.b5_nist "$@"
echo
echo "Done. Open bench-results/nist/NIST-RESULTS.md  and  bench-results/figures/fig8_nist_corpus.png"
