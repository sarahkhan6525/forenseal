#!/usr/bin/env bash
# Run every benchmark and draw the paper figures. Takes about 20-40 minutes.
# Close other heavy apps first and keep the laptop plugged in.
#   bash scripts/bench.sh            full run
#   bash scripts/bench.sh --quick    short run (fewer repetitions)
# Results: bench-results/*.csv, bench-results/figures/*.pdf|png, bench-results/machine.json
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || { echo "Run bash scripts/setup.sh first."; exit 1; }
[ -x bin/signer ] || { echo "Signer missing: run bash scripts/setup.sh"; exit 1; }
.venv/bin/pip install --quiet -r backend/bench/requirements-bench.txt
[ "${1:-}" = "--quick" ] && export BENCH_QUICK=1
cd backend
../.venv/bin/python -m bench.b1_primitives
../.venv/bin/python -m bench.b2_threshold
../.venv/bin/python -m bench.b3_system
../.venv/bin/python -m bench.plots
../.venv/bin/python -m bench.report
echo "Done. See bench-results/RESULTS.md and bench-results/figures/"
