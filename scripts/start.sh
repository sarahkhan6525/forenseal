#!/usr/bin/env bash
# Starts the backend (4 signers, 4 attestors, coordinator) and the web app.
# Open http://localhost:5173 . Press Ctrl+C to stop everything.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f data/config.json ] || { echo "Run ./scripts/setup.sh first."; exit 1; }

(cd backend && exec ../.venv/bin/python -m pqcoc.run_all) &
BACKEND=$!
trap 'kill $BACKEND 2>/dev/null; wait $BACKEND 2>/dev/null' EXIT INT TERM
sleep 3
cd web && npm run dev
