#!/usr/bin/env bash
# Fresh demo laboratory: wipes data/, creates new committee keys, starts everything,
# fills it with realistic cases, then starts the web app. Ctrl+C stops everything.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || { echo "Run bash scripts/setup.sh first."; exit 1; }
if [ -f data/config.json ]; then
  read -r -p "This deletes all current records and keys in data/. Type yes to continue: " ok
  [ "$ok" = "yes" ] || { echo "Cancelled."; exit 1; }
fi
(cd backend && ../.venv/bin/python -m pqcoc.setup --reset --lab-name "State Forensic Science Laboratory, Nagpur")

(cd backend && exec ../.venv/bin/python -m pqcoc.run_all) &
BACKEND=$!
trap 'kill $BACKEND 2>/dev/null; wait $BACKEND 2>/dev/null' EXIT INT TERM
sleep 4
(cd backend && ../.venv/bin/python -m pqcoc.demo_seed)
cd web && npm run dev
