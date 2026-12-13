#!/usr/bin/env bash
# First-time setup on macOS / Linux. Run from anywhere:  ./scripts/setup.sh
# Pass --reset to wipe existing data and create fresh keys.
set -euo pipefail
cd "$(dirname "$0")/.."

# VS Code tasks and settings (Terminal -> Run Task -> Forenseal: ...)
mkdir -p .vscode && cp -n vscode-settings/*.json .vscode/ 2>/dev/null || true

PY=$(command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3.10 || command -v python3)
echo "Using $($PY --version)"

echo "[1/4] Building the Go threshold signer (needs Go 1.25+)"
(cd signer && go mod tidy && go build -o ../bin/signer .)

echo "[2/4] Creating the Python environment (.venv)"
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r backend/requirements.txt

echo "[3/4] Setup ceremony: committee keys and genesis file"
if [ -f data/config.json ] && [ "${1:-}" != "--reset" ]; then
  echo "      data/ already exists, keeping it (use ./scripts/setup.sh --reset to start again)"
else
  (cd backend && ../.venv/bin/python -m pqcoc.setup --reset)
fi

echo "[4/4] Installing web app packages"
(cd web && npm install --no-audit --no-fund)

echo
echo "Done. Start everything with:  ./scripts/start.sh"
