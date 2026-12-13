#!/usr/bin/env bash
# One-time setup on a laptop that will run one attestor (no web app needed).
# Copy the pq-coc folder here (data/ is not needed), then:  bash scripts/setup-node.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PY=$(command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3.10 || command -v python3)
echo "Using $($PY --version)"
echo "[1/2] Building the Go threshold signer (needs Go 1.25+)"
(cd signer && go mod tidy && go build -o ../bin/signer .)
echo "[2/2] Creating the Python environment (.venv)"
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r backend/requirements.txt
echo
echo "Done. Start the attestor with:  bash scripts/attestor.sh <attestor-N.pqkit> <lab computer address>"
