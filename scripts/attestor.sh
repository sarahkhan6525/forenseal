#!/usr/bin/env bash
# Run one attestor on this laptop:  bash scripts/attestor.sh attestor-2.pqkit 192.168.1.10
# The address is the lab computer's, printed by scripts/start.sh there. Ctrl+C stops it.
set -euo pipefail
[ $# -ge 2 ] || { echo "Usage: bash scripts/attestor.sh <attestor-N.pqkit> <lab computer address>"; exit 1; }
KIT=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")/.."
[ -d .venv ] || { echo "Run bash scripts/setup-node.sh first."; exit 1; }
cd backend && exec ../.venv/bin/python -m pqcoc.node "$KIT" "$2" "${@:3}"
